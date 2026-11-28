package gnb

import (
	"encoding/binary"
	"fmt"
	"net"

	"github.com/free5gc/aper"
	"github.com/free5gc/ngap"
	"github.com/free5gc/ngap/ngapType"
)

// Tunnel: the GTP-U tunnel of one PDU Session, with TWO endpoints.
//
//	Uplink   (gNB → UPF): sent to UpfIP with UlTEID  (allocated by the UPF, received in Module 7)
//	Downlink (UPF → gNB): the UPF sends to GnbIP with DlTEID (allocated by the gNB, reported in Module 8)
//
// Module 10 (GTP-U) uses this same struct.
type Tunnel struct {
	SessionID int64
	QFIs      []int64
	UpfIP     net.IP
	UlTEID    uint32
	GnbIP     net.IP
	DlTEID    uint32
}

// BuildPDUSessionResourceSetupResponse: the gNB reports its tunnel endpoint to the AMF/SMF (TS 38.413 §9.2.1.2).
//
//	PDUSessionResourceSetupResponse
//	 ├─ AMF-UE-NGAP-ID, RAN-UE-NGAP-ID
//	 └─ PDUSessionResourceSetupListSURes
//	     └─ item: PDU Session ID + Transfer (a nested APER message for the SMF):
//	          PDUSessionResourceSetupResponseTransfer
//	           └─ DLQosFlowPerTNLInformation
//	               ├─ GTPTunnel: IP gNB (32 bit) + DL TEID (4 byte)
//	               └─ AssociatedQosFlowList: QFIs the gNB accepts to serve
func BuildPDUSessionResourceSetupResponse(amfUeID, ranUeID int64, t Tunnel) ([]byte, error) {
	// ----- 1. Build the "Transfer" for the SMF and APER-encode it -----
	var tr ngapType.PDUSessionResourceSetupResponseTransfer
	dl := &tr.DLQosFlowPerTNLInformation
	dl.UPTransportLayerInformation.Present = ngapType.UPTransportLayerInformationPresentGTPTunnel
	dl.UPTransportLayerInformation.GTPTunnel = new(ngapType.GTPTunnel)
	gtp := dl.UPTransportLayerInformation.GTPTunnel

	ip4 := t.GnbIP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("gNB IP must be IPv4")
	}
	gtp.TransportLayerAddress.Value = aper.BitString{Bytes: ip4, BitLength: 32}

	teid := make([]byte, 4)
	binary.BigEndian.PutUint32(teid, t.DlTEID)
	gtp.GTPTEID.Value = teid

	for _, q := range t.QFIs {
		item := ngapType.AssociatedQosFlowItem{}
		item.QosFlowIdentifier.Value = q
		dl.AssociatedQosFlowList.List = append(dl.AssociatedQosFlowList.List, item)
	}

	trBytes, err := aper.MarshalWithParams(tr, "valueExt")
	if err != nil {
		return nil, fmt.Errorf("failed to encode SetupResponseTransfer: %w", err)
	}

	// ----- 2. NGAP envelope: SuccessfulOutcome of the PDUSessionResourceSetup procedure -----
	pdu := ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentSuccessfulOutcome}
	pdu.SuccessfulOutcome = new(ngapType.SuccessfulOutcome)
	so := pdu.SuccessfulOutcome
	so.ProcedureCode.Value = ngapType.ProcedureCodePDUSessionResourceSetup
	so.Criticality.Value = ngapType.CriticalityPresentReject
	so.Value.Present = ngapType.SuccessfulOutcomePresentPDUSessionResourceSetupResponse
	so.Value.PDUSessionResourceSetupResponse = new(ngapType.PDUSessionResourceSetupResponse)
	ies := &so.Value.PDUSessionResourceSetupResponse.ProtocolIEs

	ie := ngapType.PDUSessionResourceSetupResponseIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDAMFUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.PDUSessionResourceSetupResponseIEsPresentAMFUENGAPID
	ie.Value.AMFUENGAPID = &ngapType.AMFUENGAPID{Value: amfUeID}
	ies.List = append(ies.List, ie)

	ie = ngapType.PDUSessionResourceSetupResponseIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDRANUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.PDUSessionResourceSetupResponseIEsPresentRANUENGAPID
	ie.Value.RANUENGAPID = &ngapType.RANUENGAPID{Value: ranUeID}
	ies.List = append(ies.List, ie)

	ie = ngapType.PDUSessionResourceSetupResponseIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDPDUSessionResourceSetupListSURes
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.PDUSessionResourceSetupResponseIEsPresentPDUSessionResourceSetupListSURes
	ie.Value.PDUSessionResourceSetupListSURes = new(ngapType.PDUSessionResourceSetupListSURes)
	item := ngapType.PDUSessionResourceSetupItemSURes{}
	item.PDUSessionID.Value = t.SessionID
	item.PDUSessionResourceSetupResponseTransfer = trBytes
	ie.Value.PDUSessionResourceSetupListSURes.List = append(ie.Value.PDUSessionResourceSetupListSURes.List, item)
	ies.List = append(ies.List, ie)

	return ngap.Encoder(pdu)
}
