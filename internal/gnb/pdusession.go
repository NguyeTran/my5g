package gnb

import (
	"encoding/binary"
	"fmt"
	"net"

	"github.com/free5gc/aper"
	"github.com/free5gc/ngap"
	"github.com/free5gc/ngap/ngapType"
)

// Tunnel: một đường hầm GTP-U của 1 PDU Session, có HAI đầu.
//
//	Uplink   (gNB → UPF): gửi tới UpfIP, gắn UlTEID  (UPF cấp, nhận ở Module 7)
//	Downlink (UPF → gNB): UPF gửi tới GnbIP, gắn DlTEID (gNB tự cấp, báo ở Module 8)
//
// Module 10 (GTP-U) sẽ dùng đúng struct này.
type Tunnel struct {
	SessionID int64
	QFIs      []int64
	UpfIP     net.IP
	UlTEID    uint32
	GnbIP     net.IP
	DlTEID    uint32
}

// BuildPDUSessionResourceSetupResponse: gNB báo cho AMF/SMF "đầu tunnel phía tôi ở đây" (TS 38.413 §9.2.1.2).
//
//	PDUSessionResourceSetupResponse
//	 ├─ AMF-UE-NGAP-ID, RAN-UE-NGAP-ID
//	 └─ PDUSessionResourceSetupListSURes
//	     └─ item: PDU Session ID + Transfer (một bản tin APER lồng bên trong, gửi cho SMF):
//	          PDUSessionResourceSetupResponseTransfer
//	           └─ DLQosFlowPerTNLInformation
//	               ├─ GTPTunnel: IP gNB (32 bit) + DL TEID (4 byte)
//	               └─ AssociatedQosFlowList: các QFI gNB nhận phục vụ
func BuildPDUSessionResourceSetupResponse(amfUeID, ranUeID int64, t Tunnel) ([]byte, error) {
	// ----- 1. Soạn "Transfer" cho SMF rồi mã hoá APER thành byte -----
	var tr ngapType.PDUSessionResourceSetupResponseTransfer
	dl := &tr.DLQosFlowPerTNLInformation
	dl.UPTransportLayerInformation.Present = ngapType.UPTransportLayerInformationPresentGTPTunnel
	dl.UPTransportLayerInformation.GTPTunnel = new(ngapType.GTPTunnel)
	gtp := dl.UPTransportLayerInformation.GTPTunnel

	ip4 := t.GnbIP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("IP gNB phải là IPv4")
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
		return nil, fmt.Errorf("không mã hoá được SetupResponseTransfer: %w", err)
	}

	// ----- 2. Phong bì NGAP: SuccessfulOutcome của thủ tục PDUSessionResourceSetup -----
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
