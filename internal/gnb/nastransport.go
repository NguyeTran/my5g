package gnb

import (
	"fmt"

	"github.com/free5gc/aper"
	"github.com/free5gc/ngap"
	"github.com/free5gc/ngap/ngapType"
)

// gNB cell: 36-bit NR Cell Identity = 0x000000010 (same as UERANSIM, nci 0x10)
var nrCellID = aper.BitString{Bytes: []byte{0x00, 0x00, 0x00, 0x01, 0x00}, BitLength: 36}

// TAC 1
var tac = aper.OctetString{0x00, 0x00, 0x01}

// userLocation: the UE's current cell (NR-CGI) and tracking area (TAI). Shared by all uplink messages.
func userLocation() *ngapType.UserLocationInformation {
	return userLocationCell(nrCellID)
}

// userLocationCell: like userLocation but with a selectable cell (gNB2 uses a different cell during handover).
func userLocationCell(cell aper.BitString) *ngapType.UserLocationInformation {
	uli := &ngapType.UserLocationInformation{Present: ngapType.UserLocationInformationPresentUserLocationInformationNR}
	uli.UserLocationInformationNR = new(ngapType.UserLocationInformationNR)
	uli.UserLocationInformationNR.NRCGI.PLMNIdentity.Value = plmnID
	uli.UserLocationInformationNR.NRCGI.NRCellIdentity.Value = cell
	uli.UserLocationInformationNR.TAI.PLMNIdentity.Value = plmnID
	uli.UserLocationInformationNR.TAI.TAC.Value = tac
	return uli
}

// BuildInitialUEMessage wraps the UE's first NAS message in an InitialUEMessage (TS 38.413 §9.2.5.1).
// ranUeID: RAN-UE-NGAP-ID assigned by the gNB to this UE.
func BuildInitialUEMessage(ranUeID int64, nasPdu []byte) ([]byte, error) {
	pdu := ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentInitiatingMessage}
	pdu.InitiatingMessage = new(ngapType.InitiatingMessage)
	im := pdu.InitiatingMessage
	im.ProcedureCode.Value = ngapType.ProcedureCodeInitialUEMessage
	im.Criticality.Value = ngapType.CriticalityPresentIgnore
	im.Value.Present = ngapType.InitiatingMessagePresentInitialUEMessage
	im.Value.InitialUEMessage = new(ngapType.InitialUEMessage)
	ies := &im.Value.InitialUEMessage.ProtocolIEs

	// IE 0: RAN-UE-NGAP-ID
	ie := ngapType.InitialUEMessageIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDRANUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.InitialUEMessageIEsPresentRANUENGAPID
	ie.Value.RANUENGAPID = &ngapType.RANUENGAPID{Value: ranUeID}
	ies.List = append(ies.List, ie)

	// IE 1: NAS-PDU (the UE's message)
	ie = ngapType.InitialUEMessageIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDNASPDU
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.InitialUEMessageIEsPresentNASPDU
	ie.Value.NASPDU = &ngapType.NASPDU{Value: nasPdu}
	ies.List = append(ies.List, ie)

	// IE 2: UserLocationInformation
	ie = ngapType.InitialUEMessageIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDUserLocationInformation
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.InitialUEMessageIEsPresentUserLocationInformation
	ie.Value.UserLocationInformation = userLocation()
	ies.List = append(ies.List, ie)

	// IE 3: RRCEstablishmentCause = mo-Signalling (UE connects to send signaling)
	ie = ngapType.InitialUEMessageIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDRRCEstablishmentCause
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.InitialUEMessageIEsPresentRRCEstablishmentCause
	ie.Value.RRCEstablishmentCause = &ngapType.RRCEstablishmentCause{Value: ngapType.RRCEstablishmentCausePresentMoSignalling}
	ies.List = append(ies.List, ie)

	// IE 4: UEContextRequest = requested (asks the AMF to create the UE context right away)
	ie = ngapType.InitialUEMessageIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDUEContextRequest
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.InitialUEMessageIEsPresentUEContextRequest
	ie.Value.UEContextRequest = &ngapType.UEContextRequest{Value: ngapType.UEContextRequestPresentRequested}
	ies.List = append(ies.List, ie)

	return ngap.Encoder(pdu)
}

// BuildUplinkNASTransport: used by the gNB from the UE's second NAS message onward (TS 38.413 §9.2.5.3).
// Unlike InitialUEMessage, it also carries the AMF-UE-NGAP-ID, since the AMF has now assigned one.
func BuildUplinkNASTransport(amfUeID, ranUeID int64, nasPdu []byte) ([]byte, error) {
	pdu := ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentInitiatingMessage}
	pdu.InitiatingMessage = new(ngapType.InitiatingMessage)
	im := pdu.InitiatingMessage
	im.ProcedureCode.Value = ngapType.ProcedureCodeUplinkNASTransport
	im.Criticality.Value = ngapType.CriticalityPresentIgnore
	im.Value.Present = ngapType.InitiatingMessagePresentUplinkNASTransport
	im.Value.UplinkNASTransport = new(ngapType.UplinkNASTransport)
	ies := &im.Value.UplinkNASTransport.ProtocolIEs

	// IE 0: AMF-UE-NGAP-ID (assigned by the AMF, taken from a previous DownlinkNASTransport)
	ie := ngapType.UplinkNASTransportIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDAMFUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.UplinkNASTransportIEsPresentAMFUENGAPID
	ie.Value.AMFUENGAPID = &ngapType.AMFUENGAPID{Value: amfUeID}
	ies.List = append(ies.List, ie)

	// IE 1: RAN-UE-NGAP-ID
	ie = ngapType.UplinkNASTransportIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDRANUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.UplinkNASTransportIEsPresentRANUENGAPID
	ie.Value.RANUENGAPID = &ngapType.RANUENGAPID{Value: ranUeID}
	ies.List = append(ies.List, ie)

	// IE 2: NAS-PDU
	ie = ngapType.UplinkNASTransportIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDNASPDU
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.UplinkNASTransportIEsPresentNASPDU
	ie.Value.NASPDU = &ngapType.NASPDU{Value: nasPdu}
	ies.List = append(ies.List, ie)

	// IE 3: UserLocationInformation
	ie = ngapType.UplinkNASTransportIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDUserLocationInformation
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.UplinkNASTransportIEsPresentUserLocationInformation
	ie.Value.UserLocationInformation = userLocation()
	ies.List = append(ies.List, ie)

	return ngap.Encoder(pdu)
}

// DownlinkNAS holds what the gNB needs from a DownlinkNASTransport message.
type DownlinkNAS struct {
	AmfUeID int64  // AMF-UE-NGAP-ID (the gNB must keep it for subsequent messages)
	RanUeID int64  // RAN-UE-NGAP-ID assigned by the gNB (identifies which UE the message is for)
	NasPdu  []byte // NAS PDU to deliver to the UE
}

// ParseDownlinkNAS decodes a DownlinkNASTransport (TS 38.413 §9.2.5.2), extracting both IDs and the NAS PDU.
func ParseDownlinkNAS(data []byte) (*DownlinkNAS, error) {
	pdu, err := ngap.Decoder(data)
	if err != nil {
		return nil, fmt.Errorf("failed to decode NGAP: %w", err)
	}
	if pdu.Present != ngapType.NGAPPDUPresentInitiatingMessage ||
		pdu.InitiatingMessage.ProcedureCode.Value != ngapType.ProcedureCodeDownlinkNASTransport {
		return nil, fmt.Errorf("not a DownlinkNASTransport (type %d)", pdu.Present)
	}

	out := &DownlinkNAS{}
	for _, ie := range pdu.InitiatingMessage.Value.DownlinkNASTransport.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDAMFUENGAPID:
			out.AmfUeID = ie.Value.AMFUENGAPID.Value
		case ngapType.ProtocolIEIDRANUENGAPID:
			out.RanUeID = ie.Value.RANUENGAPID.Value
		case ngapType.ProtocolIEIDNASPDU:
			out.NasPdu = ie.Value.NASPDU.Value
		}
	}
	if out.NasPdu == nil {
		return nil, fmt.Errorf("DownlinkNASTransport has no NAS-PDU")
	}
	return out, nil
}
