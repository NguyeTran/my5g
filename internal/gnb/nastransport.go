package gnb

import (
	"fmt"

	"github.com/free5gc/aper"
	"github.com/free5gc/ngap"
	"github.com/free5gc/ngap/ngapType"
)

// Cell của gNB: NR Cell Identity 36 bit = 0x000000010 (giống UERANSIM, nci 0x10)
var nrCellID = aper.BitString{Bytes: []byte{0x00, 0x00, 0x00, 0x01, 0x00}, BitLength: 36}

// TAC 1
var tac = aper.OctetString{0x00, 0x00, 0x01}

// userLocation: UE đang ở cell nào (NR-CGI) và vùng nào (TAI). Dùng chung cho mọi bản tin uplink.
func userLocation() *ngapType.UserLocationInformation {
	return userLocationCell(nrCellID)
}

// userLocationCell: như userLocation nhưng chọn cell (gNB2 dùng cell khác khi handover).
func userLocationCell(cell aper.BitString) *ngapType.UserLocationInformation {
	uli := &ngapType.UserLocationInformation{Present: ngapType.UserLocationInformationPresentUserLocationInformationNR}
	uli.UserLocationInformationNR = new(ngapType.UserLocationInformationNR)
	uli.UserLocationInformationNR.NRCGI.PLMNIdentity.Value = plmnID
	uli.UserLocationInformationNR.NRCGI.NRCellIdentity.Value = cell
	uli.UserLocationInformationNR.TAI.PLMNIdentity.Value = plmnID
	uli.UserLocationInformationNR.TAI.TAC.Value = tac
	return uli
}

// BuildInitialUEMessage bỏ lá thư NAS đầu tiên của UE vào phong bì InitialUEMessage (TS 38.413 §9.2.5.1).
// ranUeID: số hiệu gNB tự đặt cho UE này.
func BuildInitialUEMessage(ranUeID int64, nasPdu []byte) ([]byte, error) {
	pdu := ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentInitiatingMessage}
	pdu.InitiatingMessage = new(ngapType.InitiatingMessage)
	im := pdu.InitiatingMessage
	im.ProcedureCode.Value = ngapType.ProcedureCodeInitialUEMessage
	im.Criticality.Value = ngapType.CriticalityPresentIgnore
	im.Value.Present = ngapType.InitiatingMessagePresentInitialUEMessage
	im.Value.InitialUEMessage = new(ngapType.InitialUEMessage)
	ies := &im.Value.InitialUEMessage.ProtocolIEs

	// Ô 0: RAN-UE-NGAP-ID
	ie := ngapType.InitialUEMessageIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDRANUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.InitialUEMessageIEsPresentRANUENGAPID
	ie.Value.RANUENGAPID = &ngapType.RANUENGAPID{Value: ranUeID}
	ies.List = append(ies.List, ie)

	// Ô 1: NAS-PDU (lá thư của UE)
	ie = ngapType.InitialUEMessageIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDNASPDU
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.InitialUEMessageIEsPresentNASPDU
	ie.Value.NASPDU = &ngapType.NASPDU{Value: nasPdu}
	ies.List = append(ies.List, ie)

	// Ô 2: UserLocationInformation
	ie = ngapType.InitialUEMessageIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDUserLocationInformation
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.InitialUEMessageIEsPresentUserLocationInformation
	ie.Value.UserLocationInformation = userLocation()
	ies.List = append(ies.List, ie)

	// Ô 3: RRCEstablishmentCause = mo-Signalling (UE kết nối để gửi báo hiệu)
	ie = ngapType.InitialUEMessageIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDRRCEstablishmentCause
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.InitialUEMessageIEsPresentRRCEstablishmentCause
	ie.Value.RRCEstablishmentCause = &ngapType.RRCEstablishmentCause{Value: ngapType.RRCEstablishmentCausePresentMoSignalling}
	ies.List = append(ies.List, ie)

	// Ô 4: UEContextRequest = requested (xin AMF tạo context cho UE ngay)
	ie = ngapType.InitialUEMessageIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDUEContextRequest
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.InitialUEMessageIEsPresentUEContextRequest
	ie.Value.UEContextRequest = &ngapType.UEContextRequest{Value: ngapType.UEContextRequestPresentRequested}
	ies.List = append(ies.List, ie)

	return ngap.Encoder(pdu)
}

// BuildUplinkNASTransport: từ lá thư thứ 2 trở đi, gNB dùng phong bì này (TS 38.413 §9.2.5.3).
// Khác InitialUEMessage: có thêm AMF-UE-NGAP-ID vì giờ AMF đã đặt số hiệu cho UE.
func BuildUplinkNASTransport(amfUeID, ranUeID int64, nasPdu []byte) ([]byte, error) {
	pdu := ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentInitiatingMessage}
	pdu.InitiatingMessage = new(ngapType.InitiatingMessage)
	im := pdu.InitiatingMessage
	im.ProcedureCode.Value = ngapType.ProcedureCodeUplinkNASTransport
	im.Criticality.Value = ngapType.CriticalityPresentIgnore
	im.Value.Present = ngapType.InitiatingMessagePresentUplinkNASTransport
	im.Value.UplinkNASTransport = new(ngapType.UplinkNASTransport)
	ies := &im.Value.UplinkNASTransport.ProtocolIEs

	// Ô 0: AMF-UE-NGAP-ID (số hiệu AMF đặt, lấy từ DownlinkNASTransport trước đó)
	ie := ngapType.UplinkNASTransportIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDAMFUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.UplinkNASTransportIEsPresentAMFUENGAPID
	ie.Value.AMFUENGAPID = &ngapType.AMFUENGAPID{Value: amfUeID}
	ies.List = append(ies.List, ie)

	// Ô 1: RAN-UE-NGAP-ID
	ie = ngapType.UplinkNASTransportIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDRANUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.UplinkNASTransportIEsPresentRANUENGAPID
	ie.Value.RANUENGAPID = &ngapType.RANUENGAPID{Value: ranUeID}
	ies.List = append(ies.List, ie)

	// Ô 2: NAS-PDU
	ie = ngapType.UplinkNASTransportIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDNASPDU
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.UplinkNASTransportIEsPresentNASPDU
	ie.Value.NASPDU = &ngapType.NASPDU{Value: nasPdu}
	ies.List = append(ies.List, ie)

	// Ô 3: UserLocationInformation
	ie = ngapType.UplinkNASTransportIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDUserLocationInformation
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.UplinkNASTransportIEsPresentUserLocationInformation
	ie.Value.UserLocationInformation = userLocation()
	ies.List = append(ies.List, ie)

	return ngap.Encoder(pdu)
}

// DownlinkNAS là những gì gNB cần lấy ra từ phong bì DownlinkNASTransport.
type DownlinkNAS struct {
	AmfUeID int64  // số hiệu AMF đặt cho UE (gNB phải nhớ để gửi các bản tin sau)
	RanUeID int64  // số hiệu gNB đã đặt (để biết thư này của UE nào)
	NasPdu  []byte // lá thư NAS chuyển cho UE
}

// ParseDownlinkNAS bóc phong bì DownlinkNASTransport (TS 38.413 §9.2.5.2), lấy 2 số hiệu và lá thư NAS.
func ParseDownlinkNAS(data []byte) (*DownlinkNAS, error) {
	pdu, err := ngap.Decoder(data)
	if err != nil {
		return nil, fmt.Errorf("không giải mã được NGAP: %w", err)
	}
	if pdu.Present != ngapType.NGAPPDUPresentInitiatingMessage ||
		pdu.InitiatingMessage.ProcedureCode.Value != ngapType.ProcedureCodeDownlinkNASTransport {
		return nil, fmt.Errorf("không phải DownlinkNASTransport (loại %d)", pdu.Present)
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
		return nil, fmt.Errorf("DownlinkNASTransport không có NAS-PDU")
	}
	return out, nil
}
