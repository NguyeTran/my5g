package gnb

import (
	"encoding/binary"
	"fmt"
	"net"

	"github.com/free5gc/aper"
	"github.com/free5gc/ngap"
	"github.com/free5gc/ngap/ngapType"
)

// Module 12: Xn handover (TS 23.502 §4.9.1.2, TS 38.413 §8.4.4 Path Switch Request).
//
// Xn handover = UE đổi từ gNB nguồn sang gNB đích mà KHÔNG cần AMF điều phối từ đầu:
// hai gNB tự bàn giao UE qua giao diện Xn, xong việc gNB ĐÍCH mới báo AMF
// "UE giờ ở chỗ tôi, hãy chuyển đường hầm downlink sang tôi" bằng PathSwitchRequest.
//
//	gNB đích → AMF : PathSwitchRequest  (đầu hầm mới phía gNB đích: IP + DL TEID)
//	AMF → SMF → UPF: sửa FAR downlink sang gNB đích (PFCP Session Modification)
//	AMF → gNB đích : PathSwitchRequestAcknowledge (đầu hầm phía UPF + khoá NH/NCC mới)
//
// UE giữ nguyên IP và PDU Session, chỉ "ống" dưới đất được nối lại sang trạm mới.

// Cell của gNB2: NR Cell Identity 0x000000020 (khác cell của gNB1)
var nrCellID2 = aper.BitString{Bytes: []byte{0x00, 0x00, 0x00, 0x02, 0x00}, BitLength: 36}

// BuildPathSwitchRequest: gNB đích báo AMF nhận UE (TS 38.413 §9.2.3.8).
//   - newRanUeID   : số hiệu gNB ĐÍCH tự đặt cho UE
//   - srcAmfUeID   : số hiệu AMF đã đặt cho UE (khi còn ở gNB nguồn), để AMF tìm đúng UE
//   - t            : đường hầm mới, GnbIP/DlTEID là của gNB đích
func BuildPathSwitchRequest(srcAmfUeID, newRanUeID int64, t Tunnel) ([]byte, error) {
	// ----- 1. Transfer cho SMF: đầu hầm downlink mới + các luồng QoS gNB đích nhận -----
	var tr ngapType.PathSwitchRequestTransfer
	tr.DLNGUUPTNLInformation.Present = ngapType.UPTransportLayerInformationPresentGTPTunnel
	tr.DLNGUUPTNLInformation.GTPTunnel = new(ngapType.GTPTunnel)
	gtp := tr.DLNGUUPTNLInformation.GTPTunnel
	ip4 := t.GnbIP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("IP gNB đích phải là IPv4")
	}
	gtp.TransportLayerAddress.Value = aper.BitString{Bytes: ip4, BitLength: 32}
	teid := make([]byte, 4)
	binary.BigEndian.PutUint32(teid, t.DlTEID)
	gtp.GTPTEID.Value = teid
	for _, q := range t.QFIs {
		tr.QosFlowAcceptedList.List = append(tr.QosFlowAcceptedList.List,
			ngapType.QosFlowAcceptedItem{QosFlowIdentifier: ngapType.QosFlowIdentifier{Value: q}})
	}
	trBytes, err := aper.MarshalWithParams(tr, "valueExt")
	if err != nil {
		return nil, fmt.Errorf("không mã hoá được PathSwitchRequestTransfer: %w", err)
	}

	// ----- 2. Vỏ NGAP: InitiatingMessage, thủ tục PathSwitchRequest -----
	pdu := ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentInitiatingMessage}
	pdu.InitiatingMessage = new(ngapType.InitiatingMessage)
	im := pdu.InitiatingMessage
	im.ProcedureCode.Value = ngapType.ProcedureCodePathSwitchRequest
	im.Criticality.Value = ngapType.CriticalityPresentReject
	im.Value.Present = ngapType.InitiatingMessagePresentPathSwitchRequest
	im.Value.PathSwitchRequest = new(ngapType.PathSwitchRequest)
	ies := &im.Value.PathSwitchRequest.ProtocolIEs

	// Ô 1: RAN-UE-NGAP-ID mới (do gNB đích đặt)
	ie := ngapType.PathSwitchRequestIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDRANUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.PathSwitchRequestIEsPresentRANUENGAPID
	ie.Value.RANUENGAPID = &ngapType.RANUENGAPID{Value: newRanUeID}
	ies.List = append(ies.List, ie)

	// Ô 2: Source AMF-UE-NGAP-ID: số hiệu AMF đặt cho UE lúc còn ở gNB nguồn
	ie = ngapType.PathSwitchRequestIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDSourceAMFUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.PathSwitchRequestIEsPresentSourceAMFUENGAPID
	ie.Value.SourceAMFUENGAPID = &ngapType.AMFUENGAPID{Value: srcAmfUeID}
	ies.List = append(ies.List, ie)

	// Ô 3: vị trí mới của UE (cell của gNB2)
	ie = ngapType.PathSwitchRequestIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDUserLocationInformation
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.PathSwitchRequestIEsPresentUserLocationInformation
	ie.Value.UserLocationInformation = userLocationCell(nrCellID2)
	ies.List = append(ies.List, ie)

	// Ô 4: UE Security Capabilities (bắt buộc theo chuẩn): mỗi bit là một thuật toán
	//   E0 00 = 1110 0000 ...: hỗ trợ thuật toán 1, 2, 3 (NEA0/NIA0 luôn có, không cần bit)
	ie = ngapType.PathSwitchRequestIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDUESecurityCapabilities
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.PathSwitchRequestIEsPresentUESecurityCapabilities
	ie.Value.UESecurityCapabilities = new(ngapType.UESecurityCapabilities)
	sc := ie.Value.UESecurityCapabilities
	algs := aper.BitString{Bytes: []byte{0xE0, 0x00}, BitLength: 16}
	sc.NRencryptionAlgorithms.Value = algs
	sc.NRintegrityProtectionAlgorithms.Value = algs
	sc.EUTRAencryptionAlgorithms.Value = algs
	sc.EUTRAintegrityProtectionAlgorithms.Value = algs
	ies.List = append(ies.List, ie)

	// Ô 5: danh sách PDU Session cần chuyển đường downlink, mỗi phiên kèm Transfer ở trên
	ie = ngapType.PathSwitchRequestIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDPDUSessionResourceToBeSwitchedDLList
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.PathSwitchRequestIEsPresentPDUSessionResourceToBeSwitchedDLList
	ie.Value.PDUSessionResourceToBeSwitchedDLList = new(ngapType.PDUSessionResourceToBeSwitchedDLList)
	item := ngapType.PDUSessionResourceToBeSwitchedDLItem{}
	item.PDUSessionID.Value = t.SessionID
	item.PathSwitchRequestTransfer = trBytes
	ie.Value.PDUSessionResourceToBeSwitchedDLList.List = append(ie.Value.PDUSessionResourceToBeSwitchedDLList.List, item)
	ies.List = append(ies.List, ie)

	return ngap.Encoder(pdu)
}

// PathSwitchResult: những gì gNB đích lấy từ PathSwitchRequestAcknowledge.
type PathSwitchResult struct {
	AmfUeID int64
	RanUeID int64
	NCC     int64             // Next hop Chaining Count: dùng để tạo khoá radio mới cho UE ở gNB đích
	Ul      []PDUSessionSetup // đầu hầm uplink (phía UPF) của từng phiên sau khi chuyển
}

// ParsePathSwitchReply đọc trả lời của AMF: Acknowledge → kết quả; Failure → lỗi.
func ParsePathSwitchReply(data []byte) (*PathSwitchResult, error) {
	pdu, err := ngap.Decoder(data)
	if err != nil {
		return nil, fmt.Errorf("không giải mã được NGAP: %w", err)
	}
	switch pdu.Present {
	case ngapType.NGAPPDUPresentSuccessfulOutcome:
		so := pdu.SuccessfulOutcome
		if so.ProcedureCode.Value != ngapType.ProcedureCodePathSwitchRequest {
			return nil, fmt.Errorf("nhận SuccessfulOutcome thủ tục %d, không phải PathSwitchRequest", so.ProcedureCode.Value)
		}
		r := &PathSwitchResult{}
		for _, ie := range so.Value.PathSwitchRequestAcknowledge.ProtocolIEs.List {
			switch ie.Id.Value {
			case ngapType.ProtocolIEIDAMFUENGAPID:
				r.AmfUeID = ie.Value.AMFUENGAPID.Value
			case ngapType.ProtocolIEIDRANUENGAPID:
				r.RanUeID = ie.Value.RANUENGAPID.Value
			case ngapType.ProtocolIEIDSecurityContext:
				r.NCC = ie.Value.SecurityContext.NextHopChainingCount.Value
			case ngapType.ProtocolIEIDPDUSessionResourceSwitchedList:
				for _, it := range ie.Value.PDUSessionResourceSwitchedList.List {
					s := PDUSessionSetup{ID: it.PDUSessionID.Value}
					var t ngapType.PathSwitchRequestAcknowledgeTransfer
					if err := aper.UnmarshalWithParams(it.PathSwitchRequestAcknowledgeTransfer, &t, "valueExt"); err == nil &&
						t.ULNGUUPTNLInformation != nil && t.ULNGUUPTNLInformation.GTPTunnel != nil {
						g := t.ULNGUUPTNLInformation.GTPTunnel
						s.UpfIP = net.IP(g.TransportLayerAddress.Value.Bytes[:4])
						s.UlTEID = binary.BigEndian.Uint32(g.GTPTEID.Value)
					}
					r.Ul = append(r.Ul, s)
				}
			}
		}
		return r, nil
	case ngapType.NGAPPDUPresentUnsuccessfulOutcome:
		return nil, fmt.Errorf("❌ PathSwitchRequestFailure (AMF từ chối chuyển đường hầm)")
	default:
		return nil, fmt.Errorf("nhận bản tin không mong đợi khi chờ PathSwitch (loại %d)", pdu.Present)
	}
}
