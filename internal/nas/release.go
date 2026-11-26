package nas

// Module 13: kết thúc vòng đời UE (TS 24.501)
//   - PDU Session Release (5GSM, §6.4.3 UE yêu cầu giải phóng phiên):
//       UE → SMF: PDU session release request  (2E psi pti D1 | 59 cause)
//       SMF → UE: PDU session release command  (2E psi pti D3 | cause ...)
//       UE → SMF: PDU session release complete (2E psi pti D4)
//   - De-registration do UE khởi xướng (5GMM, §5.5.2.2):
//       UE → AMF: Deregistration request  (7E 00 45 | ngKSI + kiểu huỷ | 5GS mobile identity)
//       AMF → UE: Deregistration accept   (7E 00 46)

const (
	MsgPduRelRequest  = 0xD1
	MsgPduRelReject   = 0xD2
	MsgPduRelCommand  = 0xD3
	MsgPduRelComplete = 0xD4

	MsgDeregRequestUE = 0x45 // Deregistration request (UE originating)
	MsgDeregAcceptUE  = 0x46 // Deregistration accept  (UE originating)

	IEI5GSMCause    = 0x59
	Cause5GSMRegDea = 0x24 // #36 regular deactivation: UE tự tắt phiên bình thường
	IEI5GGUTI       = 0x77
)

// BuildPduSessionReleaseRequest: 2E | PSI | PTI | D1 | 59 24  (lý do #36: tắt phiên bình thường)
func BuildPduSessionReleaseRequest(psi, pti byte) []byte {
	return []byte{EPD5GSM, psi, pti, MsgPduRelRequest, IEI5GSMCause, Cause5GSMRegDea}
}

// BuildPduSessionReleaseComplete: 2E | PSI | PTI | D4
func BuildPduSessionReleaseComplete(psi, pti byte) []byte {
	return []byte{EPD5GSM, psi, pti, MsgPduRelComplete}
}

// BuildULNasTransportSM: UL NAS Transport chỉ chở thư 5GSM của một phiên ĐÃ CÓ
// (release request/complete) nên không cần request type, slice, DNN như lúc xin phiên mới.
//
//	7E 00 67 | 01 | 00 LL <thư 5GSM> | 12 PSI
func BuildULNasTransportSM(psi byte, sm []byte) []byte {
	msg := []byte{EPD5GMM, SecHeaderPlain, MsgULNasTransport, PayloadN1SM}
	msg = append(msg, byte(len(sm)>>8), byte(len(sm)))
	msg = append(msg, sm...)
	return append(msg, IEIPduSessionID, psi)
}

// BuildDeregistrationRequest: 7E 00 45 | [ngKSI | 0 0 01] | LV-E danh tính
//
//	nửa thấp 0001: bit 4 switch-off = 0 (UE muốn nhận Accept), bit 3 re-registration = 0,
//	               2 bit cuối 01 = huỷ đăng ký trên truy nhập 3GPP
//	danh tính: 5G-GUTI mạng đã cấp trong Registration Accept (nếu có), không thì SUCI
func BuildDeregistrationRequest(ngKSI byte, identity []byte) []byte {
	msg := []byte{EPD5GMM, SecHeaderPlain, MsgDeregRequestUE, ngKSI<<4 | 0x01}
	msg = append(msg, byte(len(identity)>>8), byte(len(identity)))
	return append(msg, identity...)
}

// ParseGUTI lấy giá trị ô 5G-GUTI (IEI 77) trong Registration Accept.
//
//	7E 00 42 | 5GS registration result (LV) | 77 00 0B <GUTI 11 byte> | ...
//
// 5G-GUTI là ô tuỳ chọn ĐẦU TIÊN của Registration Accept nên chỉ cần nhìn ngay sau ô kết quả.
func ParseGUTI(regAccept []byte) []byte {
	if len(regAccept) < 5 {
		return nil
	}
	p := 4 + int(regAccept[3]) // bỏ qua 5GS registration result (LV)
	if p+3 <= len(regAccept) && regAccept[p] == IEI5GGUTI {
		l := int(regAccept[p+1])<<8 | int(regAccept[p+2])
		if p+3+l <= len(regAccept) {
			return regAccept[p+3 : p+3+l]
		}
	}
	return nil
}

// SUCIFromRegRequest lấy lại ô danh tính SUCI (LV-E ở byte 4) từ Registration Request đã gửi.
func SUCIFromRegRequest(reg []byte) []byte {
	if len(reg) < 6 {
		return nil
	}
	l := int(reg[4])<<8 | int(reg[5])
	if 6+l > len(reg) {
		return nil
	}
	return reg[6 : 6+l]
}
