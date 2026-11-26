package nas

import "fmt"

// 5GMM: bản tin "vận chuyển" thư 5GSM giữa UE và SMF, đi xuyên qua AMF (TS 24.501 §8.2.10, §8.2.11)
const (
	MsgULNasTransport = 0x67
	MsgDLNasTransport = 0x68
	PayloadN1SM       = 0x01 // payload container type: thư 5GSM (quản lý phiên)
	IEIPduSessionID   = 0x12
	IEIRequestType    = 0x8 // IE nửa byte
	IEISNSSAI         = 0x22
	IEIDNN            = 0x25
)

// 5GSM: thư quản lý phiên, người nhận thật sự là SMF (TS 24.501 §8.3)
const (
	EPD5GSM          = 0x2E
	MsgPduEstRequest = 0xC1
	MsgPduEstAccept  = 0xC2
	MsgPduEstReject  = 0xC3
)

// BuildPduSessionEstablishmentRequest: lá thư 5GSM gửi SMF (TS 24.501 §8.3.1)
//
//	2E | PDU session ID | PTI | C1 | integrity max data rate (2 byte) | 9- PDU session type | A- SSC mode
func BuildPduSessionEstablishmentRequest(psi, pti byte) []byte {
	return []byte{
		EPD5GSM, psi, pti, MsgPduEstRequest,
		0xFF, 0xFF, // integrity protection max data rate: full rate (cả uplink và downlink)
		0x91, // IEI 9 | PDU session type 1 = IPv4
		0xA1, // IEI A | SSC mode 1 (giữ nguyên IP khi di chuyển)
	}
}

// EncodeDNN: "internet" → 08 'i' 'n' 't' 'e' 'r' 'n' 'e' 't'  (dạng nhãn DNS: độ dài + chữ)
func EncodeDNN(dnn string) []byte {
	return append([]byte{byte(len(dnn))}, dnn...)
}

// BuildULNasTransport: phong bì 5GMM chở thư 5GSM tới AMF; AMF đọc các IE phía sau để biết chuyển cho SMF nào.
//
//	7E 00 67 | 01 | 00 LL <thư 5GSM> | 12 PSI | 81 | 22 04 SST SD | 25 LL DNN
func BuildULNasTransport(psi byte, smMsg []byte, sst byte, sd []byte, dnn string) []byte {
	msg := []byte{EPD5GMM, SecHeaderPlain, MsgULNasTransport, PayloadN1SM}
	msg = append(msg, byte(len(smMsg)>>8), byte(len(smMsg))) // payload container (LV-E)
	msg = append(msg, smMsg...)
	msg = append(msg, IEIPduSessionID, psi)  // PDU session ID
	msg = append(msg, IEIRequestType<<4|0x1) // request type 1 = initial request
	msg = append(msg, IEISNSSAI, byte(1+len(sd)), sst)
	msg = append(msg, sd...)
	d := EncodeDNN(dnn)
	msg = append(msg, IEIDNN, byte(len(d)))
	return append(msg, d...)
}

// ExtractN1SM: bóc thư 5GSM ra khỏi DL NAS transport (7E 00 68 | 01 | 00 LL <thư 5GSM> | ...)
func ExtractN1SM(plain []byte) ([]byte, error) {
	if len(plain) < 6 || plain[2] != MsgDLNasTransport {
		return nil, fmt.Errorf("không phải DL NAS transport")
	}
	l := int(plain[4])<<8 | int(plain[5])
	if 6+l > len(plain) {
		return nil, fmt.Errorf("payload container bị cắt")
	}
	return plain[6 : 6+l], nil
}

// SMMessageName: tên thư 5GSM
func SMMessageName(sm []byte) string {
	if len(sm) < 4 || sm[0] != EPD5GSM {
		return "không phải 5GSM"
	}
	switch sm[3] {
	case MsgPduEstRequest:
		return "PDU session establishment request (0xC1)"
	case MsgPduEstAccept:
		return "PDU session establishment accept (0xC2)"
	case MsgPduEstReject:
		return "PDU session establishment reject (0xC3)"
	case MsgPduRelRequest:
		return "PDU session release request (0xD1)"
	case MsgPduRelCommand:
		return "PDU session release command (0xD3)"
	case MsgPduRelComplete:
		return "PDU session release complete (0xD4)"
	}
	return fmt.Sprintf("5GSM message type 0x%02X", sm[3])
}
