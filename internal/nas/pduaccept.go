package nas

import (
	"fmt"
	"net"
)

const IEIPduAddress = 0x29

// PduAccept: những gì UE cần từ PDU session establishment accept (TS 24.501 §8.3.2)
type PduAccept struct {
	SessionID   byte
	SessionType byte   // 1 = IPv4
	SSCMode     byte   // 1 = giữ nguyên IP khi di chuyển
	IP          net.IP // ⭐ IP SMF cấp cho UE (ô PDU address)
}

// ParsePduAccept đọc tay thư 5GSM:
//
//	2E PSI PTI C2 | [SSC mode | PDU type] | QoS rules (LV-E) | Session-AMBR (LV) | các IE tuỳ chọn...
//	                                                                               └ 29 05 01 0A 3C 00 01 = IPv4 10.60.0.1
func ParsePduAccept(sm []byte) (*PduAccept, error) {
	if len(sm) < 8 || sm[0] != EPD5GSM || sm[3] != MsgPduEstAccept {
		return nil, fmt.Errorf("không phải PDU session establishment accept")
	}
	a := &PduAccept{
		SessionID:   sm[1],
		SSCMode:     sm[4] >> 4,   // nửa cao
		SessionType: sm[4] & 0x07, // nửa thấp
	}

	p := 5
	p += 2 + (int(sm[p])<<8 | int(sm[p+1])) // Authorized QoS rules: LV-E (độ dài 2 byte) → bỏ qua
	p += 1 + int(sm[p])                     // Session-AMBR: LV (độ dài 1 byte) → bỏ qua

	for p < len(sm) {
		iei := sm[p]
		switch {
		case iei >= 0x80: // IE nửa byte (ví dụ Always-on): 1 byte
			p++
		case iei == 0x79 || iei == 0x7B || iei == 0x75 || iei == 0x78: // TLV-E: độ dài 2 byte
			p += 3 + (int(sm[p+1])<<8 | int(sm[p+2]))
		default: // TLV: độ dài 1 byte
			l := int(sm[p+1])
			if iei == IEIPduAddress && l >= 5 && sm[p+2]&0x07 == 1 { // loại 1 = IPv4
				a.IP = net.IPv4(sm[p+3], sm[p+4], sm[p+5], sm[p+6]).To4()
			}
			p += 2 + l
		}
	}
	if a.IP == nil {
		return nil, fmt.Errorf("PDU accept không có PDU address IPv4")
	}
	return a, nil
}
