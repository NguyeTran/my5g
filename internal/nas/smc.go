package nas

import "fmt"

const (
	MsgSecModeCommand  = 0x5D
	MsgSecModeComplete = 0x5E
	MsgRegAccept       = 0x42
	MsgRegComplete     = 0x43
	MsgConfigUpdCmd    = 0x54
	IEIImeisv          = 0x77 // 5GS mobile identity (IMEISV), TLV-E
	IEINasContainer    = 0x71 // NAS message container, TLV-E
	IEIAdditional5GSec = 0x36 // Additional 5G security information
)

// SecModeCommand: những gì UE cần lấy từ Security mode command (TS 24.501 §8.2.25)
type SecModeCommand struct {
	CipherAlg      byte // NEA: 0 = NEA0 (không mã hoá), 2 = NEA2 (AES)
	IntegAlg       byte // NIA: 2 = NIA2 (AES-CMAC)
	NgKSI          byte
	ImeisvRequest  bool // mạng muốn biết IMEISV (số hiệu máy)
	ResendRegister bool // RINMR: mạng muốn UE gửi lại nguyên Registration Request
}

// ParseSecModeCommand đọc bản tin gốc (đã bỏ phần bọc bảo mật):
//
//	7E 00 5D | thuật toán | ngKSI | UE security capability (LV) | các IE tuỳ chọn
func ParseSecModeCommand(plain []byte) (*SecModeCommand, error) {
	if len(plain) < 6 || plain[2] != MsgSecModeCommand {
		return nil, fmt.Errorf("không phải Security mode command")
	}
	c := &SecModeCommand{
		CipherAlg: plain[3] >> 4,   // nửa cao: thuật toán mã hoá
		IntegAlg:  plain[3] & 0x0F, // nửa thấp: thuật toán chữ ký
		NgKSI:     plain[4] & 0x07,
	}
	p := 5 + 1 + int(plain[5]) // bỏ qua "replayed UE security capability" (LV)

	for p < len(plain) {
		iei := plain[p]
		switch {
		case iei>>4 == 0xE: // IMEISV request: IE nửa byte, nhãn E
			c.ImeisvRequest = iei&0x07 == 1
			p++
		case iei == IEIAdditional5GSec: // TLV: bit RINMR = bit 2 của byte giá trị
			c.ResendRegister = plain[p+2]&0x02 != 0
			p += 2 + int(plain[p+1])
		case iei>>4 >= 0x8: // các IE nửa byte khác (Type 1): 1 byte
			p++
		default: // các IE TLV khác: bỏ qua
			p += 2 + int(plain[p+1])
		}
	}
	return c, nil
}

// EncodeIMEISV: IMEISV 16 chữ số → 9 byte (5GS mobile identity, loại 5 = IMEISV)
//
//	byte đầu: [chữ số 1 | 0 (số chữ số chẵn) | 101], sau đó các cặp chữ số đảo, thiếu thì F.
func EncodeIMEISV(imeisv string) []byte {
	first := (imeisv[0]-'0')<<4 | 0x05
	return append([]byte{first}, EncodeBCDSwapped(imeisv[1:])...)
}

// BuildSecModeComplete: 7E 00 5E | [77 00 09 IMEISV] | [71 00 LL <Registration Request>]
func BuildSecModeComplete(imeisv string, regRequest []byte) []byte {
	msg := []byte{EPD5GMM, SecHeaderPlain, MsgSecModeComplete}
	if imeisv != "" {
		id := EncodeIMEISV(imeisv)
		msg = append(msg, IEIImeisv, byte(len(id)>>8), byte(len(id)))
		msg = append(msg, id...)
	}
	if regRequest != nil {
		msg = append(msg, IEINasContainer, byte(len(regRequest)>>8), byte(len(regRequest)))
		msg = append(msg, regRequest...)
	}
	return msg
}

// BuildRegistrationComplete: 7E 00 43 (không có IE nào)
func BuildRegistrationComplete() []byte {
	return []byte{EPD5GMM, SecHeaderPlain, MsgRegComplete}
}
