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

// SecModeCommand: what the UE needs from a Security Mode Command (TS 24.501 §8.2.25)
type SecModeCommand struct {
	CipherAlg      byte // NEA: 0 = NEA0 (null ciphering), 2 = NEA2 (AES)
	IntegAlg       byte // NIA: 2 = NIA2 (AES-CMAC)
	NgKSI          byte
	ImeisvRequest  bool // the network requests the IMEISV (device identity)
	ResendRegister bool // RINMR: the network wants the UE to resend the full Registration Request
}

// ParseSecModeCommand decodes the plain message (security wrapper already removed):
//
//	7E 00 5D | algorithms | ngKSI | UE security capability (LV) | optional IEs
func ParseSecModeCommand(plain []byte) (*SecModeCommand, error) {
	if len(plain) < 6 || plain[2] != MsgSecModeCommand {
		return nil, fmt.Errorf("not a Security Mode Command")
	}
	c := &SecModeCommand{
		CipherAlg: plain[3] >> 4,   // high nibble: ciphering algorithm
		IntegAlg:  plain[3] & 0x0F, // low nibble: integrity algorithm
		NgKSI:     plain[4] & 0x07,
	}
	p := 5 + 1 + int(plain[5]) // skip "replayed UE security capability" (LV)

	for p < len(plain) {
		iei := plain[p]
		switch {
		case iei>>4 == 0xE: // IMEISV request: half-octet IE, tag E
			c.ImeisvRequest = iei&0x07 == 1
			p++
		case iei == IEIAdditional5GSec: // TLV: RINMR = bit 2 of the value byte
			c.ResendRegister = plain[p+2]&0x02 != 0
			p += 2 + int(plain[p+1])
		case iei>>4 >= 0x8: // other half-octet (Type 1) IEs: 1 byte
			p++
		default: // other TLV IEs: skipped
			p += 2 + int(plain[p+1])
		}
	}
	return c, nil
}

// EncodeIMEISV: 16-digit IMEISV → 9 bytes (5GS mobile identity, type 5 = IMEISV)
//
//	first byte: [digit 1 | 0 (even number of digits) | 101], then nibble-swapped digit pairs, padded with F.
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

// BuildRegistrationComplete: 7E 00 43 (no IEs)
func BuildRegistrationComplete() []byte {
	return []byte{EPD5GMM, SecHeaderPlain, MsgRegComplete}
}
