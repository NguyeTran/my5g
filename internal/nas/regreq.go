package nas

import "fmt"

// NAS header values (TS 24.501 §9.2, §9.3, §9.7)
const (
	EPD5GMM          = 0x7E // Extended Protocol Discriminator: 5GMM message
	SecHeaderPlain   = 0x00 // Security header type 0: plain (not protected)
	MsgRegRequest    = 0x41 // Message type: Registration request
	MsgAuthRequest   = 0x56 // Message type: Authentication request
	IEIUESecurityCap = 0x2E // IEI of UE security capability
)

// SliceSD: SD of the slice requested by the UE (SST is always 1). Default 010203 (→ UPF1); flag -sd 112233 selects the UPF2 slice.
var SliceSD = []byte{0x01, 0x02, 0x03}

// EncodePLMN encodes MCC/MNC into 3 BCD bytes.
// Each digit takes one nibble, with the earlier digit in the low nibble.
// For a 2-digit MNC the third digit is replaced by F.   208/93 → 02 F8 39
func EncodePLMN(mcc, mnc string) ([]byte, error) {
	if len(mcc) != 3 || (len(mnc) != 2 && len(mnc) != 3) {
		return nil, fmt.Errorf("MCC must have 3 digits, MNC 2 or 3 digits")
	}
	d := func(c byte) byte { return c - '0' } // character '8' → number 8

	mnc3 := byte(0xF)
	if len(mnc) == 3 {
		mnc3 = d(mnc[2])
	}
	return []byte{
		d(mcc[1])<<4 | d(mcc[0]), // [MCC2 | MCC1]
		mnc3<<4 | d(mcc[2]),      // [MNC3 | MCC3]
		d(mnc[1])<<4 | d(mnc[0]), // [MNC2 | MNC1]
	}, nil
}

// EncodeBCDSwapped encodes a digit string as nibble-swapped BCD:
// each digit pair becomes 1 byte, first digit in the low nibble. Odd length is padded with F.
// "0000000001" → 00 00 00 00 10
func EncodeBCDSwapped(digits string) []byte {
	out := make([]byte, 0, (len(digits)+1)/2)
	for i := 0; i < len(digits); i += 2 {
		lo := digits[i] - '0'
		hi := byte(0xF)
		if i+1 < len(digits) {
			hi = digits[i+1] - '0'
		}
		out = append(out, hi<<4|lo)
	}
	return out
}

// BuildRegistrationRequest builds a NAS Registration Request (plain, unprotected)
// using the SUCI null scheme (SUPI not concealed). TS 24.501 §8.2.6.
//
// full = false: initial message, sent before any keys exist → cleartext IEs only (TS 24.501 §4.4.6).
// full = true : complete message, resent inside Security Mode Complete (integrity protected):
//
//	adds 5GMM capability (required by free5GC) and Requested NSSAI (slices the UE wants to use).
func BuildRegistrationRequest(mcc, mnc, msin string, full bool) ([]byte, error) {
	plmn, err := EncodePLMN(mcc, mnc)
	if err != nil {
		return nil, err
	}

	// --- Header: 3 byte ---
	msg := []byte{EPD5GMM, SecHeaderPlain, MsgRegRequest}

	// --- IE 1 + IE 2 chung 1 byte ---
	// high nibble: ngKSI = 7 (TSC=0, "no key available")
	// low nibble: FOR=1 (follow-on request pending) | 001 = initial registration
	const ngKSI = 0x7
	const regType = 0x8 | 0x1
	msg = append(msg, ngKSI<<4|regType)

	// --- IE 3: 5GS mobile identity = SUCI (TS 24.501 §9.11.3.4) ---
	suci := []byte{0x01}                                   // SUPI format IMSI (000) | identity type SUCI (001)
	suci = append(suci, plmn...)                           // MCC/MNC
	suci = append(suci, 0x00, 0x00)                        // routing indicator "0000"
	suci = append(suci, 0x00)                              // protection scheme 0 = null scheme
	suci = append(suci, 0x00)                              // home network public key id
	suci = append(suci, EncodeBCDSwapped(msin)...)         // MSIN (null scheme: unchanged, BCD encoded only)
	msg = append(msg, byte(len(suci)>>8), byte(len(suci))) // 2-byte length
	msg = append(msg, suci...)

	// --- (complete message only) 5GMM capability, IEI 0x10: 1 byte, 00 = no special features ---
	// Optional IEs must follow the ORDER of the table in TS 24.501 §8.2.6.1: 10 comes before 2E.
	if full {
		msg = append(msg, 0x10, 0x01, 0x00)
	}

	// --- IE 4 (optional): UE security capability, IEI 0x2E ---
	// F0 = algorithms 0,1,2,3 supported. In order: 5G-EA, 5G-IA, EEA (4G), EIA (4G)
	msg = append(msg, IEIUESecurityCap, 0x04, 0xF0, 0xF0, 0xF0, 0xF0)

	// --- (complete message only) Requested NSSAI, IEI 0x2F: list of slices, each in LV format ---
	//   2F 05 | 04 01 01 02 03   = 1 slice: length 4, SST 1, SD 010203
	if full {
		msg = append(msg, 0x2F, 0x05, 0x04, 0x01)
		msg = append(msg, SliceSD...)
	}

	return msg, nil
}

// MessageName returns the name of a (plain) 5GMM message for readable logs.
func MessageName(nasPdu []byte) string {
	if len(nasPdu) < 3 || nasPdu[0] != EPD5GMM {
		return "not 5GMM"
	}
	if sh := nasPdu[1] & 0x0F; sh != SecHeaderPlain {
		// Security-protected message: 7E | sec header | MAC (4 bytes) | SQN (1 byte) | plain message
		// The lab uses NEA0 (null ciphering), so the plain message remains readable.
		if len(nasPdu) < 10 {
			return fmt.Sprintf("protected message (security header %d)", sh)
		}
		return fmt.Sprintf("[protected, header %d] %s", sh, MessageName(nasPdu[7:]))
	}
	names := map[byte]string{
		0x41: "Registration request", 0x42: "Registration accept", 0x43: "Registration complete",
		0x44: "Registration reject", 0x56: "Authentication request", 0x57: "Authentication response",
		0x58: "Authentication reject", 0x59: "Authentication failure", 0x5D: "Security mode command",
		0x5E: "Security mode complete", 0x5B: "Identity request", 0x5C: "Identity response",
		0x54: "Configuration update command", 0x67: "UL NAS transport", 0x68: "DL NAS transport",
		0x45: "Deregistration request", 0x46: "Deregistration accept",
	}
	if n, ok := names[nasPdu[2]]; ok {
		return fmt.Sprintf("%s (0x%02X)", n, nasPdu[2])
	}
	return fmt.Sprintf("message type 0x%02X", nasPdu[2])
}
