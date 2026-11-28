package nas

import "fmt"

const (
	MsgAuthResponse   = 0x57
	MsgAuthFailure    = 0x59
	IEIRand           = 0x21 // Authentication parameter RAND (TV, 16 byte)
	IEIAutn           = 0x20 // Authentication parameter AUTN (TLV)
	IEIAuthRespParam  = 0x2D // Authentication response parameter (TLV) = RES*
	IEIAuthFailParam  = 0x30 // Authentication failure parameter (AUTS)
	Cause5GMMMacFail  = 0x14 // #20 MAC failure
	Cause5GMMSyncFail = 0x15 // #21 Synch failure
)

// AuthRequest: what the UE needs from an Authentication Request (TS 24.501 §8.2.1)
type AuthRequest struct {
	NgKSI byte   // key set identifier the AMF wants to use (0..6)
	ABBA  []byte // parameter used when deriving K_AMF
	RAND  []byte // 16 bytes: random challenge
	AUTN  []byte // 16 bytes: (SQN ⊕ AK) || AMF || MAC-A  = proof that the network is genuine
}

// ParseAuthRequest decodes the message manually:
//
//	7E 00 56 | ngKSI | ABBA (LV) | [21 RAND(16)] | [20 10 AUTN(16)] | ...
func ParseAuthRequest(msg []byte) (*AuthRequest, error) {
	if len(msg) < 6 || msg[0] != EPD5GMM || msg[2] != MsgAuthRequest {
		return nil, fmt.Errorf("not an Authentication Request")
	}
	r := &AuthRequest{NgKSI: msg[3] & 0x07} // low nibble: ngKSI (bit 4 is TSC), high nibble is spare

	// ABBA: LV format = 1 length byte + value
	p := 4
	abbaLen := int(msg[p])
	if p+1+abbaLen > len(msg) {
		return nil, fmt.Errorf("truncated ABBA")
	}
	r.ABBA = msg[p+1 : p+1+abbaLen]
	p += 1 + abbaLen

	// Optional IEs: read one by one by IEI
	for p < len(msg) {
		switch msg[p] {
		case IEIRand: // TV: tag + 16 bytes (fixed length, so no length byte)
			if p+17 > len(msg) {
				return nil, fmt.Errorf("truncated RAND")
			}
			r.RAND = msg[p+1 : p+17]
			p += 17
		case IEIAutn: // TLV: tag + length + value
			l := int(msg[p+1])
			if p+2+l > len(msg) {
				return nil, fmt.Errorf("truncated AUTN")
			}
			r.AUTN = msg[p+2 : p+2+l]
			p += 2 + l
		default: // IE not needed (e.g. EAP): assume TLV and skip it
			if p+1 >= len(msg) {
				p = len(msg)
				break
			}
			p += 2 + int(msg[p+1])
		}
	}
	if len(r.RAND) != 16 || len(r.AUTN) != 16 {
		return nil, fmt.Errorf("missing RAND or AUTN")
	}
	return r, nil
}

// BuildAuthResponse: 7E 00 57 | 2D 10 | RES*(16)      (TS 24.501 §8.2.2)
func BuildAuthResponse(resStar []byte) []byte {
	msg := []byte{EPD5GMM, SecHeaderPlain, MsgAuthResponse, IEIAuthRespParam, byte(len(resStar))}
	return append(msg, resStar...)
}

// BuildAuthFailure: 7E 00 59 | cause | (AUTS on synch failure)   (TS 24.501 §8.2.4)
func BuildAuthFailure(cause byte) []byte {
	return []byte{EPD5GMM, SecHeaderPlain, MsgAuthFailure, cause}
}
