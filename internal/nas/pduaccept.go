package nas

import (
	"fmt"
	"net"
)

const IEIPduAddress = 0x29

// PduAccept: what the UE needs from a PDU Session Establishment Accept (TS 24.501 §8.3.2)
type PduAccept struct {
	SessionID   byte
	SessionType byte   // 1 = IPv4
	SSCMode     byte   // 1 = IP address preserved on mobility
	IP          net.IP // ⭐ IP address allocated to the UE by the SMF (PDU address IE)
}

// ParsePduAccept decodes the 5GSM message manually:
//
//	2E PSI PTI C2 | [SSC mode | PDU type] | QoS rules (LV-E) | Session-AMBR (LV) | optional IEs...
//	                                                                               └ 29 05 01 0A 3C 00 01 = IPv4 10.60.0.1
func ParsePduAccept(sm []byte) (*PduAccept, error) {
	if len(sm) < 8 || sm[0] != EPD5GSM || sm[3] != MsgPduEstAccept {
		return nil, fmt.Errorf("not a PDU Session Establishment Accept")
	}
	a := &PduAccept{
		SessionID:   sm[1],
		SSCMode:     sm[4] >> 4,   // high nibble
		SessionType: sm[4] & 0x07, // low nibble
	}

	p := 5
	p += 2 + (int(sm[p])<<8 | int(sm[p+1])) // Authorized QoS rules: LV-E (2-byte length) → skipped
	p += 1 + int(sm[p])                     // Session-AMBR: LV (1-byte length) → skipped

	for p < len(sm) {
		iei := sm[p]
		switch {
		case iei >= 0x80: // half-octet IE (e.g. Always-on): 1 byte
			p++
		case iei == 0x79 || iei == 0x7B || iei == 0x75 || iei == 0x78: // TLV-E: 2-byte length
			p += 3 + (int(sm[p+1])<<8 | int(sm[p+2]))
		default: // TLV: 1-byte length
			l := int(sm[p+1])
			if iei == IEIPduAddress && l >= 5 && sm[p+2]&0x07 == 1 { // type 1 = IPv4
				a.IP = net.IPv4(sm[p+3], sm[p+4], sm[p+5], sm[p+6]).To4()
			}
			p += 2 + l
		}
	}
	if a.IP == nil {
		return nil, fmt.Errorf("PDU accept has no IPv4 PDU address")
	}
	return a, nil
}
