// Package gtp: GTP-U encapsulation/decapsulation, the envelope for user data on N3 (gNB ↔ UPF).
// TS 29.281 (GTPv1-U) and TS 38.415 (PDU Session Container).
package gtp

import (
	"encoding/binary"
	"fmt"
)

const (
	Port         = 2152 // standard GTP-U UDP port
	MsgEchoReq   = 0x01
	MsgEchoResp  = 0x02
	MsgGPDU      = 0xFF // G-PDU: user-data packet
	extPDUSessCt = 0x85 // extension header type: PDU Session Container
)

// Encap encapsulates a UE IP packet into an uplink GTP-U packet (16-byte header + IP packet):
//
//	34 | FF | LL LL | TEID TEID TEID TEID | 00 00 | 00 | 85 | 01 | 10 | QFI | 00 | <IP packet>
//	│    │    │       │                     │       │    │    │    │    │     └ no next extension
//	│    │    │       │                     │       │    │    │    │    └ QFI: QoS flow
//	│    │    │       │                     │       │    │    │    └ 1<<4: UL PDU SESSION INFORMATION
//	│    │    │       │                     │       │    │    └ extension length: 1 × 4 bytes
//	│    │    │       │                     │       │    └ next extension type: PDU Session Container
//	│    │    │       │                     │       └ N-PDU number (unused)
//	│    │    │       │                     └ sequence number (unused)
//	│    │    │       └ TEID: UPF-side tunnel ID (UL TEID, received in Module 7)
//	│    │    └ length of everything after the first 8 bytes
//	│    └ message type: G-PDU (data)
//	└ 0011 0100: version 1, PT=1 (GTP), E=1 (extension header present)
func Encap(teid uint32, qfi byte, ipPacket []byte) []byte {
	pkt := make([]byte, 16, 16+len(ipPacket))
	pkt[0] = 0x34
	pkt[1] = MsgGPDU
	binary.BigEndian.PutUint16(pkt[2:4], uint16(8+len(ipPacket))) // 8 optional bytes + IP packet
	binary.BigEndian.PutUint32(pkt[4:8], teid)
	// pkt[8:11] = 00 00 00 (sequence, N-PDU)
	pkt[11] = extPDUSessCt
	pkt[12] = 0x01 // extension length (in 4-byte units)
	pkt[13] = 0x10 // PDU type 1 = UL PDU SESSION INFORMATION
	pkt[14] = qfi & 0x3F
	pkt[15] = 0x00 // no further extensions
	return append(pkt, ipPacket...)
}

// Decap decapsulates a GTP-U packet from the UPF: returns the TEID, message type and inner payload.
func Decap(pkt []byte) (teid uint32, msgType byte, payload []byte, err error) {
	if len(pkt) < 8 {
		return 0, 0, nil, fmt.Errorf("GTP-U packet too short")
	}
	flags := pkt[0]
	if flags>>5 != 1 {
		return 0, 0, nil, fmt.Errorf("not GTPv1")
	}
	msgType = pkt[1]
	length := int(binary.BigEndian.Uint16(pkt[2:4]))
	teid = binary.BigEndian.Uint32(pkt[4:8])
	if 8+length > len(pkt) {
		return 0, 0, nil, fmt.Errorf("invalid GTP-U length")
	}
	end := 8 + length
	off := 8

	// If any of E (extension), S (sequence) or PN (N-PDU) is set, 4 extra bytes follow
	if flags&0x07 != 0 {
		next := pkt[11]
		off = 12
		// Skip each extension header in turn: [length ×4 bytes] ... [next extension type]
		for flags&0x04 != 0 && next != 0 {
			if off >= end {
				return 0, 0, nil, fmt.Errorf("truncated extension header")
			}
			extLen := int(pkt[off]) * 4
			if extLen == 0 || off+extLen > end {
				return 0, 0, nil, fmt.Errorf("invalid extension header length")
			}
			next = pkt[off+extLen-1]
			off += extLen
		}
	}
	return teid, msgType, pkt[off:end], nil
}
