package nas

import (
	"bytes"
	"fmt"

	"my5g/internal/sec"
)

// Security header type (TS 24.501 §9.3.1)
const (
	SecHeaderIntegrity          = 1 // integrity protected
	SecHeaderIntegrityCiphered  = 2 // integrity protected and ciphered
	SecHeaderIntegrityNew       = 3 // integrity protected with a NEW security context (Security Mode Command only)
	SecHeaderIntegrityCipheredN = 4 // integrity protected and ciphered with a NEW security context (Security Mode Complete only)
)

// Protect wraps a plain NAS message into an integrity-protected message:
//
//	7E | sec header | MAC (4 bytes) | SQN (1 byte) | plain message
//
// SQN = low byte of COUNT. The MAC is computed over (SQN | plain message).
// Ciphering: the lab uses NEA0 (null algorithm), so the plain message is unchanged.
func Protect(plain []byte, secHeader byte, count uint32, kNasInt []byte) []byte {
	sqn := byte(count)
	body := append([]byte{sqn}, plain...)
	mac := sec.NIA2(kNasInt, count, sec.BearerNAS3GPP, sec.DirUplink, body)

	out := []byte{EPD5GMM, secHeader}
	out = append(out, mac...)
	return append(out, body...)
}

// Unprotect verifies the MAC of a downlink message from the network and returns the plain message.
// The downlink COUNT is taken from the SQN byte in the message (short lab runs, so no overflow handling).
func Unprotect(msg []byte, kNasInt []byte) ([]byte, error) {
	if len(msg) < 8 {
		return nil, fmt.Errorf("protected message too short")
	}
	macRecv, sqn, plain := msg[2:6], msg[6], msg[7:]
	macCalc := sec.NIA2(kNasInt, uint32(sqn), sec.BearerNAS3GPP, sec.DirDownlink, msg[6:])
	if !bytes.Equal(macRecv, macCalc) {
		return nil, fmt.Errorf("NAS MAC mismatch: received % X, computed % X", macRecv, macCalc)
	}
	return plain, nil
}
