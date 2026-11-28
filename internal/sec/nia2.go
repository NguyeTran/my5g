package sec

import (
	"crypto/aes"
	"encoding/binary"
)

// Direction and bearer used when computing the NAS MAC (TS 33.501 §6.4.3)
const (
	BearerNAS3GPP = 0x01 // free5GC: security.Bearer3GPP
	DirUplink     = 0    // UE → network
	DirDownlink   = 1    // network → UE
)

// CMAC = AES-CMAC (RFC 4493): a 16-byte authentication tag of a message, computed with an AES key.
// Idea: split the message into 16-byte blocks, XOR each into the running state and AES-encrypt it (CBC mode).
// The last block is mixed with subkey K1 or K2 so that messages cannot be forged by concatenation.
func CMAC(key, msg []byte) []byte {
	c, _ := aes.NewCipher(key)

	// Derive the two subkeys K1, K2 from L = AES_K(0^128)
	L := make([]byte, 16)
	c.Encrypt(L, make([]byte, 16))
	k1 := dbl(L)
	k2 := dbl(k1)

	// Number of 16-byte blocks; is the last block complete?
	n := (len(msg) + 15) / 16
	complete := n > 0 && len(msg)%16 == 0
	if n == 0 {
		n = 1
	}

	last := make([]byte, 16)
	if complete {
		copy(last, msg[(n-1)*16:])
		last = xor(last, k1)
	} else {
		rest := msg[(n-1)*16:]
		copy(last, rest)
		last[len(rest)] = 0x80 // padding: a single 1 bit followed by zeros
		last = xor(last, k2)
	}

	x := make([]byte, 16)
	for i := 0; i < n-1; i++ {
		c.Encrypt(x, xor(x, msg[i*16:(i+1)*16]))
	}
	out := make([]byte, 16)
	c.Encrypt(out, xor(x, last))
	return out
}

// dbl: shifts the 16-byte block left by 1 bit; if the bit shifted out is 1, XOR the last byte with 0x87.
func dbl(b []byte) []byte {
	out := make([]byte, 16)
	carry := byte(0)
	for i := 15; i >= 0; i-- {
		out[i] = b[i]<<1 | carry
		carry = b[i] >> 7
	}
	if b[0]&0x80 != 0 {
		out[15] ^= 0x87
	}
	return out
}

// NIA2 = 128-NIA2 (TS 33.501 Annex D.3.1 → TS 33.401 B.2.3): 4-byte MAC of a NAS message.
//
//	CMAC input = COUNT (4 bytes) | BEARER(5 bits) DIRECTION(1 bit) 0...0 (4 bytes) | message
//
// COUNT increments after every message, so the same content sent twice yields two different MACs (replay protection).
func NIA2(kNasInt []byte, count uint32, bearer, direction byte, msg []byte) []byte {
	m := make([]byte, 8, 8+len(msg))
	binary.BigEndian.PutUint32(m[0:4], count)
	m[4] = bearer<<3 | direction<<2
	m = append(m, msg...)
	return CMAC(kNasInt, m)[:4]
}
