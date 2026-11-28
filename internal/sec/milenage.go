// Package sec implements the UE's "SIM" functions: the Milenage algorithm set and key derivation.
package sec

import (
	"crypto/aes"
	"fmt"
)

// Milenage per TS 35.206. Everything is built on a single primitive: AES-128 encryption under the SIM key K.
type Milenage struct {
	k   []byte // secret key K, 16 bytes (known only to the SIM and the operator)
	opc []byte // OPc, 16 bytes (operator constant, already mixed with K)
}

// ComputeOPc: OPc = AES_K(OP) XOR OP. If the operator provisions OP, the SIM derives OPc itself.
func ComputeOPc(k, op []byte) ([]byte, error) {
	enc, err := aesEncrypt(k, op)
	if err != nil {
		return nil, err
	}
	return xor(enc, op), nil
}

func NewMilenage(k, opc []byte) (*Milenage, error) {
	if len(k) != 16 || len(opc) != 16 {
		return nil, fmt.Errorf("K and OPc must be 16 bytes long")
	}
	return &Milenage{k: k, opc: opc}, nil
}

// Output of one Milenage run for a given RAND
type Vectors struct {
	MacA []byte // f1: 8 bytes, network authentication code over SQN+AMF (lets the UE verify the network)
	Res  []byte // f2: 8 bytes, the UE's response
	CK   []byte // f3: 16 bytes, cipher key
	IK   []byte // f4: 16 bytes, integrity key
	AK   []byte // f5: 6 bytes, anonymity key masking SQN in AUTN
}

// Run computes f1..f5. sqn (6 bytes) and amf (2 bytes) are used by f1 only.
func (m *Milenage) Run(rand, sqn, amf []byte) (*Vectors, error) {
	// TEMP = E_K(RAND ⊕ OPc)
	temp, err := aesEncrypt(m.k, xor(rand, m.opc))
	if err != nil {
		return nil, err
	}

	// out(i) = E_K( rot(TEMP ⊕ OPc, r_i) ⊕ c_i ) ⊕ OPc      for i = 2,3,4,5
	// r2=0, r3=32, r4=64, r5=96 bit;  c2=..01, c3=..02, c4=..04, c5=..08
	out := func(rotBits int, c byte) ([]byte, error) {
		x := rotl(xor(temp, m.opc), rotBits)
		x[15] ^= c
		y, err := aesEncrypt(m.k, x)
		if err != nil {
			return nil, err
		}
		return xor(y, m.opc), nil
	}

	v := &Vectors{}

	// f1: IN1 = SQN || AMF || SQN || AMF;  OUT1 = E_K(TEMP ⊕ rot(IN1 ⊕ OPc, 64) ⊕ c1) ⊕ OPc, c1 = 0
	in1 := append(append(append(append([]byte{}, sqn...), amf...), sqn...), amf...)
	y, err := aesEncrypt(m.k, xor(temp, rotl(xor(in1, m.opc), 64)))
	if err != nil {
		return nil, err
	}
	v.MacA = xor(y, m.opc)[:8]

	o2, err := out(0, 0x01)
	if err != nil {
		return nil, err
	}
	v.AK = o2[:6]    // f5
	v.Res = o2[8:16] // f2

	if v.CK, err = out(32, 0x02); err != nil { // f3
		return nil, err
	}
	if v.IK, err = out(64, 0x04); err != nil { // f4
		return nil, err
	}
	return v, nil
}

// ---- helpers ----

func aesEncrypt(key, block []byte) ([]byte, error) {
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 16)
	c.Encrypt(out, block)
	return out, nil
}

func xor(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

// rotl rotates a 16-byte block left by `bits` bits (always a multiple of 8, so rotation is byte-wise).
func rotl(x []byte, bits int) []byte {
	n := bits / 8
	out := make([]byte, 16)
	for i := 0; i < 16; i++ {
		out[i] = x[(i+n)%16]
	}
	return out
}
