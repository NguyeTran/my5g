// Package sec chứa phần "SIM" của UE: thuật toán Milenage và các hàm dẫn xuất khoá.
package sec

import (
	"crypto/aes"
	"fmt"
)

// Milenage theo TS 35.206. Mọi thứ xoay quanh 1 phép: mã hoá AES-128 bằng khoá K của SIM.
type Milenage struct {
	k   []byte // khoá bí mật K, 16 byte (chỉ SIM và nhà mạng biết)
	opc []byte // OPc, 16 byte (hằng số riêng của nhà mạng, đã "trộn" với K)
}

// ComputeOPc: OPc = AES_K(OP) XOR OP. Nhà mạng cấp OP thì SIM tự tính OPc.
func ComputeOPc(k, op []byte) ([]byte, error) {
	enc, err := aesEncrypt(k, op)
	if err != nil {
		return nil, err
	}
	return xor(enc, op), nil
}

func NewMilenage(k, opc []byte) (*Milenage, error) {
	if len(k) != 16 || len(opc) != 16 {
		return nil, fmt.Errorf("K và OPc phải dài 16 byte")
	}
	return &Milenage{k: k, opc: opc}, nil
}

// Kết quả của một lần chạy Milenage với một RAND
type Vectors struct {
	MacA []byte // f1: 8 byte, chữ ký mạng tính trên SQN+AMF (để UE kiểm tra mạng là thật)
	Res  []byte // f2: 8 byte, đáp án của UE
	CK   []byte // f3: 16 byte, khoá mã hoá gốc
	IK   []byte // f4: 16 byte, khoá toàn vẹn gốc
	AK   []byte // f5: 6 byte, "mặt nạ" che SQN trong AUTN
}

// Run chạy f1..f5. sqn (6 byte) và amf (2 byte) chỉ dùng cho f1.
func (m *Milenage) Run(rand, sqn, amf []byte) (*Vectors, error) {
	// TEMP = E_K(RAND ⊕ OPc)
	temp, err := aesEncrypt(m.k, xor(rand, m.opc))
	if err != nil {
		return nil, err
	}

	// out(i) = E_K( rot(TEMP ⊕ OPc, r_i) ⊕ c_i ) ⊕ OPc      với i = 2,3,4,5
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

// ---- các phép phụ ----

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

// rotl xoay vòng sang trái 16 byte đi `bits` bit (luôn là bội của 8 nên xoay theo byte).
func rotl(x []byte, bits int) []byte {
	n := bits / 8
	out := make([]byte, 16)
	for i := 0; i < 16; i++ {
		out[i] = x[(i+n)%16]
	}
	return out
}
