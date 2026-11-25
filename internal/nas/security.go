package nas

import (
	"bytes"
	"fmt"

	"my5g/internal/sec"
)

// Security header type (TS 24.501 §9.3.1)
const (
	SecHeaderIntegrity          = 1 // chỉ ký
	SecHeaderIntegrityCiphered  = 2 // ký + mã hoá
	SecHeaderIntegrityNew       = 3 // ký, bằng bộ khoá MỚI (chỉ dùng cho Security Mode Command)
	SecHeaderIntegrityCipheredN = 4 // ký + mã hoá, bộ khoá MỚI (chỉ dùng cho Security Mode Complete)
)

// Protect bọc một bản tin NAS gốc thành bản tin có chữ ký:
//
//	7E | sec header | MAC (4 byte) | SQN (1 byte) | bản tin gốc
//
// SQN = byte thấp của COUNT. MAC tính trên (SQN | bản tin gốc).
// Mã hoá: lab dùng NEA0 (thuật toán "rỗng") nên bản tin gốc giữ nguyên.
func Protect(plain []byte, secHeader byte, count uint32, kNasInt []byte) []byte {
	sqn := byte(count)
	body := append([]byte{sqn}, plain...)
	mac := sec.NIA2(kNasInt, count, sec.BearerNAS3GPP, sec.DirUplink, body)

	out := []byte{EPD5GMM, secHeader}
	out = append(out, mac...)
	return append(out, body...)
}

// Unprotect kiểm tra chữ ký bản tin mạng gửi xuống, trả về bản tin gốc.
// COUNT downlink lấy từ byte SQN trong bản tin (lab ngắn nên không lo tràn số).
func Unprotect(msg []byte, kNasInt []byte) ([]byte, error) {
	if len(msg) < 8 {
		return nil, fmt.Errorf("bản tin bảo vệ quá ngắn")
	}
	macRecv, sqn, plain := msg[2:6], msg[6], msg[7:]
	macCalc := sec.NIA2(kNasInt, uint32(sqn), sec.BearerNAS3GPP, sec.DirDownlink, msg[6:])
	if !bytes.Equal(macRecv, macCalc) {
		return nil, fmt.Errorf("sai chữ ký NAS: nhận % X, tính được % X", macRecv, macCalc)
	}
	return plain, nil
}
