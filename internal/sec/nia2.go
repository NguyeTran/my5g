package sec

import (
	"crypto/aes"
	"encoding/binary"
)

// Hướng truyền và "kênh" dùng khi tính chữ ký NAS (TS 33.501 §6.4.3)
const (
	BearerNAS3GPP = 0x01 // free5GC: security.Bearer3GPP
	DirUplink     = 0    // UE → mạng
	DirDownlink   = 1    // mạng → UE
)

// CMAC = AES-CMAC (RFC 4493): "chữ ký" 16 byte của một bản tin, tính bằng khoá AES.
// Ý tưởng: chia bản tin thành từng khối 16 byte, lần lượt XOR vào kết quả rồi mã hoá AES (chế độ CBC).
// Khối cuối được trộn thêm khoá phụ K1 hoặc K2 để kẻ gian không ghép nối bản tin được.
func CMAC(key, msg []byte) []byte {
	c, _ := aes.NewCipher(key)

	// Tạo 2 khoá phụ K1, K2 từ L = AES_K(0^128)
	L := make([]byte, 16)
	c.Encrypt(L, make([]byte, 16))
	k1 := dbl(L)
	k2 := dbl(k1)

	// Số khối 16 byte; khối cuối có đủ 16 byte không?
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
		last[len(rest)] = 0x80 // đệm: bit 1 rồi toàn 0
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

// dbl: dịch trái 1 bit toàn khối 16 byte; nếu bit bị đẩy ra là 1 thì XOR byte cuối với 0x87.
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

// NIA2 = 128-NIA2 (TS 33.501 Phụ lục D.3.1 → TS 33.401 B.2.3): MAC 4 byte của một bản tin NAS.
//
//	Đầu vào CMAC = COUNT (4 byte) | BEARER(5 bit) DIRECTION(1 bit) 0...0 (4 byte) | bản tin
//
// COUNT tăng sau mỗi bản tin, nên cùng một nội dung gửi 2 lần vẫn ra 2 chữ ký khác nhau (chống phát lại).
func NIA2(kNasInt []byte, count uint32, bearer, direction byte, msg []byte) []byte {
	m := make([]byte, 8, 8+len(msg))
	binary.BigEndian.PutUint32(m[0:4], count)
	m[4] = bearer<<3 | direction<<2
	m = append(m, msg...)
	return CMAC(kNasInt, m)[:4]
}
