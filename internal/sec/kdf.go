package sec

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
)

// KDF chung của 3GPP (TS 33.220 Phụ lục B.2):
//
//	S   = FC || P0 || L0 || P1 || L1 || ...      (Ln = độ dài Pn, 2 byte)
//	out = HMAC-SHA256(Key, S)                    (32 byte)
//
// FC là "mã công thức": mỗi loại khoá có một FC riêng nên kết quả không bao giờ trùng nhau.
func KDF(key []byte, fc byte, params ...[]byte) []byte {
	s := []byte{fc}
	for _, p := range params {
		s = append(s, p...)
		s = append(s, byte(len(p)>>8), byte(len(p)))
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(s)
	return mac.Sum(nil)
}

// ServingNetworkName: "5G:mnc093.mcc208.3gppnetwork.org" (TS 24.501 §9.12.1). MNC luôn viết 3 chữ số.
func ServingNetworkName(mcc, mnc string) string {
	if len(mnc) == 2 {
		mnc = "0" + mnc
	}
	return fmt.Sprintf("5G:mnc%s.mcc%s.3gppnetwork.org", mnc, mcc)
}

// ResStar: RES* = 128 bit cuối của KDF(CK||IK, 0x6B, SNname, RAND, RES)   (TS 33.501 Phụ lục A.4)
func ResStar(ck, ik []byte, snName string, rand, res []byte) []byte {
	return KDF(append(append([]byte{}, ck...), ik...), 0x6B, []byte(snName), rand, res)[16:]
}

// KAusf = KDF(CK||IK, 0x6A, SNname, SQN⊕AK)        (TS 33.501 A.2)
func KAusf(ck, ik []byte, snName string, sqnXorAk []byte) []byte {
	return KDF(append(append([]byte{}, ck...), ik...), 0x6A, []byte(snName), sqnXorAk)
}

// KSeaf = KDF(K_AUSF, 0x6C, SNname)                 (TS 33.501 A.6)
func KSeaf(kAusf []byte, snName string) []byte {
	return KDF(kAusf, 0x6C, []byte(snName))
}

// Mã loại khoá thuật toán (TS 33.501 Phụ lục A.8)
const (
	AlgTypeNASEnc = 0x01 // khoá mã hoá NAS
	AlgTypeNASInt = 0x02 // khoá toàn vẹn (chữ ký) NAS
)

// AlgKey: khoá cho 1 thuật toán = 128 bit cuối của KDF(K_AMF, 0x69, loại khoá, mã thuật toán)  (TS 33.501 A.8)
// Ví dụ khoá chữ ký NIA2: AlgKey(kAmf, AlgTypeNASInt, 0x02)
func AlgKey(kAmf []byte, algType, algID byte) []byte {
	return KDF(kAmf, 0x69, []byte{algType}, []byte{algID})[16:]
}

// KAmf = KDF(K_SEAF, 0x6D, SUPI, ABBA)              (TS 33.501 A.7). SUPI là chuỗi chữ số IMSI.
func KAmf(kSeaf []byte, supi string, abba []byte) []byte {
	return KDF(kSeaf, 0x6D, []byte(supi), abba)
}
