package ue

import (
	"bytes"
	"fmt"

	"my5g/internal/nas"
	"my5g/internal/sec"
)

// UE giả lập. Nói chuyện với gNB qua 2 channel (thay cho sóng radio).
type UE struct {
	MCC, MNC, MSIN string
	K, OP          []byte // thông tin trong SIM: khoá K và hằng số OP của nhà mạng

	ToGnb   chan []byte // UE → gNB
	FromGnb chan []byte // gNB → UE

	// Kết quả xác thực, dùng cho Module 4 (Security Mode)
	NgKSI byte
	KAmf  []byte
}

func New(mcc, mnc, msin string, k, op []byte) *UE {
	return &UE{
		MCC: mcc, MNC: mnc, MSIN: msin, K: k, OP: op,
		ToGnb:   make(chan []byte, 10),
		FromGnb: make(chan []byte, 10),
	}
}

// SUPI dạng chữ số IMSI: MCC + MNC + MSIN = "208930000000001"
func (u *UE) SUPI() string { return u.MCC + u.MNC + u.MSIN }

// StartRegistration: UE bật máy, gửi Registration Request cho gNB.
func (u *UE) StartRegistration() error {
	msg, err := nas.BuildRegistrationRequest(u.MCC, u.MNC, u.MSIN)
	if err != nil {
		return err
	}
	fmt.Printf("[UE ] Gửi %s, %d byte: % X\n", nas.MessageName(msg), len(msg), msg)
	u.ToGnb <- msg
	return nil
}

// Receive: chờ lá thư tiếp theo từ mạng.
func (u *UE) Receive() []byte {
	msg := <-u.FromGnb
	fmt.Printf("[UE ] Nhận %s, %d byte\n", nas.MessageName(msg), len(msg))
	return msg
}

// HandleAuthRequest: giải câu đố 5G-AKA (TS 33.501 §6.1.3.2).
//  1. Dùng K, OPc, RAND chạy Milenage → MAC-A, RES, CK, IK, AK
//  2. Bóc SQN khỏi AUTN, kiểm tra MAC-A  → mạng có thật biết K không?
//  3. Tính RES* gửi lại                  → chứng minh UE thật sự có K
//  4. Tính chuỗi khoá K_AUSF → K_SEAF → K_AMF (dùng ở Module 4)
func (u *UE) HandleAuthRequest(msg []byte) error {
	req, err := nas.ParseAuthRequest(msg)
	if err != nil {
		return err
	}
	fmt.Printf("[UE ]   RAND = % X\n", req.RAND)
	fmt.Printf("[UE ]   AUTN = % X\n", req.AUTN)

	// AUTN = (SQN ⊕ AK) [6 byte] || AMF [2 byte] || MAC-A [8 byte]
	sqnXorAk, amfField, macFromNet := req.AUTN[0:6], req.AUTN[6:8], req.AUTN[8:16]

	opc, err := sec.ComputeOPc(u.K, u.OP)
	if err != nil {
		return err
	}
	m, err := sec.NewMilenage(u.K, opc)
	if err != nil {
		return err
	}

	// Lần 1: chỉ cần AK để gỡ mặt nạ, lấy ra SQN (AK không phụ thuộc SQN)
	v, err := m.Run(req.RAND, make([]byte, 6), amfField)
	if err != nil {
		return err
	}
	sqn := make([]byte, 6)
	for i := range sqn {
		sqn[i] = sqnXorAk[i] ^ v.AK[i]
	}
	// Lần 2: có SQN thật rồi mới tính được MAC-A đúng
	if v, err = m.Run(req.RAND, sqn, amfField); err != nil {
		return err
	}
	fmt.Printf("[UE ]   SQN  = % X\n", sqn)

	if !bytes.Equal(v.MacA, macFromNet) {
		fmt.Println("[UE ]   ❌ MAC-A không khớp: mạng giả, hoặc K/OP trong SIM sai")
		u.ToGnb <- nas.BuildAuthFailure(nas.Cause5GMMMacFail)
		return fmt.Errorf("MAC failure")
	}
	fmt.Println("[UE ]   ✅ MAC-A khớp: mạng biết đúng khoá K → mạng thật")
	// (UE thật còn kiểm tra SQN có "mới" hơn lần trước không, để chống phát lại; bản này bỏ qua)

	sn := sec.ServingNetworkName(u.MCC, u.MNC)
	resStar := sec.ResStar(v.CK, v.IK, sn, req.RAND, v.Res)

	kAusf := sec.KAusf(v.CK, v.IK, sn, sqnXorAk)
	kSeaf := sec.KSeaf(kAusf, sn)
	u.KAmf = sec.KAmf(kSeaf, u.SUPI(), req.ABBA)
	u.NgKSI = req.NgKSI
	fmt.Printf("[UE ]   RES* = % X\n", resStar)
	fmt.Printf("[UE ]   K_AMF = % X\n", u.KAmf)

	resp := nas.BuildAuthResponse(resStar)
	fmt.Printf("[UE ] Gửi %s, %d byte\n", nas.MessageName(resp), len(resp))
	u.ToGnb <- resp
	return nil
}
