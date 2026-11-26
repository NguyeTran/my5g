package ue

import (
	"bytes"
	"fmt"
	"net"
	"os"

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

	// Module 4: bảo mật NAS
	IMEISV     string // số hiệu máy, gửi khi mạng yêu cầu
	regRequest []byte // giữ lại Registration Request để gửi lại trong Security Mode Complete
	kNasInt    []byte // khoá chữ ký NAS
	ulCount    uint32 // đếm số thư UE đã gửi có chữ ký (COUNT uplink)

	// Module 5–7
	Registered bool
	PduAccept  []byte // thư 5GSM PDU session establishment accept

	// Module 9–11: mặt dữ liệu
	IP       net.IP      // IP SMF cấp (Module 9)
	DataUp   chan []byte // gói IP UE → gNB (thay cho sóng radio, chiều lên)
	DataDown chan []byte // gói IP gNB → UE (chiều xuống)
	tun      *os.File    // interface uesimtun0 (Module 11)

	// Module 13: kết thúc vòng đời
	GUTI        []byte // 5G-GUTI mạng cấp trong Registration Accept (danh tính tạm, dùng khi huỷ đăng ký)
	PduReleased bool   // đã nhận PDU session release command
}

const ptiRelease = 2 // số giao dịch (PTI) cho thủ tục giải phóng phiên

// ReleasePduSession (Module 13): UE xin giải phóng PDU Session 1.
func (u *UE) ReleasePduSession() {
	sm := nas.BuildPduSessionReleaseRequest(1, ptiRelease)
	fmt.Printf("[UE ] Thư 5GSM: PDU session release request (0xD1): % X\n", sm)
	u.sendProtected(nas.BuildULNasTransportSM(1, sm), nas.SecHeaderIntegrityCiphered)
}

// Deregister (Module 13): UE xin huỷ đăng ký khỏi mạng (không phải tắt nguồn, nên chờ Accept).
func (u *UE) Deregister() {
	id := u.GUTI
	kind := "5G-GUTI"
	if id == nil {
		id, kind = nas.SUCIFromRegRequest(u.regRequest), "SUCI"
	}
	msg := nas.BuildDeregistrationRequest(u.NgKSI, id)
	fmt.Printf("[UE ] Deregistration request, danh tính %s: % X\n", kind, msg)
	u.sendProtected(msg, nas.SecHeaderIntegrityCiphered)
}

func New(mcc, mnc, msin string, k, op []byte) *UE {
	return &UE{
		MCC: mcc, MNC: mnc, MSIN: msin, K: k, OP: op,
		ToGnb:    make(chan []byte, 10),
		FromGnb:  make(chan []byte, 10),
		DataUp:   make(chan []byte, 100),
		DataDown: make(chan []byte, 100),
	}
}

// SUPI dạng chữ số IMSI: MCC + MNC + MSIN = "208930000000001"
func (u *UE) SUPI() string { return u.MCC + u.MNC + u.MSIN }

// StartRegistration: UE bật máy, gửi Registration Request cho gNB.
func (u *UE) StartRegistration() error {
	msg, err := nas.BuildRegistrationRequest(u.MCC, u.MNC, u.MSIN, false)
	if err != nil {
		return err
	}
	// Bản đầy đủ: giữ lại để gửi trong Security Mode Complete (Module 4)
	if u.regRequest, err = nas.BuildRegistrationRequest(u.MCC, u.MNC, u.MSIN, true); err != nil {
		return err
	}
	fmt.Printf("[UE ] Gửi %s, %d byte: % X\n", nas.MessageName(msg), len(msg), msg)
	u.ToGnb <- msg
	return nil
}

// sendProtected: ký một thư rồi gửi đi, tăng COUNT uplink.
func (u *UE) sendProtected(plain []byte, secHeader byte) {
	msg := nas.Protect(plain, secHeader, u.ulCount, u.kNasInt)
	fmt.Printf("[UE ] Gửi %s (COUNT=%d)\n", nas.MessageName(msg), u.ulCount)
	u.ulCount++
	u.ToGnb <- msg
}

// Handle: UE nhận 1 thư bất kỳ từ mạng và tự quyết định làm gì.
func (u *UE) Handle(msg []byte) error {
	fmt.Printf("[UE ] Nhận %s, %d byte\n", nas.MessageName(msg), len(msg))
	if len(msg) < 3 {
		return fmt.Errorf("thư quá ngắn")
	}

	secHeader := msg[1] & 0x0F
	plain := msg
	switch secHeader {
	case nas.SecHeaderPlain:
		// thư chưa bảo vệ: chỉ chấp nhận trước khi có khoá (ví dụ Authentication request)
	case nas.SecHeaderIntegrityNew:
		// Security mode command: phải tạo khoá TRƯỚC rồi mới kiểm tra được chữ ký của chính nó
		return u.handleSecurityModeCommand(msg)
	default:
		if u.kNasInt == nil {
			return fmt.Errorf("nhận thư có chữ ký nhưng UE chưa có khoá")
		}
		var err error
		if plain, err = nas.Unprotect(msg, u.kNasInt); err != nil {
			return err
		}
		fmt.Println("[UE ]   ✅ chữ ký của mạng hợp lệ")
	}

	switch plain[2] {
	case nas.MsgAuthRequest:
		return u.HandleAuthRequest(plain)
	case nas.MsgRegAccept:
		return u.handleRegistrationAccept(plain)
	case nas.MsgDeregAcceptUE: // Module 13
		u.Registered = false
		fmt.Println("[UE ]   👋 ĐÃ HUỶ ĐĂNG KÝ (Deregistration accept)")
		return nil
	case 0x44: // Registration reject: byte thứ 4 là mã lỗi 5GMM cause (TS 24.501 §9.11.3.2)
		cause := byte(0)
		if len(plain) > 3 {
			cause = plain[3]
		}
		return fmt.Errorf("❌ Registration reject, 5GMM cause #%d", cause)
	case nas.MsgConfigUpdCmd:
		fmt.Println("[UE ]   (Configuration update command: thông tin thêm, không cần trả lời)")
		return nil
	case nas.MsgDLNasTransport:
		return u.handleDLNasTransport(plain)
	}
	fmt.Printf("[UE ]   (chưa xử lý message type 0x%02X)\n", plain[2])
	return nil
}

// ===== Module 4: Security Mode =====
func (u *UE) handleSecurityModeCommand(msg []byte) error {
	if len(msg) < 10 {
		return fmt.Errorf("Security mode command quá ngắn")
	}
	smc, err := nas.ParseSecModeCommand(msg[7:])
	if err != nil {
		return err
	}
	fmt.Printf("[UE ]   Mạng chọn: mã hoá NEA%d, chữ ký NIA%d; xin IMEISV=%v; xin gửi lại Registration=%v\n",
		smc.CipherAlg, smc.IntegAlg, smc.ImeisvRequest, smc.ResendRegister)
	if smc.CipherAlg != 0 || smc.IntegAlg != 2 {
		return fmt.Errorf("bản này chỉ hỗ trợ NEA0 + NIA2")
	}

	// 1. Tạo khoá chữ ký NAS từ K_AMF (Module 3)
	u.kNasInt = sec.AlgKey(u.KAmf, sec.AlgTypeNASInt, smc.IntegAlg)
	fmt.Printf("[UE ]   K_NASint = % X\n", u.kNasInt)

	// 2. Có khoá rồi mới kiểm tra chữ ký của chính Security mode command
	if _, err := nas.Unprotect(msg, u.kNasInt); err != nil {
		return err
	}
	fmt.Println("[UE ]   ✅ chữ ký Security mode command hợp lệ → mạng có cùng K_AMF")

	// 3. Trả lời Security mode complete, ký bằng bộ khoá mới, COUNT bắt đầu từ 0
	imeisv := ""
	if smc.ImeisvRequest {
		imeisv = u.IMEISV
	}
	var resend []byte
	if smc.ResendRegister {
		resend = u.regRequest
	}
	u.ulCount = 0
	u.sendProtected(nas.BuildSecModeComplete(imeisv, resend), nas.SecHeaderIntegrityCipheredN)
	return nil
}

// ===== Module 5: Registration Accept → Complete, rồi tự xin PDU Session =====
func (u *UE) handleRegistrationAccept(plain []byte) error {
	u.Registered = true
	u.GUTI = nas.ParseGUTI(plain) // Module 13: nhớ danh tính tạm để dùng khi huỷ đăng ký
	fmt.Printf("[UE ]   🎉 ĐĂNG KÝ THÀNH CÔNG (Registration accept), 5G-GUTI: % X\n", u.GUTI)
	u.sendProtected(nas.BuildRegistrationComplete(), nas.SecHeaderIntegrityCiphered)

	// Module 6: điện thoại thật cũng tự xin kết nối dữ liệu ngay sau khi đăng ký xong
	u.RequestPduSession()
	return nil
}

// ===== Module 6: PDU Session Establishment Request =====
func (u *UE) RequestPduSession() {
	const psi, pti = 1, 1
	sm := nas.BuildPduSessionEstablishmentRequest(psi, pti)
	fmt.Printf("[UE ]   Thư 5GSM: %s: % X\n", nas.SMMessageName(sm), sm)
	ul := nas.BuildULNasTransport(psi, sm, 0x01, []byte{0x01, 0x02, 0x03}, "internet")
	u.sendProtected(ul, nas.SecHeaderIntegrityCiphered)
}

// Thư 5GSM từ SMF nằm trong DL NAS transport
func (u *UE) handleDLNasTransport(plain []byte) error {
	sm, err := nas.ExtractN1SM(plain)
	if err != nil {
		return err
	}
	fmt.Printf("[UE ]   Bên trong: %s, %d byte\n", nas.SMMessageName(sm), len(sm))
	if len(sm) > 3 && sm[3] == nas.MsgPduEstAccept {
		// Module 9: đọc IP SMF cấp cho UE
		acc, err := nas.ParsePduAccept(sm)
		if err != nil {
			return err
		}
		u.PduAccept = sm
		u.IP = acc.IP
		fmt.Printf("[UE ]   🌐 PDU Session %d: IP của UE = %s (loại %d = IPv4, SSC mode %d)\n",
			acc.SessionID, acc.IP, acc.SessionType, acc.SSCMode)
	}
	// Module 13: mạng đồng ý giải phóng phiên → UE xác nhận đã giải phóng
	if len(sm) > 3 && sm[3] == nas.MsgPduRelCommand {
		cause := byte(0)
		if len(sm) > 4 {
			cause = sm[4]
		}
		u.PduReleased = true
		u.PduAccept = nil
		fmt.Printf("[UE ]   PDU session release command, 5GSM cause #%d → gửi Release complete\n", cause)
		u.sendProtected(nas.BuildULNasTransportSM(sm[1], nas.BuildPduSessionReleaseComplete(sm[1], sm[2])),
			nas.SecHeaderIntegrityCiphered)
	}
	if len(sm) > 3 && sm[3] == nas.MsgPduRelReject {
		fmt.Println("[UE ]   ❌ PDU session release reject")
	}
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
