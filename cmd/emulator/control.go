package main

// Sau khi có PDU Session: mặt dữ liệu (Module 10–11), handover Xn/N2 (Module 12) và
// giải phóng phiên + huỷ đăng ký (Module 13).
//
// Từ đây có thể có HAI gNB cùng nói chuyện với AMF, nên mỗi gNB có một "ranCtx":
// kết nối SCTP riêng, goroutine đọc riêng đổ bản tin vào channel rx, và hai số hiệu UE riêng.
// Một vòng lặp điều khiển duy nhất (runControl) vừa nhận lệnh gõ phím, vừa xử lý bản tin từ cả hai gNB.

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ishidawataru/sctp"

	"my5g/internal/gnb"
	"my5g/internal/ue"
)

// ranCtx: một gNB và "danh phận" của UE trên gNB đó.
type ranCtx struct {
	name    string
	conn    *sctp.SCTPConn
	rx      chan []byte
	amfUeID int64 // số hiệu AMF đặt cho UE khi UE ở gNB này
	ranUeID int64 // số hiệu gNB này đặt cho UE
}

func newRan(name string, conn *sctp.SCTPConn, amfUeID, ranUeID int64) *ranCtx {
	r := &ranCtx{name: name, conn: conn, rx: make(chan []byte, 32), amfUeID: amfUeID, ranUeID: ranUeID}
	go func() { // goroutine đọc: mỗi bản tin NGAP đến → đổ vào r.rx
		buf := make([]byte, 65535)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			b := make([]byte, n)
			copy(b, buf[:n])
			r.rx <- b
		}
	}()
	return r
}

func (r *ranCtx) send(b []byte, what string) {
	r.conn.Write(b)
	fmt.Printf("[%s] → AMF: %s\n", r.name, what)
}

var (
	u      *ue.UE
	up     *gnb.UserPlane
	tun0   gnb.Tunnel // đường hầm ban đầu (ở gNB1)
	r1, r2 *ranCtx    // gNB1, gNB2
	active *ranCtx    // gNB đang phục vụ UE: thư NAS của UE đi qua gNB này
)

func rxOf(r *ranCtx) chan []byte {
	if r == nil {
		return nil // channel nil: select không bao giờ chọn nhánh này
	}
	return r.rx
}

func runControl(conn *sctp.SCTPConn, amfUeID int64, tunnel gnb.Tunnel, theUE *ue.UE) {
	u, tun0 = theUE, tunnel
	r1 = newRan("gNB1", conn, amfUeID, ranUeID)
	active = r1

	// ----- Module 10–11: mặt dữ liệu -----
	up = gnb.NewUserPlane(u.DataDown)
	if err := up.AddLeg("gNB1", tunnel); err != nil {
		fmt.Println("❌", err)
		return
	}
	go up.RunUplink(u.DataUp)
	if err := u.StartDataPlane(); err != nil {
		fmt.Println("❌", err)
		return
	}
	defer u.StopDataPlane()

	// ----- Lệnh: gõ phím, hẹn giờ, Ctrl+C -----
	cmds := make(chan string, 4)
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			cmds <- strings.TrimSpace(sc.Text())
		}
	}()
	after := func(sec int, c string) {
		if sec > 0 {
			time.AfterFunc(time.Duration(sec)*time.Second, func() { cmds <- c })
		}
	}
	after(*xnAfter, "h")
	after(*n2After, "n")
	after(*quitAft, "q")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() { <-sig; cmds <- "q" }()

	fmt.Printf("\n🚀 Mở Terminal khác và chạy:  ping -I %s 8.8.8.8\n", ue.TunName)
	fmt.Println("   Lệnh: h = Xn handover | n = N2 handover | r = giải phóng PDU Session | d = huỷ đăng ký | q = thoát (Ctrl+C cũng được)")

	handedOver := false
	for {
		select {
		case c := <-cmds:
			switch c {
			case "h", "n":
				if handedOver {
					fmt.Println("(đã handover sang gNB2 rồi)")
					continue
				}
				var err error
				if c == "h" {
					err = xnHandover()
				} else {
					err = n2Handover()
				}
				if err != nil {
					fmt.Println("❌", err)
				} else {
					handedOver = true
				}
			case "r":
				releasePdu()
			case "d":
				deregister()
			case "q":
				// Thoát đúng cách: trả phiên, huỷ đăng ký → core không còn giữ context cũ của UE
				fmt.Println("\n========== THOÁT: giải phóng phiên + huỷ đăng ký ==========")
				if u.Registered {
					if u.PduAccept != nil {
						releasePdu()
					}
					deregister()
				}
				fmt.Println("Đang dọn dẹp...")
				return
			}
		case b := <-rxOf(r1):
			handleBytes(r1, b)
		case b := <-rxOf(r2):
			handleBytes(r2, b)
		}
	}
}

func handleBytes(r *ranCtx, b []byte) {
	m, err := gnb.Parse(b)
	if err != nil {
		fmt.Printf("[%s] %v\n", r.name, err)
		return
	}
	fmt.Printf("[%s] ← AMF: %s\n", r.name, m.Name)
	handleMsg(r, m)
}

// handleMsg: phần việc chung của gNB khi nhận một bản tin không ai đang chờ.
func handleMsg(r *ranCtx, m *gnb.Msg) {
	switch m.Name {
	case "UEContextReleaseCommand": // AMF bảo xoá context UE (sau huỷ đăng ký / ở gNB nguồn sau N2 handover)
		amfID, ranID := r.amfUeID, r.ranUeID
		if m.AmfUeID != 0 { // dùng đúng cặp số hiệu AMF ghi trong lệnh
			amfID, ranID = m.AmfUeID, m.RanUeID
		}
		if b, err := gnb.BuildUEContextReleaseComplete(amfID, ranID); err == nil {
			r.send(b, "UEContextReleaseComplete")
		}
	case "PDUSessionResourceReleaseCommand": // AMF bảo gỡ đường hầm của phiên
		for _, s := range m.PDUSessions {
			if b, err := gnb.BuildPDUSessionResourceReleaseResponse(r.amfUeID, r.ranUeID, s.ID); err == nil {
				r.send(b, fmt.Sprintf("PDUSessionResourceReleaseResponse (PDU Session %d)", s.ID))
			}
		}
	}
	if m.NasPdu != nil {
		if err := u.Handle(m.NasPdu); err != nil {
			fmt.Println("[UE ]", err)
		}
	}
	flushUE()
}

// flushUE: gửi mọi thư UE vừa sinh ra lên AMF, qua gNB đang phục vụ UE.
func flushUE() {
	for len(u.ToGnb) > 0 {
		if b, err := gnb.BuildUplinkNASTransport(active.amfUeID, active.ranUeID, <-u.ToGnb); err == nil {
			active.send(b, "UplinkNASTransport")
		}
	}
}

// waitFor chờ một trong các bản tin names (từ gNB nào cũng được); bản tin khác thì xử lý như thường.
func waitFor(timeout time.Duration, names ...string) (*ranCtx, *gnb.Msg, error) {
	deadline := time.After(timeout)
	for {
		var r *ranCtx
		var b []byte
		select {
		case b = <-rxOf(r1):
			r = r1
		case b = <-rxOf(r2):
			r = r2
		case <-deadline:
			return nil, nil, fmt.Errorf("hết %v mà chưa nhận %v", timeout, names)
		}
		m, err := gnb.Parse(b)
		if err != nil {
			fmt.Printf("[%s] %v\n", r.name, err)
			continue
		}
		fmt.Printf("[%s] ← AMF: %s\n", r.name, m.Name)
		for _, n := range names {
			if m.Name == n {
				return r, m, nil
			}
		}
		handleMsg(r, m)
	}
}

// bringUpGnb2: gNB2 mở SCTP từ IP riêng và làm NG Setup (gNB-ID 2), rồi mới tham gia handover.
func bringUpGnb2() error {
	if r2 != nil {
		return nil
	}
	conn2, err := gnb.DialAMFFrom(gnb2IP, amfIP, amfPort)
	if err != nil {
		return err
	}
	req, err := gnb.BuildNGSetupRequestID(2)
	if err != nil {
		return err
	}
	conn2.Write(req)
	if err := gnb.HandleNGSetupReply(readNGAP(conn2)); err != nil {
		return err
	}
	fmt.Println("[gNB2] NG Setup xong (gNB-ID 2)")
	r2 = newRan("gNB2", conn2, 0, 0)
	return nil
}

// ===== Module 12a: Xn handover (gNB đích báo AMF bằng PathSwitchRequest) =====
func xnHandover() error {
	fmt.Println("\n========== XN HANDOVER: gNB1 → gNB2 ==========")
	if err := bringUpGnb2(); err != nil {
		return err
	}
	start := time.Now() // đo từ lúc bắt đầu thủ tục (sau khi gNB2 đã lên mạng), giống N2
	// (Trên Xn, gNB1 đã bàn giao UE cho gNB2.) gNB2 tự cấp số hiệu UE và DL TEID,
	// mở chân GTP-U mới; UE đã ở gNB2 nên chiều lên đi qua gNB2 ngay.
	t2 := tun0
	t2.GnbIP = net.ParseIP(gnb2IP)
	t2.DlTEID = 0x100
	if err := up.AddLeg("gNB2", t2); err != nil {
		return err
	}
	up.Use("gNB2")
	r2.ranUeID = 1

	ps, err := gnb.BuildPathSwitchRequest(r1.amfUeID, r2.ranUeID, t2)
	if err != nil {
		return err
	}
	r2.send(ps, fmt.Sprintf("PathSwitchRequest (Source AMF-UE-NGAP-ID=%d, DL mới %s TEID 0x%08X)",
		r1.amfUeID, gnb2IP, t2.DlTEID))

	_, m, err := waitFor(5*time.Second, "PathSwitchRequestAcknowledge", "PathSwitchRequestFailure")
	if err != nil {
		return err
	}
	res, err := gnb.ParsePathSwitchReply(m.Raw)
	if err != nil {
		return err
	}
	r2.amfUeID = res.AmfUeID
	for _, s := range res.Ul {
		if s.UpfIP != nil {
			up.SetUplink(s.UpfIP, s.UlTEID)
			fmt.Printf("[gNB2]   PDU Session %d: uplink tới UPF %s, UL TEID 0x%08X\n", s.ID, s.UpfIP, s.UlTEID)
		}
	}
	active = r2
	fmt.Printf("✅ XN HANDOVER XONG sau %v (AMF-UE-NGAP-ID=%d, NCC=%d). UE giữ IP, dữ liệu qua gNB2.\n",
		time.Since(start).Round(time.Millisecond), res.AmfUeID, res.NCC)
	return nil
}

// ===== Module 12b: N2 handover (AMF điều phối từ đầu) =====
func n2Handover() error {
	fmt.Println("\n========== N2 HANDOVER: gNB1 → gNB2 ==========")
	if err := bringUpGnb2(); err != nil {
		return err
	}
	start := time.Now()

	// 1. gNB1 (nguồn) xin chuyển UE sang gNB-ID 2
	b, err := gnb.BuildHandoverRequired(r1.amfUeID, r1.ranUeID, 2, gnb.NRCellID2(), tun0)
	if err != nil {
		return err
	}
	r1.send(b, "HandoverRequired (đích: gNB-ID 2, cell 0x000000020)")

	// 2. AMF hỏi gNB2: HandoverRequest (kèm đầu hầm UPF cho gNB2)
	_, m, err := waitFor(5*time.Second, "HandoverRequest", "HandoverPreparationFailure")
	if err != nil {
		return err
	}
	if m.Name != "HandoverRequest" || len(m.PDUSessions) == 0 {
		return fmt.Errorf("AMF từ chối: %s", m.Name)
	}
	s := m.PDUSessions[0]
	fmt.Printf("[gNB2]   AMF-UE-NGAP-ID mới=%d; PDU Session %d: UPF %s, UL TEID 0x%08X, QFI %v\n",
		m.AmfUeID, s.ID, s.UpfIP, s.UlTEID, s.QFIs)

	// 3. gNB2 nhận UE: cấp số hiệu + DL TEID, mở chân GTP-U (CHƯA dùng: UE vẫn ở gNB1)
	t2 := tun0
	t2.GnbIP = net.ParseIP(gnb2IP)
	t2.DlTEID = 0x200
	t2.UpfIP, t2.UlTEID = s.UpfIP, s.UlTEID
	if len(s.QFIs) > 0 {
		t2.QFIs = s.QFIs
	}
	if err := up.AddLeg("gNB2", t2); err != nil {
		return err
	}
	r2.amfUeID, r2.ranUeID = m.AmfUeID, 1
	if b, err = gnb.BuildHandoverRequestAcknowledge(r2.amfUeID, r2.ranUeID, t2); err != nil {
		return err
	}
	r2.send(b, fmt.Sprintf("HandoverRequestAcknowledge (DL mới %s TEID 0x%08X)", gnb2IP, t2.DlTEID))

	// 4. AMF bảo gNB1: HandoverCommand → gNB1 ra lệnh UE sang gNB2 (qua radio, ở đây giả lập)
	if _, m, err = waitFor(5*time.Second, "HandoverCommand", "HandoverPreparationFailure"); err != nil {
		return err
	}
	if m.Name != "HandoverCommand" {
		return fmt.Errorf("AMF từ chối: %s", m.Name)
	}
	fmt.Println("[gNB1]   (RRC) bảo UE chuyển sang gNB2")
	up.Use("gNB2")
	active = r2

	// 5. UE đã tới gNB2: HandoverNotify → AMF/SMF chuyển downlink sang gNB2
	if b, err = gnb.BuildHandoverNotify(r2.amfUeID, r2.ranUeID, gnb.NRCellID2()); err != nil {
		return err
	}
	r2.send(b, "HandoverNotify")

	// 6. AMF bảo gNB1 xoá context UE cũ
	if r, m, err := waitFor(5*time.Second, "UEContextReleaseCommand"); err == nil {
		handleMsg(r, m)
	} else {
		fmt.Println("(chưa thấy UEContextReleaseCommand cho gNB1:", err, ")")
	}
	fmt.Printf("✅ N2 HANDOVER XONG sau %v. UE giữ IP, dữ liệu qua gNB2.\n", time.Since(start).Round(time.Millisecond))
	return nil
}

// ===== Module 13a: UE giải phóng PDU Session =====
func releasePdu() {
	if u.PduAccept == nil {
		fmt.Println("(UE không còn PDU Session nào)")
		return
	}
	fmt.Println("\n========== GIẢI PHÓNG PDU SESSION ==========")
	u.ReleasePduSession()
	flushUE()
	// AMF gửi PDUSessionResourceReleaseCommand (kèm NAS release command) → handleMsg trả lời
	r, m, err := waitFor(5*time.Second, "PDUSessionResourceReleaseCommand")
	if err != nil {
		fmt.Println("❌", err)
		return
	}
	handleMsg(r, m)
	time.Sleep(300 * time.Millisecond)
	fmt.Println("✅ ĐÃ GIẢI PHÓNG PDU SESSION")
}

// ===== Module 13b: UE huỷ đăng ký =====
func deregister() {
	if !u.Registered {
		fmt.Println("(UE chưa đăng ký)")
		return
	}
	fmt.Println("\n========== HUỶ ĐĂNG KÝ (DE-REGISTRATION) ==========")
	u.Deregister()
	flushUE()
	// AMF: Deregistration Accept (trong DownlinkNASTransport) rồi UEContextReleaseCommand
	r, m, err := waitFor(5*time.Second, "UEContextReleaseCommand")
	if err != nil {
		fmt.Println("❌", err)
		return
	}
	handleMsg(r, m)
	fmt.Println("✅ ĐÃ HUỶ ĐĂNG KÝ, gNB đã xoá context UE")
}
