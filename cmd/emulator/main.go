package main

import (
	"bufio"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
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

const (
	amfIP   = "192.168.56.101"
	amfPort = 38412

	// Thuê bao đã tạo trên WebConsole: imsi-208930000000001 (kiểu OP)
	mcc    = "208"
	mnc    = "93"
	msin   = "0000000001"
	keyK   = "8baf473f2f8fd09487cccbd7097c6862"
	keyOP  = "8e27b6af0e692e750f32667a3b14605d"
	imeisv = "4370816125816151"

	ranUeID = 1 // số hiệu gNB đặt cho UE đầu tiên

	gnbN3IP = "192.168.56.102" // IP N3 của gNB (máy ueransim): UPF gửi dữ liệu downlink về đây

	gnb2IP = "192.168.56.112" // Module 12: IP N2/N3 của gNB2 (IP phụ trên máy ueransim)
)

// -ho N: tự động handover sang gNB2 sau N giây kể từ khi có PDU Session (0 = không tự động)
var hoAfter = flag.Int("ho", 0, "tự động Xn handover sang gNB2 sau N giây (0 = chỉ khi gõ h)")

func main() {
	flag.Parse()
	k, _ := hex.DecodeString(keyK)
	op, _ := hex.DecodeString(keyOP)

	// ===== Module 1: gNB kết nối AMF, NG Setup =====
	conn, err := gnb.DialAMF(amfIP, amfPort)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	req, err := gnb.BuildNGSetupRequest()
	if err != nil {
		log.Fatal(err)
	}
	conn.Write(req)
	if err := gnb.HandleNGSetupReply(readNGAP(conn)); err != nil {
		log.Fatal(err)
	}

	// ===== Module 2: UE bật máy, gửi Registration Request trong InitialUEMessage =====
	u := ue.New(mcc, mnc, msin, k, op)
	u.IMEISV = imeisv
	if err := u.StartRegistration(); err != nil {
		log.Fatal(err)
	}
	initUE, err := gnb.BuildInitialUEMessage(ranUeID, <-u.ToGnb)
	if err != nil {
		log.Fatal(err)
	}
	conn.Write(initUE)
	fmt.Println("[gNB] → AMF: InitialUEMessage")

	// ===== Module 3–7: vòng lặp hội thoại =====
	// Mỗi vòng: gNB đọc 1 bản tin từ AMF → làm phần việc của gNB → đưa thư NAS cho UE
	//           → UE xử lý, có thể sinh thư trả lời → gNB bỏ vào UplinkNASTransport gửi AMF.
	var amfUeID int64
	var tunnel gnb.Tunnel // Module 8: tunnel GTP-U của PDU Session
	var nextDlTEID uint32 // gNB tự cấp DL TEID: 1, 2, 3...
	for {
		m, err := gnb.Parse(readNGAP(conn))
		if err != nil {
			log.Fatal(err)
		}
		if m.AmfUeID != 0 {
			amfUeID = m.AmfUeID // nhớ số hiệu AMF đặt cho UE
		}
		fmt.Printf("\n[gNB] ← AMF: %s (AMF-UE-NGAP-ID=%d)\n", m.Name, amfUeID)

		switch m.Name {
		case "InitialContextSetupRequest": // Module 5: AMF bảo gNB lưu context UE
			resp, err := gnb.BuildInitialContextSetupResponse(amfUeID, ranUeID)
			if err != nil {
				log.Fatal(err)
			}
			conn.Write(resp)
			fmt.Println("[gNB] → AMF: InitialContextSetupResponse")

		case "PDUSessionResourceSetupRequest":
			for _, s := range m.PDUSessions {
				// Module 7: đầu tunnel phía UPF
				fmt.Printf("[gNB]   PDU Session %d: UPF N3 = %s, UL TEID = 0x%08X, QFI = %v, loại = %d (0 = IPv4)\n",
					s.ID, s.UpfIP, s.UlTEID, s.QFIs, s.PDUType)
				if s.NasPdu != nil {
					m.NasPdu = s.NasPdu // thư cho UE nằm trong từng phiên
				}

				// Module 8: gNB tự cấp DL TEID, báo đầu tunnel phía mình cho SMF
				nextDlTEID++
				tunnel = gnb.Tunnel{
					SessionID: s.ID, QFIs: s.QFIs,
					UpfIP: s.UpfIP, UlTEID: s.UlTEID,
					GnbIP: net.ParseIP(gnbN3IP), DlTEID: nextDlTEID,
				}
				resp, err := gnb.BuildPDUSessionResourceSetupResponse(amfUeID, ranUeID, tunnel)
				if err != nil {
					log.Fatal(err)
				}
				conn.Write(resp)
				fmt.Printf("[gNB] → AMF: PDUSessionResourceSetupResponse (gNB N3 = %s, DL TEID = 0x%08X)\n",
					gnbN3IP, tunnel.DlTEID)
			}
		}

		// Đưa thư NAS (nếu có) cho UE xử lý
		if m.NasPdu != nil {
			if err := u.Handle(m.NasPdu); err != nil {
				log.Fatal("[UE ] ", err)
			}
		}

		// gNB chuyển mọi thư UE vừa sinh ra lên AMF
		for len(u.ToGnb) > 0 {
			ul, err := gnb.BuildUplinkNASTransport(amfUeID, ranUeID, <-u.ToGnb)
			if err != nil {
				log.Fatal(err)
			}
			conn.Write(ul)
			fmt.Println("[gNB] → AMF: UplinkNASTransport")
		}

		// Mốc Module 8: tunnel đã có đủ 2 đầu → PDU Session hoàn thành
		if u.PduAccept != nil && tunnel.DlTEID != 0 {
			fmt.Println("\n✅ PDU SESSION HOÀN THÀNH. Tunnel GTP-U đủ 2 đầu:")
			fmt.Printf("   Uplink   gNB → UPF: gửi tới %s, TEID 0x%08X\n", tunnel.UpfIP, tunnel.UlTEID)
			fmt.Printf("   Downlink UPF → gNB: gửi tới %s, TEID 0x%08X\n", tunnel.GnbIP, tunnel.DlTEID)
			break
		}
	}

	// ===== Module 10–11: mặt dữ liệu =====
	// gNB: GTP-U trên UDP 2152, nối channel dữ liệu của UE ↔ UPF. Chân đầu tiên là gNB1.
	up := gnb.NewUserPlane(u.DataDown)
	if err := up.AddLeg("gNB1", tunnel); err != nil {
		log.Fatal(err)
	}
	go up.RunUplink(u.DataUp)
	// UE: tạo uesimtun0 với IP SMF cấp, nối TUN ↔ channel dữ liệu
	if err := u.StartDataPlane(); err != nil {
		log.Fatal(err)
	}
	defer u.StopDataPlane()

	// Giữ kết nối SCTP với AMF (đọc và in các bản tin đến sau, nếu có)
	go func() {
		for {
			if m, err := gnb.Parse(readNGAP(conn)); err == nil {
				fmt.Printf("[gNB1] ← AMF: %s\n", m.Name)
			}
		}
	}()

	// ===== Module 12: Xn handover sang gNB2 =====
	// Kích hoạt: gõ "h" rồi Enter, hoặc tự động sau -ho giây.
	hoOnce := make(chan struct{}, 1)
	trigger := func() {
		select {
		case hoOnce <- struct{}{}:
			go xnHandover(amfUeID, tunnel, up)
		default:
			fmt.Println("(đã handover rồi)")
		}
	}
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			if strings.TrimSpace(sc.Text()) == "h" {
				trigger()
			}
		}
	}()
	if *hoAfter > 0 {
		time.AfterFunc(time.Duration(*hoAfter)*time.Second, trigger)
	}

	fmt.Printf("\n🚀 Mở Terminal khác và chạy:  ping -I %s 8.8.8.8\n", ue.TunName)
	fmt.Println("   Gõ h rồi Enter để handover sang gNB2. Bấm Ctrl+C để thoát.")
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	fmt.Println("\nĐang dọn dẹp...")
}

// xnHandover: UE chuyển từ gNB1 sang gNB2 (Xn handover, gNB2 báo AMF bằng PathSwitchRequest).
func xnHandover(amfUeID int64, old gnb.Tunnel, up *gnb.UserPlane) {
	fmt.Println("\n========== XN HANDOVER: gNB1 → gNB2 ==========")
	start := time.Now()

	// 1. gNB2 cũng phải "lên mạng": SCTP từ IP N2 riêng + NG Setup với gNB-ID 2
	conn2, err := gnb.DialAMFFrom(gnb2IP, amfIP, amfPort)
	if err != nil {
		fmt.Println("[gNB2] ❌", err)
		return
	}
	req, err := gnb.BuildNGSetupRequestID(2)
	if err != nil {
		fmt.Println("[gNB2] ❌", err)
		return
	}
	conn2.Write(req)
	if err := gnb.HandleNGSetupReply(readNGAP(conn2)); err != nil {
		fmt.Println("[gNB2] ❌", err)
		return
	}
	fmt.Println("[gNB2] NG Setup xong (gNB-ID 2)")

	// 2. (Trên Xn, gNB1 đã bàn giao UE cho gNB2.) gNB2 tự cấp số hiệu UE và DL TEID của mình,
	//    rồi mở chân GTP-U mới trên IP N3 của gNB2. Từ đây chiều lên đi qua gNB2.
	newRanUeID := int64(1)
	t2 := old
	t2.GnbIP = net.ParseIP(gnb2IP)
	t2.DlTEID = 0x100
	if err := up.AddLeg("gNB2", t2); err != nil {
		fmt.Println("[gNB2] ❌", err)
		return
	}

	// 3. PathSwitchRequest: "UE (AMF-UE-NGAP-ID cũ) giờ ở tôi, hãy chuyển downlink sang tôi"
	ps, err := gnb.BuildPathSwitchRequest(amfUeID, newRanUeID, t2)
	if err != nil {
		fmt.Println("[gNB2] ❌", err)
		return
	}
	conn2.Write(ps)
	fmt.Printf("[gNB2] → AMF: PathSwitchRequest (Source AMF-UE-NGAP-ID=%d, RAN-UE-NGAP-ID mới=%d, DL mới %s TEID 0x%08X)\n",
		amfUeID, newRanUeID, gnb2IP, t2.DlTEID)

	// 4. Chờ Acknowledge: AMF đã nhờ SMF sửa UPF xong
	r, err := gnb.ParsePathSwitchReply(readNGAP(conn2))
	if err != nil {
		fmt.Println("[gNB2]", err)
		return
	}
	fmt.Printf("[gNB2] ← AMF: PathSwitchRequestAcknowledge (AMF-UE-NGAP-ID=%d, RAN-UE-NGAP-ID=%d, NCC=%d)\n",
		r.AmfUeID, r.RanUeID, r.NCC)
	for _, s := range r.Ul {
		if s.UpfIP != nil {
			up.SetUplink(s.UpfIP, s.UlTEID)
			fmt.Printf("[gNB2]   PDU Session %d: uplink tới UPF %s, UL TEID 0x%08X\n", s.ID, s.UpfIP, s.UlTEID)
		}
	}
	fmt.Printf("✅ HANDOVER XONG sau %v. UE giữ nguyên IP, dữ liệu giờ đi qua gNB2.\n", time.Since(start).Round(time.Millisecond))

	// Giữ kết nối SCTP của gNB2
	go func() {
		for {
			if m, err := gnb.Parse(readNGAP(conn2)); err == nil {
				fmt.Printf("[gNB2] ← AMF: %s\n", m.Name)
			}
		}
	}()
}

// readNGAP: đọc đúng 1 bản tin NGAP từ AMF (SCTP giữ nguyên ranh giới bản tin).
func readNGAP(conn *sctp.SCTPConn) []byte {
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		log.Fatal("lỗi đọc từ AMF: ", err)
	}
	return buf[:n]
}
