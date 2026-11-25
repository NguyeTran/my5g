package main

import (
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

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
)

func main() {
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
	// gNB: GTP-U trên UDP 2152, nối channel dữ liệu của UE ↔ UPF
	go func() {
		if err := gnb.RunUserPlane(tunnel, u.DataUp, u.DataDown); err != nil {
			log.Fatal(err)
		}
	}()
	// UE: tạo uesimtun0 với IP SMF cấp, nối TUN ↔ channel dữ liệu
	if err := u.StartDataPlane(); err != nil {
		log.Fatal(err)
	}
	defer u.StopDataPlane()

	// Giữ kết nối SCTP với AMF (đọc và in các bản tin đến sau, nếu có)
	go func() {
		for {
			if m, err := gnb.Parse(readNGAP(conn)); err == nil {
				fmt.Printf("[gNB] ← AMF: %s\n", m.Name)
			}
		}
	}()

	fmt.Printf("\n🚀 Mở Terminal khác và chạy:  ping -I %s 8.8.8.8\n", ue.TunName)
	fmt.Println("   Bấm Ctrl+C để thoát.")
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	fmt.Println("\nĐang dọn dẹp...")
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
