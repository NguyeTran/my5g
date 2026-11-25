package main

import (
	"encoding/hex"
	"fmt"
	"log"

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

		case "PDUSessionResourceSetupRequest": // Module 7: thông tin tunnel phía UPF
			for _, s := range m.PDUSessions {
				fmt.Printf("[gNB]   PDU Session %d: UPF N3 = %s, UL TEID = 0x%08X, QFI = %v, loại = %d (0 = IPv4)\n",
					s.ID, s.UpfIP, s.UlTEID, s.QFIs, s.PDUType)
				if s.NasPdu != nil {
					m.NasPdu = s.NasPdu // thư cho UE nằm trong từng phiên
				}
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

		// Dừng ở mốc Module 7. Module 8 sẽ gửi PDUSessionResourceSetupResponse đầy đủ.
		if u.PduAccept != nil {
			fmt.Println("\n✅ Đã tới mốc Module 7: UE nhận PDU session establishment accept, gNB biết tunnel phía UPF.")
			fmt.Println("   (Chưa gửi PDUSessionResourceSetupResponse → SMF chưa biết tunnel phía gNB: việc của Module 8)")
			return
		}
	}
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
