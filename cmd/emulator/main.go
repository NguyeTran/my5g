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
	mcc   = "208"
	mnc   = "93"
	msin  = "0000000001"
	keyK  = "8baf473f2f8fd09487cccbd7097c6862"
	keyOP = "8e27b6af0e692e750f32667a3b14605d"

	ranUeID = 1 // số hiệu gNB đặt cho UE đầu tiên
)

// readDownlink: gNB đọc 1 bản tin từ AMF, bóc phong bì DownlinkNASTransport.
func readDownlink(conn *sctp.SCTPConn) *gnb.DownlinkNAS {
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		log.Fatal("lỗi đọc từ AMF: ", err)
	}
	dl, err := gnb.ParseDownlinkNAS(buf[:n])
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("[gNB] Nhận DownlinkNASTransport (AMF-UE-NGAP-ID=%d)\n", dl.AmfUeID)
	return dl
}

func main() {
	k, _ := hex.DecodeString(keyK)
	op, _ := hex.DecodeString(keyOP)

	// ===== Module 1: NG Setup =====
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
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		log.Fatal(err)
	}
	if err := gnb.HandleNGSetupReply(buf[:n]); err != nil {
		log.Fatal(err)
	}

	u := ue.New(mcc, mnc, msin, k, op)

	// ===== Module 2: Registration Request (phong bì InitialUEMessage) =====
	if err := u.StartRegistration(); err != nil {
		log.Fatal(err)
	}
	initUE, err := gnb.BuildInitialUEMessage(ranUeID, <-u.ToGnb)
	if err != nil {
		log.Fatal(err)
	}
	conn.Write(initUE)
	fmt.Println("[gNB] Gửi InitialUEMessage")

	dl := readDownlink(conn)
	amfUeID := dl.AmfUeID // nhớ số hiệu AMF đặt cho UE
	u.FromGnb <- dl.NasPdu

	// ===== Module 3: xác thực 5G-AKA =====
	if err := u.HandleAuthRequest(u.Receive()); err != nil {
		log.Fatal(err)
	}
	ul, err := gnb.BuildUplinkNASTransport(amfUeID, ranUeID, <-u.ToGnb)
	if err != nil {
		log.Fatal(err)
	}
	conn.Write(ul)
	fmt.Println("[gNB] Gửi UplinkNASTransport")

	// Nếu RES* đúng, AMF gửi tiếp Security Mode Command (Module 4)
	dl = readDownlink(conn)
	u.FromGnb <- dl.NasPdu
	u.Receive()
}
