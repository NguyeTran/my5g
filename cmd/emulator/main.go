package main

import (
	"fmt"
	"log"

	"my5g/internal/gnb"
	"my5g/internal/ue"
)

const (
	amfIP   = "192.168.56.101"
	amfPort = 38412

	// Thuê bao đã tạo trên WebConsole: imsi-208930000000001
	mcc  = "208"
	mnc  = "93"
	msin = "0000000001"

	ranUeID = 1 // số hiệu gNB đặt cho UE đầu tiên
)

func main() {
	// ===== Module 1: gNB kết nối AMF và NG Setup =====
	conn, err := gnb.DialAMF(amfIP, amfPort)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	fmt.Printf("[gNB] SCTP đã kết nối AMF %s:%d\n", amfIP, amfPort)

	req, err := gnb.BuildNGSetupRequest()
	if err != nil {
		log.Fatal(err)
	}
	if _, err := conn.Write(req); err != nil {
		log.Fatal(err)
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		log.Fatal(err)
	}
	if err := gnb.HandleNGSetupReply(buf[:n]); err != nil {
		log.Fatal(err)
	}

	// ===== Module 2: UE gửi Registration Request =====
	u := ue.New(mcc, mnc, msin)
	if err := u.StartRegistration(); err != nil {
		log.Fatal(err)
	}

	// gNB nhận lá thư từ UE, bỏ vào phong bì InitialUEMessage, gửi AMF
	nasPdu := <-u.ToGnb
	initUE, err := gnb.BuildInitialUEMessage(ranUeID, nasPdu)
	if err != nil {
		log.Fatal("lỗi tạo InitialUEMessage: ", err)
	}
	fmt.Printf("[gNB] Gửi InitialUEMessage, %d byte\n", len(initUE))
	if _, err := conn.Write(initUE); err != nil {
		log.Fatal(err)
	}

	// gNB chờ AMF trả lời, bóc phong bì DownlinkNASTransport, đưa lá thư cho UE
	n, err = conn.Read(buf)
	if err != nil {
		log.Fatal(err)
	}
	dl, err := gnb.ParseDownlinkNAS(buf[:n])
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("[gNB] Nhận DownlinkNASTransport: AMF-UE-NGAP-ID=%d, RAN-UE-NGAP-ID=%d\n", dl.AmfUeID, dl.RanUeID)
	u.FromGnb <- dl.NasPdu

	u.WaitForReply()
}
