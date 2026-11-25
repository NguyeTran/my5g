package main

import (
	"fmt"
	"log"

	"my5g/internal/gnb"
)

const (
	amfIP   = "192.168.56.101"
	amfPort = 38412
)

func main() {
	// 1. Kết nối SCTP tới AMF
	conn, err := gnb.DialAMF(amfIP, amfPort)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	fmt.Printf("SCTP: đã kết nối AMF %s:%d\n", amfIP, amfPort)

	// 2. Tạo và gửi NGSetupRequest
	req, err := gnb.BuildNGSetupRequest()
	if err != nil {
		log.Fatal("lỗi tạo NGSetupRequest: ", err)
	}
	fmt.Printf("Gửi NGSetupRequest (%d byte): % X\n", len(req), req)
	if _, err := conn.Write(req); err != nil {
		log.Fatal("lỗi gửi: ", err)
	}

	// 3. Chờ và đọc trả lời
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		log.Fatal("lỗi đọc: ", err)
	}
	fmt.Printf("Nhận %d byte từ AMF\n", n)

	if err := gnb.HandleNGSetupReply(buf[:n]); err != nil {
		log.Fatal(err)
	}
}
