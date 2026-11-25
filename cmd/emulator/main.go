package main

import (
	"fmt"
	"sync"
)

func main() {
	// Hai "đường ống" thay cho sóng radio giữa UE và gNB
	ueToGnb := make(chan []byte)
	gnbToUe := make(chan []byte)

	// ===== gNB: chạy song song, phục vụ liên tục =====
	go func() {
		for {
			tin := <-ueToGnb
			fmt.Printf("gNB nhận: % X\n", tin)

			phongBi := append([]byte{0xAA}, tin...)
			gnbToUe <- phongBi
		}
	}()

	// ===== UE: chạy song song, làm xong việc thì báo Done =====
	var wg sync.WaitGroup
	wg.Add(1) // báo trước: có 1 việc (UE) cần chờ

	go func() {
		defer wg.Done() // khi UE kết thúc thì báo "xong 1 việc"

		regReq := []byte{0x7E, 0x00, 0x41}
		ueToGnb <- regReq
		fmt.Println("UE: đã gửi Registration Request")

		traLoi := <-gnbToUe
		fmt.Printf("UE nhận: % X\n", traLoi)
	}()

	// ===== main: đứng chờ cho tới khi UE báo Done =====
	wg.Wait()
	fmt.Println("main: UE đã xong, kết thúc chương trình")
}
