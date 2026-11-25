package gnb

import (
	"fmt"
	"net"

	"my5g/internal/gtp"
)

// RunUserPlane: phần dữ liệu của gNB (Module 10).
//   - Chiều lên:  gói IP từ UE (channel up)   → bọc GTP-U, TEID = UL TEID → UDP tới UPF:2152
//   - Chiều xuống: UDP từ UPF (cổng 2152)     → mở GTP-U, kiểm tra TEID = DL TEID → gói IP cho UE (channel down)
func RunUserPlane(t Tunnel, up <-chan []byte, down chan<- []byte) error {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: t.GnbIP, Port: gtp.Port})
	if err != nil {
		return fmt.Errorf("không mở được UDP %s:%d: %w", t.GnbIP, gtp.Port, err)
	}
	upf := &net.UDPAddr{IP: t.UpfIP, Port: gtp.Port}
	qfi := byte(1)
	if len(t.QFIs) > 0 {
		qfi = byte(t.QFIs[0])
	}
	fmt.Printf("[gNB] GTP-U sẵn sàng: nghe %s:%d, gửi tới %s\n", t.GnbIP, gtp.Port, upf)

	// Goroutine chiều lên
	go func() {
		for ipPkt := range up {
			if _, err := conn.WriteToUDP(gtp.Encap(t.UlTEID, qfi, ipPkt), upf); err != nil {
				fmt.Println("[gNB] lỗi gửi GTP-U:", err)
			}
		}
	}()

	// Vòng lặp chiều xuống
	buf := make([]byte, 65535)
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			return err
		}
		teid, typ, payload, err := gtp.Decap(buf[:n])
		if err != nil {
			fmt.Println("[gNB] bỏ gói GTP-U lỗi:", err)
			continue
		}
		if typ != gtp.MsgGPDU || teid != t.DlTEID {
			fmt.Printf("[gNB] bỏ gói GTP-U loại 0x%02X, TEID 0x%08X\n", typ, teid)
			continue
		}
		pkt := make([]byte, len(payload))
		copy(pkt, payload)
		down <- pkt
	}
}
