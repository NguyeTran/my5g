package gnb

import (
	"fmt"
	"net"
	"sync"

	"my5g/internal/gtp"
)

// UserPlane: phần dữ liệu của gNB (Module 10), có thể ĐỔI đường hầm khi handover (Module 12).
//   - Chiều lên:  gói IP từ UE (channel up) → bọc GTP-U với UL TEID → UDP tới UPF:2152, qua "chân" đang dùng
//   - Chiều xuống: mỗi chân (mỗi gNB) nghe UDP 2152 trên IP N3 của mình, mở GTP-U,
//     kiểm tra TEID = DL TEID của chân đó → gói IP cho UE (channel down)
//
// "Chân" (leg) = một đầu đường hầm phía gNB. Trước handover chỉ có chân gNB1;
// handover thêm chân gNB2 và chuyển chiều lên sang chân mới.
type UserPlane struct {
	mu     sync.Mutex
	active *leg
	legs   map[string]*leg
	down   chan<- []byte
}

type leg struct {
	name string
	conn *net.UDPConn
	upf  *net.UDPAddr
	t    Tunnel
	qfi  byte
}

func NewUserPlane(down chan<- []byte) *UserPlane {
	return &UserPlane{down: down, legs: map[string]*leg{}}
}

// Use chuyển chiều lên sang chân có tên name (UE đã sang gNB đó).
func (p *UserPlane) Use(name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if l, ok := p.legs[name]; ok {
		p.active = l
		fmt.Printf("[UP ] Chiều lên giờ đi qua %s\n", name)
	}
}

// AddLeg mở UDP 2152 trên IP N3 của gNB trong t và bắt đầu nhận downlink.
// Chân đầu tiên tự thành chân đang dùng; các chân sau phải gọi Use (lúc UE thật sự sang trạm đó).
func (p *UserPlane) AddLeg(name string, t Tunnel) error {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: t.GnbIP, Port: gtp.Port})
	if err != nil {
		return fmt.Errorf("không mở được UDP %s:%d: %w", t.GnbIP, gtp.Port, err)
	}
	l := &leg{name: name, conn: conn, upf: &net.UDPAddr{IP: t.UpfIP, Port: gtp.Port}, t: t, qfi: 1}
	if len(t.QFIs) > 0 {
		l.qfi = byte(t.QFIs[0])
	}
	go p.downlink(l)
	p.mu.Lock()
	p.legs[name] = l
	if p.active == nil {
		p.active = l
	}
	p.mu.Unlock()
	fmt.Printf("[%s] GTP-U sẵn sàng: nghe %s:%d (DL TEID 0x%08X), gửi tới %s (UL TEID 0x%08X)\n",
		name, t.GnbIP, gtp.Port, t.DlTEID, l.upf, t.UlTEID)
	return nil
}

// SetUplink cập nhật đầu hầm phía UPF của chân đang dùng (UPF có thể cấp lại sau handover).
func (p *UserPlane) SetUplink(upfIP net.IP, ulTEID uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active != nil && upfIP != nil {
		p.active.upf = &net.UDPAddr{IP: upfIP, Port: gtp.Port}
		p.active.t.UlTEID = ulTEID
	}
}

// RunUplink: lấy gói IP từ UE, gửi qua chân đang dùng.
func (p *UserPlane) RunUplink(up <-chan []byte) {
	for ipPkt := range up {
		p.mu.Lock()
		l := p.active
		p.mu.Unlock()
		if l == nil {
			continue
		}
		if _, err := l.conn.WriteToUDP(gtp.Encap(l.t.UlTEID, l.qfi, ipPkt), l.upf); err != nil {
			fmt.Printf("[%s] lỗi gửi GTP-U: %v\n", l.name, err)
		}
	}
}

// downlink: vòng lặp nhận gói từ UPF trên một chân.
func (p *UserPlane) downlink(l *leg) {
	buf := make([]byte, 65535)
	for {
		n, _, err := l.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		teid, typ, payload, err := gtp.Decap(buf[:n])
		if err != nil {
			fmt.Printf("[%s] bỏ gói GTP-U lỗi: %v\n", l.name, err)
			continue
		}
		if typ != gtp.MsgGPDU || teid != l.t.DlTEID {
			fmt.Printf("[%s] bỏ gói GTP-U loại 0x%02X, TEID 0x%08X\n", l.name, typ, teid)
			continue
		}
		pkt := make([]byte, len(payload))
		copy(pkt, payload)
		fmt.Printf("[%s] ↓ GTP-U TEID 0x%08X\n", l.name, teid)
		p.down <- pkt
	}
}

// RunUserPlane: cách gọi cũ (một gNB, không handover), giữ lại cho tương thích.
func RunUserPlane(t Tunnel, up <-chan []byte, down chan<- []byte) error {
	p := NewUserPlane(down)
	if err := p.AddLeg("gNB", t); err != nil {
		return err
	}
	p.RunUplink(up)
	return nil
}
