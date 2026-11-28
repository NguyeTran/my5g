package gnb

import (
	"fmt"
	"net"
	"sync"

	"my5g/internal/gtp"
)

// UserPlane: the gNB data plane (Module 10), able to SWITCH tunnels on handover (Module 12).
//   - Uplink:   IP packets from the UE (channel up) → GTP-U with the UL TEID → UDP to UPF:2152, via the active leg
//   - Downlink: each leg (each gNB) listens on UDP 2152 at its own N3 IP, decapsulates GTP-U,
//     checks TEID = that leg's DL TEID → IP packet to the UE (channel down)
//
// "Leg" = one gNB-side tunnel endpoint. Before handover there is only the gNB1 leg;
// handover adds the gNB2 leg and switches the uplink to it.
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

// Use switches the uplink to the leg named name (the UE has moved to that gNB).
func (p *UserPlane) Use(name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if l, ok := p.legs[name]; ok {
		p.active = l
		fmt.Printf("[UP ] Uplink now goes via %s\n", name)
	}
}

// AddLeg opens UDP 2152 on the gNB N3 IP in t and starts receiving downlink.
// The first leg becomes active automatically; later legs require Use (when the UE actually moves there).
func (p *UserPlane) AddLeg(name string, t Tunnel) error {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: t.GnbIP, Port: gtp.Port})
	if err != nil {
		return fmt.Errorf("failed to open UDP %s:%d: %w", t.GnbIP, gtp.Port, err)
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
	fmt.Printf("[%s] GTP-U ready: listening on %s:%d (DL TEID 0x%08X), sending to %s (UL TEID 0x%08X)\n",
		name, t.GnbIP, gtp.Port, t.DlTEID, l.upf, t.UlTEID)
	return nil
}

// SetUplink updates the UPF-side endpoint of the active leg (the UPF may reallocate it after handover).
func (p *UserPlane) SetUplink(upfIP net.IP, ulTEID uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active != nil && upfIP != nil {
		p.active.upf = &net.UDPAddr{IP: upfIP, Port: gtp.Port}
		p.active.t.UlTEID = ulTEID
	}
}

// RunUplink: takes IP packets from the UE and sends them via the active leg.
func (p *UserPlane) RunUplink(up <-chan []byte) {
	for ipPkt := range up {
		p.mu.Lock()
		l := p.active
		p.mu.Unlock()
		if l == nil {
			continue
		}
		if _, err := l.conn.WriteToUDP(gtp.Encap(l.t.UlTEID, l.qfi, ipPkt), l.upf); err != nil {
			fmt.Printf("[%s] GTP-U send error: %v\n", l.name, err)
		}
	}
}

// downlink: receive loop for packets from the UPF on one leg.
func (p *UserPlane) downlink(l *leg) {
	buf := make([]byte, 65535)
	for {
		n, _, err := l.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		teid, typ, payload, err := gtp.Decap(buf[:n])
		if err != nil {
			fmt.Printf("[%s] dropping malformed GTP-U packet: %v\n", l.name, err)
			continue
		}
		if typ != gtp.MsgGPDU || teid != l.t.DlTEID {
			fmt.Printf("[%s] dropping GTP-U packet type 0x%02X, TEID 0x%08X\n", l.name, typ, teid)
			continue
		}
		pkt := make([]byte, len(payload))
		copy(pkt, payload)
		fmt.Printf("[%s] ↓ GTP-U TEID 0x%08X\n", l.name, teid)
		p.down <- pkt
	}
}

// RunUserPlane: legacy entry point (single gNB, no handover), kept for compatibility.
func RunUserPlane(t Tunnel, up <-chan []byte, down chan<- []byte) error {
	p := NewUserPlane(down)
	if err := p.AddLeg("gNB", t); err != nil {
		return err
	}
	p.RunUplink(up)
	return nil
}
