package main

// After the PDU Session is up: data plane (Modules 10–11), Xn/N2 handover (Module 12) and
// PDU Session release + deregistration (Module 13).
//
// From here on TWO gNBs may talk to the AMF at the same time, so each gNB has its own "ranCtx":
// a dedicated SCTP association, a reader goroutine feeding messages into channel rx, and its own pair of UE IDs.
// A single control loop (runControl) handles both user commands and messages from both gNBs.

import (
	"bufio"
	"fmt"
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

// ranCtx: one gNB and the UE's identity on that gNB.
type ranCtx struct {
	name    string
	conn    *sctp.SCTPConn
	rx      chan []byte
	amfUeID int64 // AMF-UE-NGAP-ID assigned by the AMF while the UE is served by this gNB
	ranUeID int64 // RAN-UE-NGAP-ID assigned to the UE by this gNB
}

func newRan(name string, conn *sctp.SCTPConn, amfUeID, ranUeID int64) *ranCtx {
	r := &ranCtx{name: name, conn: conn, rx: make(chan []byte, 32), amfUeID: amfUeID, ranUeID: ranUeID}
	go func() { // reader goroutine: every incoming NGAP message → r.rx
		buf := make([]byte, 65535)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			b := make([]byte, n)
			copy(b, buf[:n])
			r.rx <- b
		}
	}()
	return r
}

func (r *ranCtx) send(b []byte, what string) {
	r.conn.Write(b)
	fmt.Printf("[%s] → AMF: %s\n", r.name, what)
}

var (
	u      *ue.UE
	up     *gnb.UserPlane
	tun0   gnb.Tunnel // initial tunnel (on gNB1)
	r1, r2 *ranCtx    // gNB1, gNB2
	active *ranCtx    // gNB currently serving the UE: UE NAS messages are relayed through it
)

func rxOf(r *ranCtx) chan []byte {
	if r == nil {
		return nil // nil channel: select never picks this case
	}
	return r.rx
}

func runControl(conn *sctp.SCTPConn, amfUeID int64, tunnel gnb.Tunnel, theUE *ue.UE) {
	u, tun0 = theUE, tunnel
	r1 = newRan("gNB1", conn, amfUeID, ranUeID)
	active = r1

	// ----- Modules 10–11: data plane -----
	up = gnb.NewUserPlane(u.DataDown)
	if err := up.AddLeg("gNB1", tunnel); err != nil {
		fmt.Println("❌", err)
		return
	}
	go up.RunUplink(u.DataUp)
	if err := u.StartDataPlane(); err != nil {
		fmt.Println("❌", err)
		return
	}
	defer u.StopDataPlane()

	// ----- Commands: keyboard input, timers, Ctrl+C -----
	cmds := make(chan string, 4)
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			cmds <- strings.TrimSpace(sc.Text())
		}
	}()
	after := func(sec int, c string) {
		if sec > 0 {
			time.AfterFunc(time.Duration(sec)*time.Second, func() { cmds <- c })
		}
	}
	after(*xnAfter, "h")
	after(*n2After, "n")
	after(*quitAft, "q")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() { <-sig; cmds <- "q" }()

	fmt.Printf("\n🚀 Open another terminal and run:  ping -I %s 8.8.8.8\n", ue.TunName)
	fmt.Println("   Commands: h = Xn handover | n = N2 handover | r = release PDU Session | d = deregister | q = quit (Ctrl+C also works)")

	handedOver := false
	for {
		select {
		case c := <-cmds:
			switch c {
			case "h", "n":
				if handedOver {
					fmt.Println("(already handed over to gNB2)")
					continue
				}
				var err error
				if c == "h" {
					err = xnHandover()
				} else {
					err = n2Handover()
				}
				if err != nil {
					fmt.Println("❌", err)
				} else {
					handedOver = true
				}
			case "r":
				releasePdu()
			case "d":
				deregister()
			case "q":
				// Graceful exit: release the session and deregister so the core keeps no stale UE context
				fmt.Println("\n========== EXIT: PDU Session release + deregistration ==========")
				if u.Registered {
					if u.PduAccept != nil {
						releasePdu()
					}
					deregister()
				}
				fmt.Println("Cleaning up...")
				return
			}
		case b := <-rxOf(r1):
			handleBytes(r1, b)
		case b := <-rxOf(r2):
			handleBytes(r2, b)
		}
	}
}

func handleBytes(r *ranCtx, b []byte) {
	m, err := gnb.Parse(b)
	if err != nil {
		fmt.Printf("[%s] %v\n", r.name, err)
		return
	}
	fmt.Printf("[%s] ← AMF: %s\n", r.name, m.Name)
	handleMsg(r, m)
}

// handleMsg: common gNB handling for a message nobody is currently waiting for.
func handleMsg(r *ranCtx, m *gnb.Msg) {
	switch m.Name {
	case "UEContextReleaseCommand": // AMF orders UE context removal (after deregistration / at the source gNB after N2 handover)
		amfID, ranID := r.amfUeID, r.ranUeID
		if m.AmfUeID != 0 { // use exactly the ID pair given in the command
			amfID, ranID = m.AmfUeID, m.RanUeID
		}
		if b, err := gnb.BuildUEContextReleaseComplete(amfID, ranID); err == nil {
			r.send(b, "UEContextReleaseComplete")
		}
	case "PDUSessionResourceReleaseCommand": // AMF orders the session tunnel to be torn down
		for _, s := range m.PDUSessions {
			if b, err := gnb.BuildPDUSessionResourceReleaseResponse(r.amfUeID, r.ranUeID, s.ID); err == nil {
				r.send(b, fmt.Sprintf("PDUSessionResourceReleaseResponse (PDU Session %d)", s.ID))
			}
		}
	}
	if m.NasPdu != nil {
		if err := u.Handle(m.NasPdu); err != nil {
			fmt.Println("[UE ]", err)
		}
	}
	flushUE()
}

// flushUE: sends every message the UE just produced to the AMF, via the serving gNB.
func flushUE() {
	for len(u.ToGnb) > 0 {
		if b, err := gnb.BuildUplinkNASTransport(active.amfUeID, active.ranUeID, <-u.ToGnb); err == nil {
			active.send(b, "UplinkNASTransport")
		}
	}
}

// waitFor waits for one of the given messages (from any gNB); other messages are handled as usual.
func waitFor(timeout time.Duration, names ...string) (*ranCtx, *gnb.Msg, error) {
	deadline := time.After(timeout)
	for {
		var r *ranCtx
		var b []byte
		select {
		case b = <-rxOf(r1):
			r = r1
		case b = <-rxOf(r2):
			r = r2
		case <-deadline:
			return nil, nil, fmt.Errorf("timed out after %v waiting for %v", timeout, names)
		}
		m, err := gnb.Parse(b)
		if err != nil {
			fmt.Printf("[%s] %v\n", r.name, err)
			continue
		}
		fmt.Printf("[%s] ← AMF: %s\n", r.name, m.Name)
		for _, n := range names {
			if m.Name == n {
				return r, m, nil
			}
		}
		handleMsg(r, m)
	}
}

// bringUpGnb2: gNB2 opens SCTP from its own IP and performs NG Setup (gNB-ID 2) before taking part in handover.
func bringUpGnb2() error {
	if r2 != nil {
		return nil
	}
	conn2, err := gnb.DialAMFFrom(gnb2IP, amfIP, amfPort)
	if err != nil {
		return err
	}
	req, err := gnb.BuildNGSetupRequestID(2)
	if err != nil {
		return err
	}
	conn2.Write(req)
	if err := gnb.HandleNGSetupReply(readNGAP(conn2)); err != nil {
		return err
	}
	fmt.Println("[gNB2] NG Setup complete (gNB-ID 2)")
	r2 = newRan("gNB2", conn2, 0, 0)
	return nil
}

// ===== Module 12a: Xn handover (target gNB notifies the AMF with PathSwitchRequest) =====
func xnHandover() error {
	fmt.Println("\n========== XN HANDOVER: gNB1 → gNB2 ==========")
	if err := bringUpGnb2(); err != nil {
		return err
	}
	start := time.Now() // measured from the start of the procedure (after gNB2 is up), same as N2
	// (Over Xn, gNB1 has already handed the UE over to gNB2.) gNB2 allocates its own UE ID and DL TEID
	// and opens a new GTP-U leg; the UE is already on gNB2, so uplink goes through gNB2 immediately.
	t2 := tun0
	t2.GnbIP = net.ParseIP(gnb2IP)
	t2.DlTEID = 0x100
	if err := up.AddLeg("gNB2", t2); err != nil {
		return err
	}
	up.Use("gNB2")
	r2.ranUeID = 1

	ps, err := gnb.BuildPathSwitchRequest(r1.amfUeID, r2.ranUeID, t2)
	if err != nil {
		return err
	}
	r2.send(ps, fmt.Sprintf("PathSwitchRequest (Source AMF-UE-NGAP-ID=%d, new DL %s TEID 0x%08X)",
		r1.amfUeID, gnb2IP, t2.DlTEID))

	_, m, err := waitFor(5*time.Second, "PathSwitchRequestAcknowledge", "PathSwitchRequestFailure")
	if err != nil {
		return err
	}
	res, err := gnb.ParsePathSwitchReply(m.Raw)
	if err != nil {
		return err
	}
	r2.amfUeID = res.AmfUeID
	for _, s := range res.Ul {
		if s.UpfIP != nil {
			up.SetUplink(s.UpfIP, s.UlTEID)
			fmt.Printf("[gNB2]   PDU Session %d: uplink to UPF %s, UL TEID 0x%08X\n", s.ID, s.UpfIP, s.UlTEID)
		}
	}
	active = r2
	fmt.Printf("✅ XN HANDOVER COMPLETE in %v (AMF-UE-NGAP-ID=%d, NCC=%d). UE keeps its IP, data now flows via gNB2.\n",
		time.Since(start).Round(time.Millisecond), res.AmfUeID, res.NCC)
	return nil
}

// ===== Module 12b: N2 handover (coordinated by the AMF from the start) =====
func n2Handover() error {
	fmt.Println("\n========== N2 HANDOVER: gNB1 → gNB2 ==========")
	if err := bringUpGnb2(); err != nil {
		return err
	}
	start := time.Now()

	// 1. gNB1 (source) requests handover of the UE to gNB-ID 2
	b, err := gnb.BuildHandoverRequired(r1.amfUeID, r1.ranUeID, 2, gnb.NRCellID2(), tun0)
	if err != nil {
		return err
	}
	r1.send(b, "HandoverRequired (target: gNB-ID 2, cell 0x000000020)")

	// 2. AMF asks gNB2: HandoverRequest (carrying the UPF tunnel endpoint for gNB2)
	_, m, err := waitFor(5*time.Second, "HandoverRequest", "HandoverPreparationFailure")
	if err != nil {
		return err
	}
	if m.Name != "HandoverRequest" || len(m.PDUSessions) == 0 {
		return fmt.Errorf("rejected by AMF: %s", m.Name)
	}
	s := m.PDUSessions[0]
	fmt.Printf("[gNB2]   new AMF-UE-NGAP-ID=%d; PDU Session %d: UPF %s, UL TEID 0x%08X, QFI %v\n",
		m.AmfUeID, s.ID, s.UpfIP, s.UlTEID, s.QFIs)

	// 3. gNB2 admits the UE: allocates an ID + DL TEID, opens a GTP-U leg (NOT used yet: the UE is still on gNB1)
	t2 := tun0
	t2.GnbIP = net.ParseIP(gnb2IP)
	t2.DlTEID = 0x200
	t2.UpfIP, t2.UlTEID = s.UpfIP, s.UlTEID
	if len(s.QFIs) > 0 {
		t2.QFIs = s.QFIs
	}
	if err := up.AddLeg("gNB2", t2); err != nil {
		return err
	}
	r2.amfUeID, r2.ranUeID = m.AmfUeID, 1
	if b, err = gnb.BuildHandoverRequestAcknowledge(r2.amfUeID, r2.ranUeID, t2); err != nil {
		return err
	}
	r2.send(b, fmt.Sprintf("HandoverRequestAcknowledge (new DL %s TEID 0x%08X)", gnb2IP, t2.DlTEID))

	// 4. AMF tells gNB1: HandoverCommand → gNB1 orders the UE to move to gNB2 (over the radio, emulated here)
	if _, m, err = waitFor(5*time.Second, "HandoverCommand", "HandoverPreparationFailure"); err != nil {
		return err
	}
	if m.Name != "HandoverCommand" {
		return fmt.Errorf("rejected by AMF: %s", m.Name)
	}
	fmt.Println("[gNB1]   (RRC) instructing the UE to move to gNB2")
	up.Use("gNB2")
	active = r2

	// 5. UE has arrived at gNB2: HandoverNotify → AMF/SMF switch the downlink to gNB2
	if b, err = gnb.BuildHandoverNotify(r2.amfUeID, r2.ranUeID, gnb.NRCellID2()); err != nil {
		return err
	}
	r2.send(b, "HandoverNotify")

	// 6. AMF tells gNB1 to release the old UE context
	if r, m, err := waitFor(5*time.Second, "UEContextReleaseCommand"); err == nil {
		handleMsg(r, m)
	} else {
		fmt.Println("(no UEContextReleaseCommand received for gNB1:", err, ")")
	}
	fmt.Printf("✅ N2 HANDOVER COMPLETE in %v. UE keeps its IP, data now flows via gNB2.\n", time.Since(start).Round(time.Millisecond))
	return nil
}

// ===== Module 13a: UE-requested PDU Session release =====
func releasePdu() {
	if u.PduAccept == nil {
		fmt.Println("(the UE has no active PDU Session)")
		return
	}
	fmt.Println("\n========== PDU SESSION RELEASE ==========")
	u.ReleasePduSession()
	flushUE()
	// AMF sends PDUSessionResourceReleaseCommand (carrying the NAS release command) → answered in handleMsg
	r, m, err := waitFor(5*time.Second, "PDUSessionResourceReleaseCommand")
	if err != nil {
		fmt.Println("❌", err)
		return
	}
	handleMsg(r, m)
	time.Sleep(300 * time.Millisecond)
	fmt.Println("✅ PDU SESSION RELEASED")
}

// ===== Module 13b: UE-originating deregistration =====
func deregister() {
	if !u.Registered {
		fmt.Println("(the UE is not registered)")
		return
	}
	fmt.Println("\n========== DEREGISTRATION ==========")
	u.Deregister()
	flushUE()
	// AMF: Deregistration Accept (in DownlinkNASTransport), then UEContextReleaseCommand
	r, m, err := waitFor(5*time.Second, "UEContextReleaseCommand")
	if err != nil {
		fmt.Println("❌", err)
		return
	}
	handleMsg(r, m)
	fmt.Println("✅ DEREGISTERED, gNB has released the UE context")
}
