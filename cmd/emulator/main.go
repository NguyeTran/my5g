package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"

	"github.com/ishidawataru/sctp"

	"my5g/internal/gnb"
	"my5g/internal/nas"
	"my5g/internal/ue"
)

const (
	amfIP   = "192.168.56.101"
	amfPort = 38412

	// Subscriber provisioned via WebConsole: imsi-208930000000001 (OP type)
	mcc    = "208"
	mnc    = "93"
	msin   = "0000000001"
	keyK   = "8baf473f2f8fd09487cccbd7097c6862"
	keyOP  = "8e27b6af0e692e750f32667a3b14605d"
	imeisv = "4370816125816151"

	ranUeID = 1 // RAN-UE-NGAP-ID assigned by the gNB to the first UE

	gnbN3IP = "192.168.56.102" // gNB N3 IP (ueransim VM): the UPF sends downlink data here

	gnb2IP = "192.168.56.112" // Module 12: gNB2 N2/N3 IP (secondary IP on the ueransim VM)
)

// Command-line flags: run a procedure automatically N seconds after the PDU Session is up (0 = manual only)
var (
	xnAfter = flag.Int("ho", 0, "perform an Xn handover to gNB2 after N seconds")
	n2After = flag.Int("n2", 0, "perform an N2 handover to gNB2 after N seconds")
	sliceSD = flag.String("sd", "010203", "slice SD (SST 1): 010203 → UPF1, 112233 → UPF2 / Mini-UPF")
	quitAft = flag.Int("quit", 0, "release the session, deregister and exit after N seconds")
)

func main() {
	flag.Parse()
	if sd, err := hex.DecodeString(*sliceSD); err == nil && len(sd) == 3 {
		nas.SliceSD = sd
	}
	k, _ := hex.DecodeString(keyK)
	op, _ := hex.DecodeString(keyOP)

	// ===== Module 1: gNB connects to the AMF, NG Setup =====
	// Bind source IP 192.168.56.102: otherwise SCTP multi-homing also includes gNB2's secondary IP .112,
	// and the AMF may send gNB1's messages to .112 → confusing pcaps.
	conn, err := gnb.DialAMFFrom(gnbN3IP, amfIP, amfPort)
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

	// ===== Module 2: UE powers on, sends Registration Request inside InitialUEMessage =====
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

	// ===== Modules 3–7: signaling loop =====
	// Each iteration: gNB reads one message from the AMF → performs the gNB part → passes the NAS PDU to the UE
	//           → the UE processes it and may produce a reply → the gNB wraps it in UplinkNASTransport to the AMF.
	var amfUeID int64
	var tunnel gnb.Tunnel // Module 8: GTP-U tunnel of the PDU Session
	var nextDlTEID uint32 // DL TEIDs allocated by the gNB: 1, 2, 3...
	for {
		m, err := gnb.Parse(readNGAP(conn))
		if err != nil {
			log.Fatal(err)
		}
		if m.AmfUeID != 0 {
			amfUeID = m.AmfUeID // remember the AMF-UE-NGAP-ID
		}
		fmt.Printf("\n[gNB] ← AMF: %s (AMF-UE-NGAP-ID=%d)\n", m.Name, amfUeID)

		switch m.Name {
		case "InitialContextSetupRequest": // Module 5: AMF asks the gNB to store the UE context
			resp, err := gnb.BuildInitialContextSetupResponse(amfUeID, ranUeID)
			if err != nil {
				log.Fatal(err)
			}
			conn.Write(resp)
			fmt.Println("[gNB] → AMF: InitialContextSetupResponse")

		case "PDUSessionResourceSetupRequest":
			for _, s := range m.PDUSessions {
				// Module 7: UPF-side tunnel endpoint
				fmt.Printf("[gNB]   PDU Session %d: UPF N3 = %s, UL TEID = 0x%08X, QFI = %v, type = %d (0 = IPv4)\n",
					s.ID, s.UpfIP, s.UlTEID, s.QFIs, s.PDUType)
				if s.NasPdu != nil {
					m.NasPdu = s.NasPdu // the NAS PDU for the UE is carried per session
				}

				// Module 8: the gNB allocates a DL TEID and reports its tunnel endpoint to the SMF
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

		// Pass the NAS PDU (if any) to the UE
		if m.NasPdu != nil {
			if err := u.Handle(m.NasPdu); err != nil {
				log.Fatal("[UE ] ", err)
			}
		}

		// Relay every message the UE just produced to the AMF
		for len(u.ToGnb) > 0 {
			ul, err := gnb.BuildUplinkNASTransport(amfUeID, ranUeID, <-u.ToGnb)
			if err != nil {
				log.Fatal(err)
			}
			conn.Write(ul)
			fmt.Println("[gNB] → AMF: UplinkNASTransport")
		}

		// Module 8 milestone: both tunnel endpoints known → PDU Session established
		if u.PduAccept != nil && tunnel.DlTEID != 0 {
			fmt.Println("\n✅ PDU SESSION ESTABLISHED. GTP-U tunnel endpoints:")
			fmt.Printf("   Uplink   gNB → UPF: to %s, TEID 0x%08X\n", tunnel.UpfIP, tunnel.UlTEID)
			fmt.Printf("   Downlink UPF → gNB: to %s, TEID 0x%08X\n", tunnel.GnbIP, tunnel.DlTEID)
			break
		}
	}

	// ===== Modules 10–13: data plane, handover, release, deregistration (control.go) =====
	runControl(conn, amfUeID, tunnel, u)
}

// readNGAP: reads exactly one NGAP message from the AMF (SCTP preserves message boundaries).
func readNGAP(conn *sctp.SCTPConn) []byte {
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		log.Fatal("read from AMF failed: ", err)
	}
	return buf[:n]
}
