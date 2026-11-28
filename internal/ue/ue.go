package ue

import (
	"bytes"
	"fmt"
	"net"
	"os"

	"my5g/internal/nas"
	"my5g/internal/sec"
)

// Emulated UE. Talks to the gNB over two channels (in place of the radio interface).
type UE struct {
	MCC, MNC, MSIN string
	K, OP          []byte // SIM data: key K and the operator constant OP

	ToGnb   chan []byte // UE → gNB
	FromGnb chan []byte // gNB → UE

	// Authentication results, used in Module 4 (Security Mode)
	NgKSI byte
	KAmf  []byte

	// Module 4: NAS security
	IMEISV     string // device identity, sent when requested by the network
	regRequest []byte // Registration Request kept for resending inside Security Mode Complete
	kNasInt    []byte // NAS integrity key
	ulCount    uint32 // number of integrity-protected messages sent by the UE (uplink COUNT)

	// Module 5–7
	Registered bool
	PduAccept  []byte // 5GSM PDU Session Establishment Accept message

	// Modules 9–11: data plane
	IP       net.IP      // IP allocated by the SMF (Module 9)
	DataUp   chan []byte // IP packets UE → gNB (in place of the radio, uplink)
	DataDown chan []byte // IP packets gNB → UE (downlink)
	tun      *os.File    // interface uesimtun0 (Module 11)

	// Module 13: end of lifecycle
	GUTI        []byte // 5G-GUTI assigned in Registration Accept (temporary identity, used for deregistration)
	PduReleased bool   // PDU Session Release Command received
}

const ptiRelease = 2 // procedure transaction identity (PTI) for the release procedure

// ReleasePduSession (Module 13): the UE requests release of PDU Session 1.
func (u *UE) ReleasePduSession() {
	sm := nas.BuildPduSessionReleaseRequest(1, ptiRelease)
	fmt.Printf("[UE ] 5GSM message: PDU Session Release Request (0xD1): % X\n", sm)
	u.sendProtected(nas.BuildULNasTransportSM(1, sm), nas.SecHeaderIntegrityCiphered)
}

// Deregister (Module 13): the UE requests deregistration (not a switch-off, so it waits for the Accept).
func (u *UE) Deregister() {
	id := u.GUTI
	kind := "5G-GUTI"
	if id == nil {
		id, kind = nas.SUCIFromRegRequest(u.regRequest), "SUCI"
	}
	msg := nas.BuildDeregistrationRequest(u.NgKSI, id)
	fmt.Printf("[UE ] Deregistration Request, identity %s: % X\n", kind, msg)
	u.sendProtected(msg, nas.SecHeaderIntegrityCiphered)
}

func New(mcc, mnc, msin string, k, op []byte) *UE {
	return &UE{
		MCC: mcc, MNC: mnc, MSIN: msin, K: k, OP: op,
		ToGnb:    make(chan []byte, 10),
		FromGnb:  make(chan []byte, 10),
		DataUp:   make(chan []byte, 100),
		DataDown: make(chan []byte, 100),
	}
}

// SUPI as IMSI digits: MCC + MNC + MSIN = "208930000000001"
func (u *UE) SUPI() string { return u.MCC + u.MNC + u.MSIN }

// StartRegistration: the UE powers on and sends a Registration Request to the gNB.
func (u *UE) StartRegistration() error {
	msg, err := nas.BuildRegistrationRequest(u.MCC, u.MNC, u.MSIN, false)
	if err != nil {
		return err
	}
	// Complete version: kept for resending inside Security Mode Complete (Module 4)
	if u.regRequest, err = nas.BuildRegistrationRequest(u.MCC, u.MNC, u.MSIN, true); err != nil {
		return err
	}
	fmt.Printf("[UE ] Sending %s, %d bytes: % X\n", nas.MessageName(msg), len(msg), msg)
	u.ToGnb <- msg
	return nil
}

// sendProtected: integrity-protects a message, sends it and increments the uplink COUNT.
func (u *UE) sendProtected(plain []byte, secHeader byte) {
	msg := nas.Protect(plain, secHeader, u.ulCount, u.kNasInt)
	fmt.Printf("[UE ] Sending %s (COUNT=%d)\n", nas.MessageName(msg), u.ulCount)
	u.ulCount++
	u.ToGnb <- msg
}

// Handle: the UE receives any message from the network and decides what to do.
func (u *UE) Handle(msg []byte) error {
	fmt.Printf("[UE ] Received %s, %d bytes\n", nas.MessageName(msg), len(msg))
	if len(msg) < 3 {
		return fmt.Errorf("message too short")
	}

	secHeader := msg[1] & 0x0F
	plain := msg
	switch secHeader {
	case nas.SecHeaderPlain:
		// plain message: accepted only before a security context exists (e.g. Authentication Request)
	case nas.SecHeaderIntegrityNew:
		// Security Mode Command: the keys must be derived FIRST before its own MAC can be verified
		return u.handleSecurityModeCommand(msg)
	default:
		if u.kNasInt == nil {
			return fmt.Errorf("received a protected message but the UE has no keys")
		}
		var err error
		if plain, err = nas.Unprotect(msg, u.kNasInt); err != nil {
			return err
		}
		fmt.Println("[UE ]   ✅ network MAC is valid")
	}

	switch plain[2] {
	case nas.MsgAuthRequest:
		return u.HandleAuthRequest(plain)
	case nas.MsgRegAccept:
		return u.handleRegistrationAccept(plain)
	case nas.MsgDeregAcceptUE: // Module 13
		u.Registered = false
		fmt.Println("[UE ]   👋 DEREGISTERED (Deregistration Accept)")
		return nil
	case 0x44: // Registration Reject: the 4th byte is the 5GMM cause (TS 24.501 §9.11.3.2)
		cause := byte(0)
		if len(plain) > 3 {
			cause = plain[3]
		}
		return fmt.Errorf("❌ Registration reject, 5GMM cause #%d", cause)
	case nas.MsgConfigUpdCmd:
		fmt.Println("[UE ]   (Configuration Update Command: informational, no reply required)")
		return nil
	case nas.MsgDLNasTransport:
		return u.handleDLNasTransport(plain)
	}
	fmt.Printf("[UE ]   (message type 0x%02X not handled)\n", plain[2])
	return nil
}

// ===== Module 4: Security Mode =====
func (u *UE) handleSecurityModeCommand(msg []byte) error {
	if len(msg) < 10 {
		return fmt.Errorf("Security Mode Command too short")
	}
	smc, err := nas.ParseSecModeCommand(msg[7:])
	if err != nil {
		return err
	}
	fmt.Printf("[UE ]   Network selected: ciphering NEA%d, integrity NIA%d; IMEISV requested=%v; Registration resend requested=%v\n",
		smc.CipherAlg, smc.IntegAlg, smc.ImeisvRequest, smc.ResendRegister)
	if smc.CipherAlg != 0 || smc.IntegAlg != 2 {
		return fmt.Errorf("only NEA0 + NIA2 are supported")
	}

	// 1. Derive the NAS integrity key from K_AMF (Module 3)
	u.kNasInt = sec.AlgKey(u.KAmf, sec.AlgTypeNASInt, smc.IntegAlg)
	fmt.Printf("[UE ]   K_NASint = % X\n", u.kNasInt)

	// 2. With the key available, verify the MAC of the Security Mode Command itself
	if _, err := nas.Unprotect(msg, u.kNasInt); err != nil {
		return err
	}
	fmt.Println("[UE ]   ✅ Security Mode Command MAC is valid → network holds the same K_AMF")

	// 3. Reply with Security Mode Complete, protected with the new context, COUNT starting at 0
	imeisv := ""
	if smc.ImeisvRequest {
		imeisv = u.IMEISV
	}
	var resend []byte
	if smc.ResendRegister {
		resend = u.regRequest
	}
	u.ulCount = 0
	u.sendProtected(nas.BuildSecModeComplete(imeisv, resend), nas.SecHeaderIntegrityCipheredN)
	return nil
}

// ===== Module 5: Registration Accept → Complete, then request a PDU Session =====
func (u *UE) handleRegistrationAccept(plain []byte) error {
	u.Registered = true
	u.GUTI = nas.ParseGUTI(plain) // Module 13: keep the temporary identity for deregistration
	fmt.Printf("[UE ]   🎉 REGISTERED (Registration Accept), 5G-GUTI: % X\n", u.GUTI)
	u.sendProtected(nas.BuildRegistrationComplete(), nas.SecHeaderIntegrityCiphered)

	// Module 6: like a real phone, request data connectivity right after registration
	u.RequestPduSession()
	return nil
}

// ===== Module 6: PDU Session Establishment Request =====
func (u *UE) RequestPduSession() {
	const psi, pti = 1, 1
	sm := nas.BuildPduSessionEstablishmentRequest(psi, pti)
	fmt.Printf("[UE ]   5GSM message: %s: % X\n", nas.SMMessageName(sm), sm)
	ul := nas.BuildULNasTransport(psi, sm, 0x01, nas.SliceSD, "internet")
	u.sendProtected(ul, nas.SecHeaderIntegrityCiphered)
}

// 5GSM messages from the SMF arrive inside DL NAS Transport
func (u *UE) handleDLNasTransport(plain []byte) error {
	sm, err := nas.ExtractN1SM(plain)
	if err != nil {
		return err
	}
	fmt.Printf("[UE ]   Inner message: %s, %d bytes\n", nas.SMMessageName(sm), len(sm))
	if len(sm) > 3 && sm[3] == nas.MsgPduEstAccept {
		// Module 9: read the IP address allocated to the UE by the SMF
		acc, err := nas.ParsePduAccept(sm)
		if err != nil {
			return err
		}
		u.PduAccept = sm
		u.IP = acc.IP
		fmt.Printf("[UE ]   🌐 PDU Session %d: UE IP = %s (type %d = IPv4, SSC mode %d)\n",
			acc.SessionID, acc.IP, acc.SessionType, acc.SSCMode)
	}
	// Module 13: the network accepts the release → the UE confirms it
	if len(sm) > 3 && sm[3] == nas.MsgPduRelCommand {
		cause := byte(0)
		if len(sm) > 4 {
			cause = sm[4]
		}
		u.PduReleased = true
		u.PduAccept = nil
		fmt.Printf("[UE ]   PDU Session Release Command, 5GSM cause #%d → sending Release Complete\n", cause)
		u.sendProtected(nas.BuildULNasTransportSM(sm[1], nas.BuildPduSessionReleaseComplete(sm[1], sm[2])),
			nas.SecHeaderIntegrityCiphered)
	}
	if len(sm) > 3 && sm[3] == nas.MsgPduRelReject {
		fmt.Println("[UE ]   ❌ PDU session release reject")
	}
	return nil
}

// Receive: waits for the next message from the network.
func (u *UE) Receive() []byte {
	msg := <-u.FromGnb
	fmt.Printf("[UE ] Received %s, %d bytes\n", nas.MessageName(msg), len(msg))
	return msg
}

// HandleAuthRequest: solves the 5G-AKA challenge (TS 33.501 §6.1.3.2).
//  1. Run Milenage with K, OPc and RAND → MAC-A, RES, CK, IK, AK
//  2. Recover SQN from AUTN and verify MAC-A → does the network really know K?
//  3. Compute RES* and send it back            → proves the UE really holds K
//  4. Derive the key chain K_AUSF → K_SEAF → K_AMF (used in Module 4)
func (u *UE) HandleAuthRequest(msg []byte) error {
	req, err := nas.ParseAuthRequest(msg)
	if err != nil {
		return err
	}
	fmt.Printf("[UE ]   RAND = % X\n", req.RAND)
	fmt.Printf("[UE ]   AUTN = % X\n", req.AUTN)

	// AUTN = (SQN ⊕ AK) [6 byte] || AMF [2 byte] || MAC-A [8 byte]
	sqnXorAk, amfField, macFromNet := req.AUTN[0:6], req.AUTN[6:8], req.AUTN[8:16]

	opc, err := sec.ComputeOPc(u.K, u.OP)
	if err != nil {
		return err
	}
	m, err := sec.NewMilenage(u.K, opc)
	if err != nil {
		return err
	}

	// Pass 1: only AK is needed to unmask SQN (AK does not depend on SQN)
	v, err := m.Run(req.RAND, make([]byte, 6), amfField)
	if err != nil {
		return err
	}
	sqn := make([]byte, 6)
	for i := range sqn {
		sqn[i] = sqnXorAk[i] ^ v.AK[i]
	}
	// Pass 2: with the real SQN, MAC-A can be computed correctly
	if v, err = m.Run(req.RAND, sqn, amfField); err != nil {
		return err
	}
	fmt.Printf("[UE ]   SQN  = % X\n", sqn)

	if !bytes.Equal(v.MacA, macFromNet) {
		fmt.Println("[UE ]   ❌ MAC-A mismatch: fake network, or wrong K/OP in the SIM")
		u.ToGnb <- nas.BuildAuthFailure(nas.Cause5GMMMacFail)
		return fmt.Errorf("MAC failure")
	}
	fmt.Println("[UE ]   ✅ MAC-A matches: the network knows K → genuine network")
	// (A real UE also checks that SQN is fresher than the last one to prevent replay; skipped here)

	sn := sec.ServingNetworkName(u.MCC, u.MNC)
	resStar := sec.ResStar(v.CK, v.IK, sn, req.RAND, v.Res)

	kAusf := sec.KAusf(v.CK, v.IK, sn, sqnXorAk)
	kSeaf := sec.KSeaf(kAusf, sn)
	u.KAmf = sec.KAmf(kSeaf, u.SUPI(), req.ABBA)
	u.NgKSI = req.NgKSI
	fmt.Printf("[UE ]   RES* = % X\n", resStar)
	fmt.Printf("[UE ]   K_AMF = % X\n", u.KAmf)

	resp := nas.BuildAuthResponse(resStar)
	fmt.Printf("[UE ] Sending %s, %d bytes\n", nas.MessageName(resp), len(resp))
	u.ToGnb <- resp
	return nil
}
