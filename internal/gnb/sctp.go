package gnb

import (
	"encoding/binary"
	"fmt"
	"net"
	"unsafe"

	"github.com/ishidawataru/sctp"
)

// NGAP PPID per TS 38.412 §7
const ngapPPID = 60

// The library passes the PPID to the kernel as is, but the kernel expects network byte order (big-endian).
// This function byte-swaps the value 60 accordingly.
func ppidNetworkOrder(p uint32) uint32 {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], p)     // 60 → 00 00 00 3C
	return binary.NativeEndian.Uint32(b[:]) // re-read in host byte order
}

// DialAMF opens an SCTP association to the AMF with PPID=60 and stream 0 for every outgoing message.
func DialAMF(amfIP string, port int) (*sctp.SCTPConn, error) {
	return DialAMFFrom("", amfIP, port)
}

// DialAMFFrom is like DialAMF but binds a source IP (localIP). Used for the second gNB (handover):
// each gNB has its own N2 IP so the AMF can tell the two base stations apart.
func DialAMFFrom(localIP, amfIP string, port int) (*sctp.SCTPConn, error) {
	addr := &sctp.SCTPAddr{
		IPAddrs: []net.IPAddr{{IP: net.ParseIP(amfIP)}},
		Port:    port,
	}
	var laddr *sctp.SCTPAddr
	if localIP != "" {
		laddr = &sctp.SCTPAddr{IPAddrs: []net.IPAddr{{IP: net.ParseIP(localIP)}}}
	}

	conn, err := sctp.DialSCTP("sctp", laddr, addr)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to AMF %s:%d: %w", amfIP, port, err)
	}

	// Disable Nagle (SCTP_NODELAY): send each message immediately instead of bundling it behind an unacknowledged one.
	// Otherwise two back-to-back messages (e.g. HandoverRequestAcknowledge then HandoverNotify) are delayed by ~200 ms.
	one := int32(1)
	conn.Setsockopt(sctp.SCTP_NODELAY, uintptr(unsafe.Pointer(&one)), unsafe.Sizeof(one))

	info := &sctp.SndRcvInfo{Stream: 0, PPID: ppidNetworkOrder(ngapPPID)}
	if err := conn.SetDefaultSentParam(info); err != nil {
		conn.Close()
		return nil, fmt.Errorf("failed to set PPID: %w", err)
	}
	return conn, nil
}
