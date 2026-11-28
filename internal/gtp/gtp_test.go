package gtp

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// Compared against real UERANSIM packets (pcap ueransim-full.pcap, frames 1807 and 1808).
func TestMatchUERANSIM(t *testing.T) {
	ip, _ := hex.DecodeString("4500005400") // first few bytes of an IP packet (enough to compare the header)

	up := Encap(0x00000002, 1, ip)
	wantHdr, _ := hex.DecodeString("34ff000d0000000200000085011001004500005400")
	wantHdr[3] = byte(8 + len(ip)) // length of the test packet (the real packet is 0x5c long)
	if !bytes.Equal(up, wantHdr) {
		t.Errorf("uplink mismatch:\n got  %x\n want %x", up, wantHdr)
	}

	// Real downlink packet from the UPF: flags 0x36 (E and S), DL PDU SESSION INFORMATION extension, QFI 1
	dl, _ := hex.DecodeString("36ff000d00000001000000850100010045000054ab")
	teid, typ, payload, err := Decap(dl)
	if err != nil || teid != 1 || typ != MsgGPDU || !bytes.Equal(payload, []byte{0x45, 0x00, 0x00, 0x54, 0xab}) {
		t.Errorf("downlink sai: teid=%d typ=%x payload=%x err=%v", teid, typ, payload, err)
	}
}
