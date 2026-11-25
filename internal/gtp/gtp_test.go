package gtp

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// Đối chiếu với gói thật của UERANSIM (pcap ueransim-full.pcap, frame 1807 và 1808).
func TestMatchUERANSIM(t *testing.T) {
	ip, _ := hex.DecodeString("4500005400") // vài byte đầu gói IP (đủ để so header)

	up := Encap(0x00000002, 1, ip)
	wantHdr, _ := hex.DecodeString("34ff000d0000000200000085011001004500005400")
	wantHdr[3] = byte(8 + len(ip)) // độ dài theo gói thử (gói thật dài 0x5c)
	if !bytes.Equal(up, wantHdr) {
		t.Errorf("uplink sai:\n được %x\n đúng %x", up, wantHdr)
	}

	// Gói downlink thật của UPF: cờ 0x36 (E và S), extension DL PDU SESSION INFORMATION, QFI 1
	dl, _ := hex.DecodeString("36ff000d00000001000000850100010045000054ab")
	teid, typ, payload, err := Decap(dl)
	if err != nil || teid != 1 || typ != MsgGPDU || !bytes.Equal(payload, []byte{0x45, 0x00, 0x00, 0x54, 0xab}) {
		t.Errorf("downlink sai: teid=%d typ=%x payload=%x err=%v", teid, typ, payload, err)
	}
}
