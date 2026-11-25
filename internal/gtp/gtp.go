// Package gtp: đóng/mở gói GTP-U, "phong bì" của dữ liệu người dùng trên N3 (gNB ↔ UPF).
// TS 29.281 (GTPv1-U) và TS 38.415 (PDU Session Container).
package gtp

import (
	"encoding/binary"
	"fmt"
)

const (
	Port         = 2152 // cổng UDP chuẩn của GTP-U
	MsgEchoReq   = 0x01
	MsgEchoResp  = 0x02
	MsgGPDU      = 0xFF // G-PDU: gói chở dữ liệu người dùng
	extPDUSessCt = 0x85 // loại extension header: PDU Session Container
)

// Encap bọc một gói IP của UE thành gói GTP-U uplink (16 byte header + gói IP):
//
//	34 | FF | LL LL | TEID TEID TEID TEID | 00 00 | 00 | 85 | 01 | 10 | QFI | 00 | <gói IP>
//	│    │    │       │                     │       │    │    │    │    │     └ hết extension
//	│    │    │       │                     │       │    │    │    │    └ QFI: luồng QoS
//	│    │    │       │                     │       │    │    │    └ 1<<4: UL PDU SESSION INFORMATION
//	│    │    │       │                     │       │    │    └ độ dài extension: 1 × 4 byte
//	│    │    │       │                     │       │    └ extension tiếp theo: PDU Session Container
//	│    │    │       │                     │       └ N-PDU number (không dùng)
//	│    │    │       │                     └ sequence number (không dùng)
//	│    │    │       └ TEID: "số phòng" phía UPF (UL TEID, nhận ở Module 7)
//	│    │    └ độ dài phần sau 8 byte đầu
//	│    └ loại bản tin: G-PDU (dữ liệu)
//	└ 0011 0100: version 1, PT=1 (GTP), E=1 (có extension header)
func Encap(teid uint32, qfi byte, ipPacket []byte) []byte {
	pkt := make([]byte, 16, 16+len(ipPacket))
	pkt[0] = 0x34
	pkt[1] = MsgGPDU
	binary.BigEndian.PutUint16(pkt[2:4], uint16(8+len(ipPacket))) // 8 byte phụ + gói IP
	binary.BigEndian.PutUint32(pkt[4:8], teid)
	// pkt[8:11] = 00 00 00 (sequence, N-PDU)
	pkt[11] = extPDUSessCt
	pkt[12] = 0x01 // độ dài extension (đơn vị 4 byte)
	pkt[13] = 0x10 // PDU type 1 = UL PDU SESSION INFORMATION
	pkt[14] = qfi & 0x3F
	pkt[15] = 0x00 // không còn extension nào nữa
	return append(pkt, ipPacket...)
}

// Decap mở gói GTP-U nhận từ UPF: trả về TEID, loại bản tin và phần dữ liệu bên trong.
func Decap(pkt []byte) (teid uint32, msgType byte, payload []byte, err error) {
	if len(pkt) < 8 {
		return 0, 0, nil, fmt.Errorf("gói GTP-U quá ngắn")
	}
	flags := pkt[0]
	if flags>>5 != 1 {
		return 0, 0, nil, fmt.Errorf("không phải GTPv1")
	}
	msgType = pkt[1]
	length := int(binary.BigEndian.Uint16(pkt[2:4]))
	teid = binary.BigEndian.Uint32(pkt[4:8])
	if 8+length > len(pkt) {
		return 0, 0, nil, fmt.Errorf("độ dài GTP-U sai")
	}
	end := 8 + length
	off := 8

	// Nếu có bất kỳ cờ E (extension), S (sequence), PN (N-PDU) thì có thêm 4 byte
	if flags&0x07 != 0 {
		next := pkt[11]
		off = 12
		// Lần lượt bỏ qua từng extension header: [độ dài ×4 byte] ... [loại extension tiếp theo]
		for flags&0x04 != 0 && next != 0 {
			if off >= end {
				return 0, 0, nil, fmt.Errorf("extension header bị cắt")
			}
			extLen := int(pkt[off]) * 4
			if extLen == 0 || off+extLen > end {
				return 0, 0, nil, fmt.Errorf("extension header sai độ dài")
			}
			next = pkt[off+extLen-1]
			off += extLen
		}
	}
	return teid, msgType, pkt[off:end], nil
}
