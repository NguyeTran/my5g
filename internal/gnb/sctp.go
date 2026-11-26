package gnb

import (
	"encoding/binary"
	"fmt"
	"net"
	"unsafe"

	"github.com/ishidawataru/sctp"
)

// PPID của NGAP theo TS 38.412 §7
const ngapPPID = 60

// Thư viện truyền PPID xuống kernel nguyên trạng, mà kernel cần thứ tự byte mạng (big-endian).
// Hàm này đảo byte của số 60 cho đúng thứ tự đó.
func ppidNetworkOrder(p uint32) uint32 {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], p)     // 60 → 00 00 00 3C
	return binary.NativeEndian.Uint32(b[:]) // đọc lại theo thứ tự byte của máy
}

// DialAMF mở kết nối SCTP tới AMF và đặt PPID=60, stream 0 cho mọi bản tin gửi đi.
func DialAMF(amfIP string, port int) (*sctp.SCTPConn, error) {
	return DialAMFFrom("", amfIP, port)
}

// DialAMFFrom giống DialAMF nhưng chọn IP nguồn (localIP). Dùng cho gNB thứ hai (handover):
// mỗi gNB có IP N2 riêng để AMF phân biệt hai trạm.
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
		return nil, fmt.Errorf("không kết nối được AMF %s:%d: %w", amfIP, port, err)
	}

	// Tắt Nagle (SCTP_NODELAY): gửi bản tin ngay, không chờ gom với bản tin trước còn chưa được xác nhận.
	// Không tắt thì hai bản tin liên tiếp (vd HandoverRequestAcknowledge rồi HandoverNotify) bị trễ ~200 ms.
	one := int32(1)
	conn.Setsockopt(sctp.SCTP_NODELAY, uintptr(unsafe.Pointer(&one)), unsafe.Sizeof(one))

	info := &sctp.SndRcvInfo{Stream: 0, PPID: ppidNetworkOrder(ngapPPID)}
	if err := conn.SetDefaultSentParam(info); err != nil {
		conn.Close()
		return nil, fmt.Errorf("không đặt được PPID: %w", err)
	}
	return conn, nil
}
