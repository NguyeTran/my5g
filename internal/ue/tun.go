package ue

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	TunName = "uesimtun0"
	tunMTU  = "1400" // nhỏ hơn 1500 để còn chỗ cho header GTP-U + UDP + IP bên ngoài
	rtTable = "100"  // bảng định tuyến riêng cho IP của UE
)

// openTUN tạo interface TUN: một "card mạng ảo" mà đầu bên kia là chương trình của mình.
//   - Kernel gửi gói IP ra uesimtun0  → chương trình đọc được bằng tun.Read()
//   - Chương trình tun.Write(gói IP)  → kernel coi như gói vừa tới từ uesimtun0
func openTUN(name string) (*os.File, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("mở /dev/net/tun (cần chạy bằng sudo): %w", err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	// IFF_TUN: làm việc với gói IP (lớp 3). IFF_NO_PI: không thêm 4 byte thông tin phụ phía trước.
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tạo %s: %w", name, err)
	}
	return os.NewFile(uintptr(fd), "/dev/net/tun"), nil
}

// run chạy lệnh hệ thống (ip ...) và in ra cho dễ theo dõi.
func run(args ...string) error {
	fmt.Println("[UE ]   $", strings.Join(args, " "))
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v %s", strings.Join(args, " "), err, out)
	}
	return nil
}

// StartDataPlane (Module 11): tạo uesimtun0 với IP SMF cấp, đặt định tuyến, rồi nối TUN ↔ channel dữ liệu.
func (u *UE) StartDataPlane() error {
	if u.IP == nil {
		return fmt.Errorf("UE chưa có IP (chưa có PDU Session)")
	}
	tun, err := openTUN(TunName)
	if err != nil {
		return err
	}
	u.tun = tun
	ip := u.IP.String()

	// 1. Gán IP và bật interface
	// 2. Gói nào có nguồn là IP của UE thì tra bảng 100; bảng 100 cho mọi đích đi qua uesimtun0
	//    → "ping -I uesimtun0 8.8.8.8" đi vào tunnel 5G, các ứng dụng khác vẫn dùng mạng thường.
	run("ip", "rule", "del", "from", ip, "table", rtTable) // dọn rule cũ nếu lần trước thoát đột ngột
	for _, cmd := range [][]string{
		{"sysctl", "-qw", "net.ipv6.conf." + TunName + ".disable_ipv6=1"}, // PDU Session chỉ IPv4: tắt IPv6 cho gọn
		{"ip", "addr", "add", ip + "/32", "dev", TunName},
		{"ip", "link", "set", TunName, "mtu", tunMTU, "up"},
		{"ip", "rule", "add", "from", ip, "table", rtTable},
		{"ip", "route", "replace", "default", "dev", TunName, "table", rtTable},
	} {
		if err := run(cmd...); err != nil {
			return err
		}
	}
	fmt.Printf("[UE ] ✅ %s đã sẵn sàng với IP %s\n", TunName, ip)

	// Chiều lên: kernel → uesimtun0 → UE đọc → channel DataUp → gNB
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := tun.Read(buf)
			if err != nil {
				return
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			fmt.Printf("[UE ] ↑ %s\n", describe(pkt))
			u.DataUp <- pkt
		}
	}()

	// Chiều xuống: gNB → channel DataDown → UE ghi vào uesimtun0 → kernel → ứng dụng (ping)
	go func() {
		for pkt := range u.DataDown {
			fmt.Printf("[UE ] ↓ %s\n", describe(pkt))
			tun.Write(pkt)
		}
	}()
	return nil
}

// StopDataPlane: xoá rule định tuyến; uesimtun0 tự biến mất khi đóng TUN.
func (u *UE) StopDataPlane() {
	if u.IP != nil {
		run("ip", "rule", "del", "from", u.IP.String(), "table", rtTable)
	}
	if u.tun != nil {
		u.tun.Close()
	}
}

// describe tóm tắt một gói IPv4 để in log: "84 byte ICMP 10.60.0.1 → 8.8.8.8"
func describe(p []byte) string {
	if len(p) < 20 || p[0]>>4 != 4 {
		return fmt.Sprintf("%d byte (không phải IPv4)", len(p))
	}
	proto := map[byte]string{1: "ICMP", 6: "TCP", 17: "UDP"}[p[9]]
	if proto == "" {
		proto = fmt.Sprintf("proto %d", p[9])
	}
	return fmt.Sprintf("%d byte %s %s → %s", len(p), proto, net.IP(p[12:16]), net.IP(p[16:20]))
}
