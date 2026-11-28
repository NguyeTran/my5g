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
	tunMTU  = "1400" // below 1500 to leave room for the outer GTP-U + UDP + IP headers
	rtTable = "100"  // dedicated routing table for the UE IP
)

// openTUN creates a TUN interface: a virtual NIC whose other end is this program.
//   - The kernel sends an IP packet out of uesimtun0  → the program reads it with tun.Read()
//   - The program calls tun.Write(IP packet)          → the kernel treats it as received on uesimtun0
func openTUN(name string) (*os.File, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun (run with sudo): %w", err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	// IFF_TUN: operate on IP packets (layer 3). IFF_NO_PI: no 4-byte packet-info prefix.
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("create %s: %w", name, err)
	}
	return os.NewFile(uintptr(fd), "/dev/net/tun"), nil
}

// run executes a system command (ip ...) and prints it for easier tracing.
func run(args ...string) error {
	fmt.Println("[UE ]   $", strings.Join(args, " "))
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v %s", strings.Join(args, " "), err, out)
	}
	return nil
}

// StartDataPlane (Module 11): creates uesimtun0 with the SMF-assigned IP, sets up routing, then bridges TUN ↔ data channels.
func (u *UE) StartDataPlane() error {
	if u.IP == nil {
		return fmt.Errorf("the UE has no IP yet (no PDU Session)")
	}
	tun, err := openTUN(TunName)
	if err != nil {
		return err
	}
	u.tun = tun
	ip := u.IP.String()

	// 1. Assign the IP and bring the interface up
	// 2. Packets sourced from the UE IP use table 100; table 100 sends every destination via uesimtun0
	//    → "ping -I uesimtun0 8.8.8.8" goes through the 5G tunnel while other applications use the normal network.
	run("ip", "rule", "del", "from", ip, "table", rtTable) // remove a stale rule left by an abrupt previous exit
	for _, cmd := range [][]string{
		{"sysctl", "-qw", "net.ipv6.conf." + TunName + ".disable_ipv6=1"}, // IPv4-only PDU Session: disable IPv6 to reduce noise
		{"ip", "addr", "add", ip + "/32", "dev", TunName},
		{"ip", "link", "set", TunName, "mtu", tunMTU, "up"},
		{"ip", "rule", "add", "from", ip, "table", rtTable},
		{"ip", "route", "replace", "default", "dev", TunName, "table", rtTable},
	} {
		if err := run(cmd...); err != nil {
			return err
		}
	}
	fmt.Printf("[UE ] ✅ %s is ready with IP %s\n", TunName, ip)

	// Uplink: kernel → uesimtun0 → UE reads → DataUp channel → gNB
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

	// Downlink: gNB → DataDown channel → UE writes to uesimtun0 → kernel → application (ping)
	go func() {
		for pkt := range u.DataDown {
			fmt.Printf("[UE ] ↓ %s\n", describe(pkt))
			tun.Write(pkt)
		}
	}()
	return nil
}

// StopDataPlane: removes the routing rule; uesimtun0 disappears when the TUN device is closed.
func (u *UE) StopDataPlane() {
	if u.IP != nil {
		run("ip", "rule", "del", "from", u.IP.String(), "table", rtTable)
	}
	if u.tun != nil {
		u.tun.Close()
	}
}

// describe summarizes an IPv4 packet for logging: "84 bytes ICMP 10.60.0.1 → 8.8.8.8"
func describe(p []byte) string {
	if len(p) < 20 || p[0]>>4 != 4 {
		return fmt.Sprintf("%d bytes (not IPv4)", len(p))
	}
	proto := map[byte]string{1: "ICMP", 6: "TCP", 17: "UDP"}[p[9]]
	if proto == "" {
		proto = fmt.Sprintf("proto %d", p[9])
	}
	return fmt.Sprintf("%d bytes %s %s → %s", len(p), proto, net.IP(p[12:16]), net.IP(p[16:20]))
}
