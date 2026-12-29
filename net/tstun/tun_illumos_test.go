// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tstun

import (
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/unix"
)

func TestParseIllumosTunName(t *testing.T) {
	tests := []struct {
		name    string
		wantPPA int32
		wantOK  bool
	}{
		{"", -1, true},
		{"tun", -1, true},
		{"tun0", 0, true},
		{"tun1", 1, true},
		{"tun19", 19, true},
		{"tun20", 0, false},
		{"tun00", 0, false},
		{"tun01", 0, false},
		{"tun-1", 0, false},
		{"tunabc", 0, false},
		{"tailscale0", 0, false},
		{"tap0", 0, false},
	}
	for _, tc := range tests {
		gotPPA, gotOK := parseIllumosTunName(tc.name)
		if gotPPA != tc.wantPPA || gotOK != tc.wantOK {
			t.Errorf("parseIllumosTunName(%q) = (%d, %v), want (%d, %v)", tc.name, gotPPA, gotOK, tc.wantPPA, tc.wantOK)
		}
	}
}

func TestIllumosTunDeviceLive(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root on illumos")
	}
	if _, err := os.Stat(illumosTunDev); err != nil {
		t.Skipf("%s not available: %v", illumosTunDev, err)
	}

	dev, name, err := New(t.Logf, "tun")
	if err != nil {
		t.Fatalf("New(tun): %v", err)
	}
	t.Logf("created illumos TUN device %s", name)

	mtu, err := dev.MTU()
	if err != nil {
		dev.Close()
		t.Fatalf("MTU(): %v", err)
	}
	if mtu != int(DefaultTUNMTU()) {
		dev.Close()
		t.Fatalf("MTU() = %d, want %d", mtu, DefaultTUNMTU())
	}

	for _, args := range [][]string{
		{"/usr/sbin/ifconfig", name, "100.64.250.1", "100.64.250.1", "netmask", "255.255.255.255", "up"},
		{"/usr/sbin/ifconfig", name, "inet6", "fe80::1/10", "fe80::2", "up"},
		{"/usr/sbin/ifconfig", name, "inet6", "addif", "fd7a:115c:a1e0::fa01/128", "fd7a:115c:a1e0::fa01", "up"},
		{"/usr/sbin/route", "-n", "add", "-host", "100.64.250.2", "100.64.250.1", "-interface"},
		{"/usr/sbin/route", "-n", "add", "-inet6", "-host", "fd7a:115c:a1e0::fa02", "fd7a:115c:a1e0::fa01", "-interface"},
	} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			dev.Close()
			t.Fatalf("command %v failed: %v\n%s", args, err, out)
		}
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		slab := make([]byte, 4096)
		pkts := make([]tun.ReadPacket, 1)
		for {
			n, err := dev.Read(slab, pkts)
			if err != nil {
				return
			}
			if n == 0 {
				continue
			}
			ip := slab[pkts[0].Offset : pkts[0].Offset+pkts[0].Size]
			if len(ip) < 20 {
				continue
			}
			switch ip[0] >> 4 {
			case 4:
				ihl := int(ip[0]&0x0f) * 4
				if ip[9] != 1 || len(ip) < ihl+8 || ip[ihl] != 8 {
					continue
				}
				reply := make([]byte, WritePacketStartOffset+len(ip))
				rip := reply[WritePacketStartOffset:]
				copy(rip, ip)
				copy(rip[12:16], ip[16:20])
				copy(rip[16:20], ip[12:16])
				rip[10], rip[11] = 0, 0
				binary.BigEndian.PutUint16(rip[10:12], ipChecksum(rip[:ihl]))
				rip[ihl] = 0 // Echo Reply
				rip[ihl+2], rip[ihl+3] = 0, 0
				binary.BigEndian.PutUint16(rip[ihl+2:ihl+4], ipChecksum(rip[ihl:]))
				_, _ = dev.Write([][]byte{reply}, WritePacketStartOffset)
			case 6:
				if len(ip) < 48 || ip[6] != 58 || ip[40] != 128 {
					continue
				}
				reply := make([]byte, WritePacketStartOffset+len(ip))
				rip := reply[WritePacketStartOffset:]
				copy(rip, ip)
				copy(rip[8:24], ip[24:40])
				copy(rip[24:40], ip[8:24])
				ricmp := rip[40:]
				ricmp[0] = 129 // Echo Reply
				ricmp[2], ricmp[3] = 0, 0
				binary.BigEndian.PutUint16(ricmp[2:4], icmpv6Checksum(rip[8:24], rip[24:40], ricmp))
				_, _ = dev.Write([][]byte{reply}, WritePacketStartOffset)
			}
		}
	}()

	if out, err := exec.Command("ping", "-s", "100.64.250.2", "56", "2").CombinedOutput(); err != nil {
		t.Errorf("IPv4 ping over %s failed: %v\n%s", name, err, out)
	}
	if out, err := exec.Command("ping", "-s", "-A", "inet6", "fd7a:115c:a1e0::fa02", "56", "2").CombinedOutput(); err != nil {
		t.Errorf("IPv6 ping over %s failed: %v\n%s", name, err, out)
	}

	_, _ = exec.Command("/usr/sbin/route", "-n", "delete", "-host", "100.64.250.2", "100.64.250.1", "-interface").CombinedOutput()
	_, _ = exec.Command("/usr/sbin/route", "-n", "delete", "-inet6", "-host", "fd7a:115c:a1e0::fa02", "fd7a:115c:a1e0::fa01", "-interface").CombinedOutput()

	if err := dev.Close(); err != nil {
		t.Fatalf("dev.Close(): %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Read goroutine did not exit after Close")
	}

	if _, err := net.InterfaceByName(name); err == nil {
		t.Errorf("interface %s still exists after Close", name)
	}
}

// TestIllumosTunProcessExitLive tests that the interface goes away when its file
// descriptors are closed without calling Close, as when the process dies.
func TestIllumosTunProcessExitLive(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root on illumos")
	}
	if _, err := os.Stat(illumosTunDev); err != nil {
		t.Skipf("%s not available: %v", illumosTunDev, err)
	}

	dev, name, err := New(t.Logf, "tun")
	if err != nil {
		t.Fatalf("New(tun): %v", err)
	}
	d := dev.(*illumosTunDevice)
	for _, fd := range []int{int(d.file.Fd()), d.ip4FD, d.ip6FD} {
		if fd < 0 {
			continue // no IPv6
		}
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err != nil {
			t.Errorf("F_GETFD: %v", err)
		} else if flags&unix.FD_CLOEXEC == 0 {
			t.Errorf("fd %d is missing FD_CLOEXEC", fd)
		}
	}

	// Close the file descriptors as the kernel would on process exit, without
	// the I_UNLINK that Close does.
	d.file.Close()
	unix.Close(d.ip4FD)
	if d.ip6FD >= 0 {
		unix.Close(d.ip6FD)
	}
	if _, err := net.InterfaceByName(name); err == nil {
		t.Errorf("interface %s outlived its file descriptors", name)
	}

	dev2, name2, err := New(t.Logf, name)
	if err != nil {
		t.Fatalf("New(%s) after unclean exit: %v", name, err)
	}
	if name2 != name {
		t.Errorf("New(%s) returned name %q", name, name2)
	}
	if err := dev2.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if _, err := net.InterfaceByName(name); err == nil {
		t.Errorf("interface %s still exists after Close", name)
	}
}

func ipChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func icmpv6Checksum(src, dst, icmp []byte) uint16 {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(src)
	add(dst)
	var ph [8]byte
	binary.BigEndian.PutUint32(ph[0:4], uint32(len(icmp)))
	ph[7] = 58
	add(ph[:])
	add(icmp)
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
