// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tstun

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/tun"
)

func TestParseAIXTAPName(t *testing.T) {
	tests := []struct {
		name     string
		wantAuto bool
		wantOK   bool
	}{
		{"", true, true},
		{"tap", true, true},
		{"tap0", false, true},
		{"tap1", false, true},
		{"tap42", false, true},
		{"tap32767", false, true},
		{"tap32768", false, false},
		{"tap00", false, false},
		{"tap01", false, false},
		{"tap-1", false, false},
		{"tapabc", false, false},
		{"tailscale0", false, false},
		{"tun0", false, false},
	}
	for _, tc := range tests {
		gotAuto, gotOK := parseAIXTAPName(tc.name)
		if gotAuto != tc.wantAuto || gotOK != tc.wantOK {
			t.Errorf("parseAIXTAPName(%q) = (%v, %v), want (%v, %v)", tc.name, gotAuto, gotOK, tc.wantAuto, tc.wantOK)
		}
	}
}

func TestAIXProcessInboundFrameARP(t *testing.T) {
	dev := &aixTAPDevice{logf: t.Logf}
	localMAC := [6]byte{0x00, 0xbd, 0x11, 0x22, 0x33, 0x00}
	srcIP := [4]byte{100, 64, 0, 1}
	targetIP := [4]byte{100, 64, 0, 2}

	makeARPReq := func(senderIP, dstIP [4]byte) []byte {
		f := make([]byte, 60) // 60 bytes including Ethernet padding
		copy(f[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
		copy(f[6:12], localMAC[:])
		binary.BigEndian.PutUint16(f[12:14], etherTypeARP)
		binary.BigEndian.PutUint16(f[14:16], 1)
		binary.BigEndian.PutUint16(f[16:18], etherTypeIPv4)
		f[18] = 6
		f[19] = 4
		binary.BigEndian.PutUint16(f[20:22], 1) // Request
		copy(f[22:28], localMAC[:])
		copy(f[28:32], senderIP[:])
		copy(f[38:42], dstIP[:])
		return f
	}

	// Normal ARP request should generate a reply with aixPeerMAC.
	ipLen, reply := dev.processInboundFrame(makeARPReq(srcIP, targetIP))
	if ipLen != 0 {
		t.Fatalf("ARP request ipLen = %d, want 0", ipLen)
	}
	if len(reply) != arpFrameLen {
		t.Fatalf("ARP reply len = %d, want %d", len(reply), arpFrameLen)
	}
	if !bytes.Equal(reply[0:6], localMAC[:]) {
		t.Errorf("ARP reply eth dst = %x, want %x", reply[0:6], localMAC)
	}
	if !bytes.Equal(reply[6:12], aixPeerMAC[:]) {
		t.Errorf("ARP reply eth src = %x, want %x", reply[6:12], aixPeerMAC)
	}
	if op := binary.BigEndian.Uint16(reply[20:22]); op != 2 {
		t.Errorf("ARP reply op = %d, want 2", op)
	}
	if !bytes.Equal(reply[22:28], aixPeerMAC[:]) {
		t.Errorf("ARP reply sender MAC = %x, want %x", reply[22:28], aixPeerMAC)
	}
	if !bytes.Equal(reply[28:32], targetIP[:]) {
		t.Errorf("ARP reply sender IP = %x, want %x", reply[28:32], targetIP)
	}
	if !bytes.Equal(reply[32:38], localMAC[:]) {
		t.Errorf("ARP reply target MAC = %x, want %x", reply[32:38], localMAC)
	}
	if !bytes.Equal(reply[38:42], srcIP[:]) {
		t.Errorf("ARP reply target IP = %x, want %x", reply[38:42], srcIP)
	}

	// ARP probe (sender IP 0.0.0.0) must be ignored.
	ipLen, reply = dev.processInboundFrame(makeARPReq([4]byte{}, srcIP))
	if ipLen != 0 || reply != nil {
		t.Errorf("ARP probe got (%d, %v), want (0, nil)", ipLen, reply)
	}

	// Gratuitous/self ARP must be ignored.
	ipLen, reply = dev.processInboundFrame(makeARPReq(srcIP, srcIP))
	if ipLen != 0 || reply != nil {
		t.Errorf("gratuitous ARP got (%d, %v), want (0, nil)", ipLen, reply)
	}
}

func TestAIXProcessInboundFrameNDP(t *testing.T) {
	dev := &aixTAPDevice{logf: t.Logf}
	localMAC := [6]byte{0x00, 0xbd, 0x11, 0x22, 0x33, 0x00}
	srcIP := net.ParseIP("fd7a:115c:a1e0::1").To16()
	targetIP := net.ParseIP("fd7a:115c:a1e0::2").To16()

	makeNS := func(src, target []byte) []byte {
		f := make([]byte, ethernetHeaderLen+ipv6HeaderLen+24)
		copy(f[0:6], []byte{0x33, 0x33, 0xff, 0x00, 0x00, 0x02})
		copy(f[6:12], localMAC[:])
		binary.BigEndian.PutUint16(f[12:14], etherTypeIPv6)
		ip := f[ethernetHeaderLen:]
		ip[0] = 0x60
		binary.BigEndian.PutUint16(ip[4:6], 24)
		ip[6] = icmpv6Proto
		ip[7] = 255
		copy(ip[8:24], src)
		copy(ip[24:40], net.ParseIP("ff02::1:ff00:2").To16())
		icmp := ip[ipv6HeaderLen:]
		icmp[0] = icmpv6NS
		copy(icmp[8:24], target)
		return f
	}

	// Normal NS must generate a valid Neighbor Advertisement.
	ipLen, reply := dev.processInboundFrame(makeNS(srcIP, targetIP))
	if ipLen != 0 {
		t.Fatalf("NDP NS ipLen = %d, want 0", ipLen)
	}
	if len(reply) != ndpNAFrameLen {
		t.Fatalf("NDP NA len = %d, want %d", len(reply), ndpNAFrameLen)
	}
	if !bytes.Equal(reply[0:6], localMAC[:]) {
		t.Errorf("NDP NA eth dst = %x, want %x", reply[0:6], localMAC)
	}
	if !bytes.Equal(reply[6:12], aixPeerMAC[:]) {
		t.Errorf("NDP NA eth src = %x, want %x", reply[6:12], aixPeerMAC)
	}
	rip := reply[ethernetHeaderLen:]
	if rip[7] != 255 {
		t.Errorf("NDP NA hop limit = %d, want 255", rip[7])
	}
	na := rip[ipv6HeaderLen:]
	if na[0] != icmpv6NA {
		t.Errorf("NDP NA type = %d, want %d", na[0], icmpv6NA)
	}
	if na[4] != 0x60 {
		t.Errorf("NDP NA flags = 0x%x, want 0x60", na[4])
	}
	if !bytes.Equal(na[26:32], aixPeerMAC[:]) {
		t.Errorf("NDP NA target link-layer addr = %x, want %x", na[26:32], aixPeerMAC)
	}
	// Verify checksum validates to 0 (RFC 1071 ones' complement sum).
	if csum := icmpv6Checksum(rip[8:24], rip[24:40], na); csum != 0 {
		t.Errorf("NDP NA checksum verification = 0x%04x, want 0", csum)
	}

	// DAD NS (source ::) must be ignored.
	ipLen, reply = dev.processInboundFrame(makeNS(make([]byte, 16), srcIP))
	if ipLen != 0 || reply != nil {
		t.Errorf("DAD NS got (%d, %v), want (0, nil)", ipLen, reply)
	}

	// Self NS must be ignored.
	ipLen, reply = dev.processInboundFrame(makeNS(srcIP, srcIP))
	if ipLen != 0 || reply != nil {
		t.Errorf("self NS got (%d, %v), want (0, nil)", ipLen, reply)
	}
}

func TestAIXProcessInboundFramePaddingAndMulticast(t *testing.T) {
	dev := &aixTAPDevice{logf: t.Logf}

	// 40-byte IPv4 packet padded to 60-byte Ethernet frame must be trimmed to 40 bytes.
	v4 := make([]byte, 60)
	copy(v4[0:6], aixPeerMAC[:])
	binary.BigEndian.PutUint16(v4[12:14], etherTypeIPv4)
	v4[14] = 0x45
	binary.BigEndian.PutUint16(v4[16:18], 40)
	ipLen, reply := dev.processInboundFrame(v4)
	if ipLen != 40 || reply != nil {
		t.Errorf("padded IPv4 got (%d, %v), want (40, nil)", ipLen, reply)
	}

	// Multicast IPv4 frame (IGMP) must be discarded.
	v4m := bytes.Clone(v4)
	v4m[0] = 0x01
	ipLen, reply = dev.processInboundFrame(v4m)
	if ipLen != 0 || reply != nil {
		t.Errorf("multicast IPv4 got (%d, %v), want (0, nil)", ipLen, reply)
	}

	// 48-byte IPv6 packet padded to 64 bytes must be trimmed to 48 bytes.
	v6 := make([]byte, 64)
	copy(v6[0:6], aixPeerMAC[:])
	binary.BigEndian.PutUint16(v6[12:14], etherTypeIPv6)
	v6[14] = 0x60
	binary.BigEndian.PutUint16(v6[18:20], 8) // payload len = 8 -> total = 48
	v6[20] = 17                              // UDP
	ipLen, reply = dev.processInboundFrame(v6)
	if ipLen != 48 || reply != nil {
		t.Errorf("padded IPv6 got (%d, %v), want (48, nil)", ipLen, reply)
	}

	// Multicast IPv6 frame must be discarded.
	v6m := bytes.Clone(v6)
	v6m[0] = 0x33
	ipLen, reply = dev.processInboundFrame(v6m)
	if ipLen != 0 || reply != nil {
		t.Errorf("multicast IPv6 got (%d, %v), want (0, nil)", ipLen, reply)
	}
}

func TestAIXTAPDeviceLive(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root on AIX")
	}

	dev, name, err := New(t.Logf, "tap")
	if err != nil {
		t.Fatalf("New(tap): %v", err)
	}
	t.Logf("created AIX TAP device %s", name)

	mtu, err := dev.MTU()
	if err != nil {
		dev.Close()
		t.Fatalf("MTU(): %v", err)
	}
	if mtu != int(DefaultTUNMTU()) {
		dev.Close()
		t.Fatalf("MTU() = %d, want %d", mtu, DefaultTUNMTU())
	}

	// Configure IPv4 and IPv6 addresses and routes directly to test L3 Read/Write.
	for _, args := range [][]string{
		{"/usr/sbin/ifconfig", name, "inet", "100.64.250.1", "netmask", "255.255.255.255", "alias", "up"},
		{"/usr/sbin/ifconfig", name, "inet6", "fd7a:115c:a1e0::fa01/128", "alias", "up"},
		{"/usr/sbin/route", "-q", "-n", "add", "-host", "100.64.250.2", "-interface", "100.64.250.1"},
		{"/usr/sbin/route", "-q", "-n", "add", "-inet6", "-host", "fd7a:115c:a1e0::fa02", "-cloning", "-interface", "fd7a:115c:a1e0::fa01"},
	} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			dev.Close()
			t.Fatalf("command %v failed: %v\n%s", args, err, out)
		}
	}

	// Run a pure L3 ICMPv4/ICMPv6 echo responder on top of tun.Device.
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
				if len(ip) < 48 || ip[6] != icmpv6Proto || ip[40] != 128 {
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

	// Give IPv6 DAD a moment to finish before pinging.
	time.Sleep(1500 * time.Millisecond)

	if out, err := exec.Command("ping", "-c", "2", "-w", "2", "100.64.250.2").CombinedOutput(); err != nil {
		t.Errorf("IPv4 ping over %s failed: %v\n%s", name, err, out)
	}
	if out, err := exec.Command("ping", "-c", "2", "-w", "2", "fd7a:115c:a1e0::fa02").CombinedOutput(); err != nil {
		t.Errorf("IPv6 ping over %s failed: %v\n%s", name, err, out)
	}

	// Clean up routes before closing dev.
	_, _ = exec.Command("/usr/sbin/route", "-q", "-n", "delete", "-host", "100.64.250.2", "-if", name).CombinedOutput()
	_, _ = exec.Command("/usr/sbin/route", "-q", "-n", "delete", "-inet6", "-host", "fd7a:115c:a1e0::fa02", "-if", name).CombinedOutput()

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
