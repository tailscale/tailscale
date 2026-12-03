// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tailscale/netlink"
	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/unix"
	"tailscale.com/net/packet"
	"tailscale.com/net/tstun"
)

// This deliberately bypasses Tailscale ACLs and injects packets as though an
// engine had accepted them. The host firewall must independently prevent transit
// between identities, even with system IP forwarding enabled. The positive
// control proves the kernel would otherwise forward the exact same traffic.
func TestHostNetworkFirewallIsolation(t *testing.T) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" {
		t.Skip("requires isolated host test wrapper")
	}
	for _, path := range []string{"/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"} {
		if err := os.WriteFile(path, []byte("1\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var devices []tun.Device
	var workers sync.WaitGroup
	observed := make(chan string, 64)
	t.Cleanup(func() {
		for _, dev := range devices {
			dev.Close()
		}
		workers.Wait()
	})
	for index, name := range []string{"tsguard0", "tsguard1"} {
		dev, err := tun.CreateTUN(name, 1280)
		if err != nil {
			t.Fatal(err)
		}
		devices = append(devices, dev)
		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatal(err)
		}
		for _, cidr := range []string{fmt.Sprintf("198.19.%d.1/24", index), fmt.Sprintf("fd42:%d::1/64", index+1)} {
			addr, err := netlink.ParseAddr(cidr)
			if err != nil {
				t.Fatal(err)
			}
			addr.Flags = unix.IFA_F_NODAD
			if err := netlink.AddrAdd(link, addr); err != nil {
				t.Fatal(err)
			}
		}
		workers.Go(func() {
			slab := make([]byte, dev.BatchSize()*(65535+2*tun.ReadPacketSpacing))
			packets := make([]tun.ReadPacket, dev.BatchSize())
			for {
				count, err := dev.Read(slab, packets)
				if err != nil {
					return
				}
				for i := range count {
					meta := packets[i]
					bs := slab[meta.Offset : meta.Offset+meta.Size]
					if pos := bytes.Index(bs, []byte("tsmp-forward-")); pos >= 0 {
						observed <- fmt.Sprintf("%d:%s", index, bs[pos:])
					}
				}
			}
		})
	}
	h := &hostNetwork{}
	t.Cleanup(func() {
		if err := h.removeFirewallRules(0); err != nil {
			t.Error(err)
		}
	})
	sequence := 0
	probe := func(from int, ipv6, blocked bool) {
		t.Helper()
		to := 1 - from
		sequence++
		marker := fmt.Sprintf("tsmp-forward-%d", sequence)
		src := netip.MustParseAddr(fmt.Sprintf("198.19.%d.2", from))
		dst := netip.MustParseAddr(fmt.Sprintf("198.19.%d.2", to))
		var header packet.Header
		if ipv6 {
			src = netip.MustParseAddr(fmt.Sprintf("fd42:%d::2", from+1))
			dst = netip.MustParseAddr(fmt.Sprintf("fd42:%d::2", to+1))
			header = &packet.UDP6Header{IP6Header: packet.IP6Header{Src: src, Dst: dst}, SrcPort: 12345, DstPort: 12346}
		} else {
			header = &packet.UDP4Header{IP4Header: packet.IP4Header{Src: src, Dst: dst}, SrcPort: 12345, DstPort: 12346}
		}
		packetBytes := packet.Generate(header, []byte(marker))
		bs := make([]byte, tstun.WritePacketStartOffset+len(packetBytes))
		copy(bs[tstun.WritePacketStartOffset:], packetBytes)
		if _, err := devices[from].Write([][]byte{bs}, tstun.WritePacketStartOffset); err != nil {
			t.Fatal(err)
		}
		timeout := 2 * time.Second
		if blocked {
			timeout = 150 * time.Millisecond
		}
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		for {
			select {
			case got := <-observed:
				if blocked {
					t.Fatalf("forwarding escaped firewall: %s -> %s: %s", src, dst, got)
				}
				if want := fmt.Sprintf("%d:%s", to, marker); got != want {
					t.Fatalf("forwarding positive control got %q, want %q", got, want)
				}
				return
			case <-timer.C:
				if !blocked {
					t.Fatalf("positive control did not forward %s -> %s", src, dst)
				}
				return
			}
		}
	}
	// Protect one interface at a time: both ingress and egress guards must
	// work independently, not merely rely on the other profile's firewall.
	for phase := range 3 {
		blocked := phase != 0
		if blocked {
			if err := h.removeFirewallRules(0); err != nil {
				t.Fatal(err)
			}
			if err := h.firewall(fmt.Sprintf("tsguard%d", phase-1)); err != nil {
				t.Fatal(err)
			}
		}
		for _, ipv6 := range []bool{false, true} {
			for from := range 2 {
				probe(from, ipv6, blocked)
			}
		}
	}
}

// injectHostLAN sends through the isolated veth peer, not through a TUN, to
// distinguish real tailnet ingress from a forged tailnet source on the LAN.
func injectHostLAN(t *testing.T, src, dst netip.Addr, port uint16) {
	t.Helper()
	peer, err := netlink.LinkByName("test-peer")
	if err != nil {
		t.Fatal(err)
	}
	uplink, err := netlink.LinkByName("test-uplink")
	if err != nil {
		t.Fatal(err)
	}
	header := packet.UDP4Header{IP4Header: packet.IP4Header{Src: src, Dst: dst}, SrcPort: 32123, DstPort: port}
	payload := packet.Generate(&header, []byte("spoofed-tailnet-source"))
	frame := append([]byte{}, uplink.Attrs().HardwareAddr...)
	frame = append(frame, peer.Attrs().HardwareAddr...)
	frame = append(frame, 0x08, 0x00)
	frame = append(frame, payload...)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0x0300)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: peer.Attrs().Index, Protocol: 0x0008}); err != nil {
		t.Fatal(err)
	}
}

// Exercise real iptables repair only inside the fresh namespace harness.
func TestHostNetworkIdentityFirewallRepair(t *testing.T) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" {
		t.Skip("isolated wrapper required")
	}
	h := &hostNetwork{}
	identity := &hostIdentity{table: 6127, mark: 0x7f000000, name: "repair0"}
	defer func() {
		if err := h.removeFirewallRules(0); err != nil {
			t.Error(err)
		}
		for _, chain := range h.firewallChains {
			if err := h.runFirewall(chain.bin, "-w", "-t", chain.table, "-X", chain.name); err != nil {
				t.Error(err)
			}
		}
	}()
	if err := h.identityFirewall(identity); err != nil {
		t.Fatal(err)
	}
	chain := "tsmp-6127"
	for _, bin := range h.firewallBinaries() {
		for _, table := range []string{"filter", "mangle"} {
			snapshot := func() string {
				t.Helper()
				bs, err := h.firewallOutput(bin, "-w", "-t", table, "-S", chain)
				if err != nil {
					t.Fatal(err)
				}
				return string(bs)
			}
			before := snapshot()
			first, second := "-j ACCEPT", "-j DROP"
			if table == "mangle" {
				first, second = "--set-xmark", "--restore-mark"
			}
			if a, b := strings.Index(before, first), strings.Index(before, second); a < 0 || b < a {
				t.Fatal("incorrect initial order", before)
			}
			for _, index := range []string{"2", "1"} {
				if err := h.runFirewall(bin, "-w", "-t", table, "-D", chain, index); err != nil {
					t.Fatal(err)
				}
				if err := h.identityFirewall(identity); err != nil {
					t.Fatal(err)
				}
				if got := snapshot(); got != before {
					t.Fatalf("%s %s rule %s repair changed order:\n%s\nwant:\n%s", bin, table, index, got, before)
				}
			}
		}
	}
}
