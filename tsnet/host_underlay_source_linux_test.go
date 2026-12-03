// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"tailscale.com/ipn/ipnlocal"

	"github.com/tailscale/netlink"
	"tailscale.com/tstest"
)

// Strict rp_filter must keep rejecting LAN packets whose source lies in a
// profile's accepted subnet. The inbound TCP SYN bypass mark is applied in
// mangle PREROUTING, before the kernel's reverse-path lookup.
func TestHostNetworkUnderlayRejectsClaimedTCPSourceStrict(t *testing.T) {
	runUnderlayClaimedSource(t, "1")
}

func TestHostNetworkUnderlayRejectsClaimedTCPSourceNoRPF(t *testing.T) {
	runUnderlayClaimedSource(t, "0")
}

func runUnderlayClaimedSource(t *testing.T, mode string) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" {
		t.Skip("isolated wrapper required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "tsmprv"}, PeerName: "tsmprvsink"}); err != nil {
		t.Fatal(err)
	}
	tun, err := netlink.LinkByName("tsmprv")
	if err != nil {
		t.Fatal(err)
	}
	sink, err := netlink.LinkByName("tsmprvsink")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(tun); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(sink); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "198.18.0.10:40001")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c.RemoteAddr().String()
			c.Write([]byte("ok"))
			c.Close()
		}
	}()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestHostUnderlayClaimedSourceHelper$", "-test.timeout=15s", "-test.v")
	cmd.Env = append(os.Environ(), "REVIEW_RPF_HELPER=1", "REVIEW_RPF_DIR="+dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait(); t.Logf("helper:\n%s", out.String()) }()
	peer, err := netlink.LinkByName("test-peer")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetNsPid(peer, cmd.Process.Pid); err != nil {
		t.Fatal(err)
	}
	if err := tstest.WaitFor(5*time.Second, func() error { _, err := os.Stat(filepath.Join(dir, "ready")); return err }); err != nil {
		t.Fatal(err)
	}
	h := &hostNetwork{disableIPv6: true, opts: HostOptions{TunName: "ts-review"}}
	defer h.close()
	if err := h.installRules(); err != nil {
		t.Fatal(err)
	}
	if err := h.enableReplyMarks(); err != nil {
		t.Fatal(err)
	}
	if err := h.underlayReplyFirewall([]netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")}); err != nil {
		t.Fatal(err)
	}
	claimed := netlink.Route{Table: hostRouteTable, Dst: prefixIPNet(netip.MustParsePrefix("10.9.0.0/24")), LinkIndex: tun.Attrs().Index, Priority: 10}
	if err := netlink.RouteReplace(&claimed); err != nil {
		t.Fatal(err)
	}
	h.routes["claimed"] = claimed
	for _, p := range []string{"/proc/sys/net/ipv4/conf/all/rp_filter", "/proc/sys/net/ipv4/conf/test-uplink/rp_filter"} {
		if err := os.WriteFile(p, []byte(mode+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "go"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	var result []byte
	if err := tstest.WaitFor(10*time.Second, func() error {
		var err error
		result, err = os.ReadFile(filepath.Join(dir, "result"))
		return err
	}); err != nil {
		t.Fatal("helper result", err)
	}
	var remote string
	select {
	case remote = <-accepted:
	default:
	}
	t.Logf("rp_filter=%s helper result=%q accepted remote=%q", mode, result, remote)
	if !strings.HasPrefix(string(result), "failed:") {
		t.Errorf("claimed LAN source connected: %s", result)
	}
	if strings.HasPrefix(remote, "10.9.0.5:") {
		t.Errorf("strict RPF accepted LAN TCP spoofing a profile-claimed source (10.9.0.5) with rp_filter=%s", mode)
	}
}

func TestHostUnderlayClaimedSourceHelper(t *testing.T) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" || os.Getenv("REVIEW_RPF_HELPER") != "1" {
		t.Skip("helper")
	}
	dir := os.Getenv("REVIEW_RPF_DIR")
	if err := tstest.WaitFor(3*time.Second, func() error {
		peer, err := netlink.LinkByName("test-peer")
		if err != nil {
			return err
		}
		for _, a := range []string{"198.18.0.1/24", "10.9.0.5/32"} {
			addr, _ := netlink.ParseAddr(a)
			if err := netlink.AddrReplace(peer, addr); err != nil {
				return err
			}
		}
		return netlink.LinkSetUp(peer)
	}); err != nil {
		t.Fatal(err)
	}
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
	// A spoofing LAN host chooses its ARP sender address; do not let the
	// spoofed IP source leak into ARP and be rejected by ARP-level RPF.
	for _, p := range []string{"/proc/sys/net/ipv4/conf/all/arp_announce", "/proc/sys/net/ipv4/conf/test-peer/arp_announce"} {
		if err := os.WriteFile(p, []byte("2\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "ready"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := tstest.WaitFor(10*time.Second, func() error { _, err := os.Stat(filepath.Join(dir, "go")); return err }); err != nil {
		t.Fatal(err)
	}
	// A genuine LAN source still reaches the same local service.
	positive, err := (&net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP("198.18.0.1")}}).Dial("tcp4", "198.18.0.10:40001")
	if err != nil {
		t.Fatal("unclaimed source positive control", err)
	}
	positive.Close()
	d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP("10.9.0.5")}}
	c, err := d.Dial("tcp4", "198.18.0.10:40001")
	res := "connected"
	if err != nil {
		res = "failed: " + err.Error()
	} else {
		buf := make([]byte, 2)
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := c.Read(buf)
		res += " read=" + string(buf[:n])
		c.Close()
	}
	if err := os.WriteFile(filepath.Join(dir, "result"), []byte(res), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestHostUnderlaySourceClaimsRetainsWithdrawals(t *testing.T) {
	old := netip.MustParsePrefix("10.9.0.0/24")
	next := netip.MustParsePrefix("10.10.0.0/24")
	pending := netip.MustParsePrefix("fd00:1::/64")
	unknown := netip.MustParsePrefix("0.0.0.0/0")
	h := &hostNetwork{routes: map[string]netlink.Route{"old": {Dst: prefixIPNet(old)}, "unknown": {Dst: prefixIPNet(unknown)}}}
	n := &Network{pending: []networkPendingClaim{{claim: ipnlocal.ProfileNetworkClaim{Routes: []netip.Prefix{pending, unknown}}}}}
	snapshots := []*ipnlocal.NetworkSnapshot{{Routes: []netip.Prefix{next}}}
	if got := h.underlaySourceClaims(n, snapshots); !slices.Equal(got, []netip.Prefix{old, next, pending}) {
		t.Fatalf("source exclusions lost installed, new, or pending claims: %v", got)
	}
	delete(h.routes, "old")
	if got := h.underlaySourceClaims(n, snapshots); !slices.Equal(got, []netip.Prefix{next, pending}) {
		t.Fatalf("withdrawn claim retained: %v", got)
	}
}
