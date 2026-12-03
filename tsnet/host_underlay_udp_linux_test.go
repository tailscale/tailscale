// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/tailscale/netlink"
	"tailscale.com/tsconst"
	"tailscale.com/tstest"
)

// Underlay UDP input must not grant later application sends an underlay bypass
// when the source belongs to a profile's accepted subnet. Exercise both a fresh
// unsolicited datagram and a bypass mark retained from an earlier daemon.
func TestHostNetworkUnderlayUDPProvenance(t *testing.T) {
	runHostUnderlayUDPProvenance(t, false)
}

func TestHostNetworkUnderlayUDPStoredMark(t *testing.T) {
	runHostUnderlayUDPProvenance(t, true)
}

func runHostUnderlayUDPProvenance(t *testing.T, storedMark bool) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" {
		t.Skip("isolated wrapper required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	// A disposable profile link with no destination host. Its claimed traffic
	// must not appear on the unrelated underlay peer.
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "tsmpreview"}, PeerName: "tsmpsink"}); err != nil {
		t.Fatal(err)
	}
	tun, err := netlink.LinkByName("tsmpreview")
	if err != nil {
		t.Fatal(err)
	}
	sink, err := netlink.LinkByName("tsmpsink")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(tun); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(sink); err != nil {
		t.Fatal(err)
	}

	app, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("198.18.0.10"), Port: 40000})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestHostUnderlayUDPHelper$", "-test.timeout=15s", "-test.v")
	cmd.Env = append(os.Environ(), "TAILSCALE_UNDERLAY_UDP_HELPER=1", "HOST_UNDERLAY_UDP_DIR="+dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	helperFinished := false
	defer func() {
		if !helperFinished {
			cmd.Process.Kill()
			cmd.Wait()
		}
		if t.Failed() {
			t.Logf("helper:\n%s", output.String())
		}
	}()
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
	if err := h.underlayReplyFirewall(nil); err != nil {
		t.Fatal(err)
	}
	if storedMark {
		// Model a bypass mark retained in conntrack from an earlier daemon.
		// The new OUTPUT rule must not trust that mark for UDP, even though
		// current ingress rules no longer assign it to UDP themselves.
		rule := []string{"PREROUTING", "-i", "test-uplink", "-p", "udp", "-s", "10.9.0.5", "-d", "198.18.0.10", "--sport", "5353", "--dport", "40000", "-j", "CONNMARK", "--set-xmark", fmt.Sprintf("%#x/0xff0000", tsconst.LinuxBypassMarkNum)}
		if err := h.runFirewall("iptables", append([]string{"-w", "-t", "mangle", "-I"}, rule...)...); err != nil {
			t.Fatal(err)
		}
		defer h.runFirewall("iptables", append([]string{"-w", "-t", "mangle", "-D"}, rule...)...)
	}
	claimed := netlink.Route{Table: hostRouteTable, Dst: prefixIPNet(netip.MustParsePrefix("10.9.0.0/24")), LinkIndex: tun.Attrs().Index, Priority: 10}
	if err := netlink.RouteReplace(&claimed); err != nil {
		t.Fatal(err)
	}
	h.routes["claimed"] = claimed
	// Explicit loose reverse-path validation permits the spoofed input;
	// otherwise a strict host default could conceal the mark defect.
	if err := os.WriteFile("/proc/sys/net/ipv4/conf/test-uplink/rp_filter", []byte("2\n"), 0644); err != nil {
		t.Fatal(err)
	}
	target := &net.UDPAddr{IP: net.ParseIP("10.9.0.5"), Port: 5353}

	// Negative control: without pre-seeded state the claimed subnet stays on
	// the profile route and the LAN peer must not see it.
	if _, err := app.WriteToUDP([]byte("before"), target); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "seed"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	app.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	n, from, err := app.ReadFromUDP(buf)
	if err != nil {
		t.Fatal("seed not received", err)
	}
	t.Logf("received unsolicited %q from %v", buf[:n], from)
	if _, err := app.WriteToUDP([]byte("after"), target); err != nil {
		t.Fatal(err)
	}
	// Positive control: after explicit route withdrawal, the same socket can
	// reach the peer over the main table. The helper finalizes its capture only
	// after this packet, ordering the same-socket negative phases without sleeps.
	if err := netlink.RouteDel(&claimed); err != nil {
		t.Fatal(err)
	}
	if _, err := app.WriteToUDP([]byte("underlay-control"), target); err != nil {
		t.Fatal(err)
	}
	var got []byte
	if err := tstest.WaitFor(3*time.Second, func() error {
		var err error
		got, err = os.ReadFile(filepath.Join(dir, "captured"))
		if err != nil {
			return err
		}
		if !bytes.Contains(got, []byte("underlay-control")) {
			return fmt.Errorf("underlay capture unavailable: %q", got)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	helperFinished = true
	if err != nil {
		t.Fatal("underlay capture helper did not finish cleanly", err)
	}
	if bytes.Contains(got, []byte("before")) {
		t.Fatal("negative control failed: claimed subnet leaked without seeded state")
	}
	if bytes.Contains(got, []byte("after")) {
		t.Fatal("pre-seeded underlay conntrack steered claimed-subnet egress to the LAN")
	}
}

func TestHostUnderlayUDPHelper(t *testing.T) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" || os.Getenv("TAILSCALE_UNDERLAY_UDP_HELPER") != "1" {
		t.Skip("helper")
	}
	dir := os.Getenv("HOST_UNDERLAY_UDP_DIR")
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
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("10.9.0.5"), Port: 5353})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := os.WriteFile(filepath.Join(dir, "ready"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := tstest.WaitFor(10*time.Second, func() error { _, err := os.Stat(filepath.Join(dir, "seed")); return err }); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.WriteToUDP([]byte("seed"), &net.UDPAddr{IP: net.ParseIP("198.18.0.10"), Port: 40000}); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var captured []byte
	buf := make([]byte, 64)
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			t.Fatal("underlay positive control did not arrive", err)
		}
		captured = append(captured, buf[:n]...)
		captured = append(captured, ' ')
		if bytes.Equal(buf[:n], []byte("underlay-control")) {
			break
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "captured"), captured, 0600); err != nil {
		t.Fatal(err)
	}
}
