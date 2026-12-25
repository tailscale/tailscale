// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/tailscale/netlink"
	"golang.org/x/sys/unix"
	"tailscale.com/tstest"
)

// A pending legacy profile has no subnet inventory, so ordinary unmarked host
// egress fails closed. Replies to an actual underlay connection must preserve
// that underlay identity, allowing management access during restoration.
func TestHostNetworkUnderlayRepliesDuringUnknownRestore(t *testing.T) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" {
		t.Skip("isolated wrapper required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	listener, err := net.Listen("tcp4", "198.18.0.10:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(conn, "underlay-reply")
			conn.Close()
		}
	}()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestHostUnderlayTCPHelper$", "-test.timeout=15s")
	cmd.Env = append(os.Environ(), "TAILSCALE_UNDERLAY_HELPER=1", "HOST_UNDERLAY_DIR="+dir, "HOST_UNDERLAY_TARGET="+listener.Addr().String())
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	peer, err := netlink.LinkByName("test-peer")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetNsPid(peer, cmd.Process.Pid); err != nil {
		t.Fatal(err)
	}
	if err := tstest.WaitFor(5*time.Second, func() error { _, err := os.Stat(filepath.Join(dir, "baseline")); return err }); err != nil {
		t.Fatal("underlay positive control", err)
	}
	h := &hostNetwork{disableIPv6: true, opts: HostOptions{TunName: "ts-underlay"}}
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
	guard := netlink.Route{Table: hostRouteTable, Dst: prefixIPNet(netip.MustParsePrefix("0.0.0.0/0")), Type: unix.RTN_BLACKHOLE, Priority: 10}
	if err := netlink.RouteReplace(&guard); err != nil {
		t.Fatal(err)
	}
	h.routes["unknown"] = guard
	if routes, err := netlink.RouteGet(net.ParseIP("198.18.0.1")); err == nil && len(routes) != 0 {
		t.Fatal("ordinary unmarked egress escaped unknown ownership guard", routes)
	}
	if err := os.WriteFile(filepath.Join(dir, "guarded"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	waited = true
	if err != nil {
		t.Fatalf("underlay management reply lost while ownership unknown: %v\n%s", err, output.String())
	}
}

func TestHostUnderlayTCPHelper(t *testing.T) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" || os.Getenv("TAILSCALE_UNDERLAY_HELPER") != "1" {
		t.Skip("private underlay helper")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	if err := tstest.WaitFor(3*time.Second, func() error {
		peer, err := netlink.LinkByName("test-peer")
		if err != nil {
			return err
		}
		addr, _ := netlink.ParseAddr("198.18.0.1/24")
		if err := netlink.AddrReplace(peer, addr); err != nil {
			return err
		}
		return netlink.LinkSetUp(peer)
	}); err != nil {
		t.Fatal(err)
	}
	probe := func() error {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", os.Getenv("HOST_UNDERLAY_TARGET"))
		if err != nil {
			return err
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		payload, err := io.ReadAll(conn)
		if err != nil {
			return err
		}
		if string(payload) != "underlay-reply" {
			return fmt.Errorf("wrong underlay response: %q", payload)
		}
		return nil
	}
	if err := probe(); err != nil {
		t.Fatal("positive control", err)
	}
	dir := os.Getenv("HOST_UNDERLAY_DIR")
	if err := os.WriteFile(filepath.Join(dir, "baseline"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := tstest.WaitFor(3*time.Second, func() error { _, err := os.Stat(filepath.Join(dir, "guarded")); return err }); err != nil {
		t.Fatal(err)
	}
	if err := probe(); err != nil {
		t.Fatal("guarded underlay connection", err)
	}
}
