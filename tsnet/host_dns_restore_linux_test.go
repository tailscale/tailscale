// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/netlink"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/logger"
)

func TestHostNetworkColdPrimaryOwnership(t *testing.T) { testColdPrimaryOwnership(t, true) }

func TestHostNetworkColdPrimaryAloneOwnership(t *testing.T) { testColdPrimaryOwnership(t, false) }

func TestHostNetworkPendingDNSUmbrellaOwnership(t *testing.T) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" {
		t.Skip("requires isolated host test wrapper")
	}
	for _, nativeMagic := range []bool{false, true} {
		t.Run(fmt.Sprint("nativeMagic=", nativeMagic), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			url, control := startControl(t)
			control.MagicDNSDomain = "home.ts.net"
			upstream, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer upstream.Close()
			control.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true, Routes: map[string][]*dnstype.Resolver{"ts.net": {{Addr: upstream.LocalAddr().String()}}}})
			primary, _, _ := startServer(t, ctx, url, "primary")
			claim := ipnlocal.ProfileNetworkClaim{Domains: []string{"other.ts.net."}, DNSKnown: true}
			if nativeMagic {
				claim.Magic = "other.ts.net."
			}
			n := mustHostNetwork(nil, primary)
			n.pending = []networkPendingClaim{{id: "pending", claim: claim}}
			h := &hostNetwork{primary: primary}
			h.network.store(n)
			entered := make(chan struct{})
			go func() {
				if _, _, err := upstream.ReadFrom(make([]byte, 4096)); err == nil {
					close(entered)
				}
			}()
			done := make(chan error, 1)
			go func() { _, err := h.dnsQuery(ctx, mustDNSQuery(t, "peer.other.ts.net."), "udp"); done <- err }()
			// Change generation before canceling the withheld reply, keeping this
			// ownership test independent of kernel reconciliation.
			defer func() { h.network.store(mustHostNetwork(nil, primary)); cancel() }()
			select {
			case <-entered:
				if nativeMagic {
					t.Fatal("pending native MagicDNS escaped to primary")
				}
			case err := <-done:
				if !nativeMagic || !errors.Is(err, errPendingDNSOwner) {
					t.Fatalf("arbitrary pending zone displaced primary umbrella: %v", err)
				}
			case <-ctx.Done():
				t.Fatal("DNS ownership selection stalled")
			}
		})
	}
}

// Each entry point runs in its own namespace through run-host-isolated.sh.
func testColdPrimaryOwnership(t *testing.T, attachWork bool) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" {
		t.Skip("requires isolated host test wrapper")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	homeURL, home := startControl(t)
	workURL, work := startControl(t)
	work.MagicDNSDomain = "work.ts.net"
	var unavailable atomic.Bool
	home.MaybeRejectRequest = func(*http.Request) (int, string, string) {
		if unavailable.Load() {
			return http.StatusServiceUnavailable, "1", "offline primary fixture"
		}
		return 0, "", ""
	}
	var filtered, escaped atomic.Int32
	filter := networkDNSFixture(t, &filtered, netip.MustParseAddr("192.0.2.42"))
	home.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true, Resolvers: []*dnstype.Resolver{{Addr: filter}}})
	peer, _, _ := startServer(t, ctx, homeURL, "subnet-peer")
	subnet := netip.MustParsePrefix("10.90.0.0/16")
	home.SetSubnetRoutes(peer.lb.NodeKey(), []netip.Prefix{subnet})
	primary, homeID, workID, _, _, state := savedNetworkFixture(t, ctx, homeURL, workURL)
	if _, err := primary.lb.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{RouteAll: true}, RouteAllSet: true}); err != nil {
		t.Fatal(err)
	}
	if err := tstest.WaitFor(5*time.Second, func() error {
		if !slices.Contains(primary.lb.NetworkSnapshotReader()().Routes, subnet) {
			return errors.New("primary subnet not accepted")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var selection []ipn.ProfileID
	if attachWork {
		selection = []ipn.ProfileID{workID}
	}
	p, err := primary.NewProfileNetwork(ctx, selection...)
	if err != nil {
		t.Fatal(err)
	}
	if attachWork {
		if err := p.SetPreferred(workID); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.persistClaims(); err != nil {
		t.Fatal(err)
	}
	if claim := p.config.Claims[homeID]; !claim.DNSKnown || !claim.DefaultDNS || !slices.Contains(claim.Routes, subnet) {
		t.Fatal("primary ownership was not saved")
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	dir := primary.Dir
	if err := primary.Close(); err != nil {
		t.Fatal(err)
	}
	unavailable.Store(true)

	// Count only the private test question; control transports may legitimately
	// use base DNS for their own bootstrap. This resolver is private to the netns.
	base, err := net.ListenPacket("udp4", "127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := base.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil || len(q.Questions) != 1 {
				continue
			}
			if q.Questions[0].Name.String() == "blocked.example." {
				escaped.Add(1)
			}
			q.Response, q.RCode = true, dnsmessage.RCodeNameError
			wire, err := q.Pack()
			if err == nil {
				_, _ = base.WriteTo(wire, from)
			}
		}
	}()
	if err := os.WriteFile("/etc/resolv.conf", []byte("nameserver 127.0.0.1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	hostCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	var process *exec.Cmd
	netns.SetEnabled(true)
	if daemon := os.Getenv("HOST_TEST_DAEMON"); daemon != "" {
		process = exec.Command(daemon, "--experimental-multi-profile", "--state="+state, "--statedir="+dir, "--socket="+socket, "--tun=tscold0", "--port=0", "--encrypt-state=false", "--no-logs-no-support")
		output, err := os.CreateTemp(t.TempDir(), "daemon-log")
		if err != nil {
			t.Fatal(err)
		}
		defer output.Close()
		process.Stdout, process.Stderr = output, output
		if err := process.Start(); err != nil {
			t.Fatal(err)
		}
		go func() { done <- process.Wait() }()
	} else {
		go func() {
			done <- ServeHost(hostCtx, HostOptions{StatePath: state, StateDir: dir, Socket: socket, TunName: "tscold0", Logf: logger.Discard})
		}()
	}
	defer func() {
		stop()
		if process != nil {
			_ = process.Process.Signal(os.Interrupt)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(10 * time.Second):
			if process != nil {
				_ = process.Process.Kill()
				<-done
			}
			t.Error("host did not stop")
		}
	}()
	client := &local.Client{Socket: socket, UseSocketOnly: true}
	if err := tstest.WaitFor(12*time.Second, func() error {
		req, err := http.NewRequestWithContext(ctx, "GET", "http://local-tailscaled.sock/localapi/v0/profile-network", nil)
		if err != nil {
			return err
		}
		response, err := client.DoLocalRequest(req)
		if err != nil {
			return err
		}
		defer response.Body.Close()
		var status ProfileNetworkStatus
		if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
			return err
		}
		if len(status.Profiles) != 1+len(selection) || status.Profiles[0].State == ipn.Running || (attachWork && status.Profiles[1].State != ipn.Running) {
			return fmt.Errorf("cold restore incomplete: %+v", status.Profiles)
		}
		routes, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: hostRouteTable, Dst: prefixIPNet(subnet)}, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_DST)
		if err != nil || !slices.ContainsFunc(routes, func(r netlink.Route) bool { return r.Type == unix.RTN_BLACKHOLE }) {
			return fmt.Errorf("primary subnet guard missing: %v, %v", routes, err)
		}
		resolv, err := os.ReadFile("/etc/resolv.conf")
		if err != nil || !strings.Contains(string(resolv), "nameserver 127.0.0.3") {
			return errors.New("unavailable primary lost DNS interception")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	query := func() dnsmessage.RCode {
		t.Helper()
		conn, err := net.DialTimeout("udp4", "127.0.0.3:53", time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Write(mustDNSQuery(t, "blocked.example.")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		var response dnsmessage.Message
		if err := response.Unpack(buf[:n]); err != nil {
			t.Fatal(err)
		}
		return response.RCode
	}
	if got := query(); got != dnsmessage.RCodeServerFailure || escaped.Load() != 0 {
		t.Fatalf("unavailable primary escaped to base: rcode=%v, base queries=%d", got, escaped.Load())
	}
	if _, err := client.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{WantRunning: false}, WantRunningSet: true}); err != nil {
		t.Fatal(err)
	}
	if got := query(); got != dnsmessage.RCodeNameError || escaped.Load() != 1 {
		t.Fatalf("intentional stop did not release default DNS: rcode=%v, base queries=%d", got, escaped.Load())
	}
	unavailable.Store(false)
	if _, err := client.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{WantRunning: true}, WantRunningSet: true}); err != nil {
		t.Fatal(err)
	}
	if err := tstest.WaitFor(12*time.Second, func() error {
		status, err := client.Status(ctx)
		if err != nil || status.BackendState != "Running" {
			return fmt.Errorf("primary did not recover: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := query(); got != dnsmessage.RCodeNameError || filtered.Load() == 0 || escaped.Load() != 1 {
		t.Fatalf("authenticated filtering did not replace saved policy: rcode=%v, filtered=%d, base=%d", got, filtered.Load(), escaped.Load())
	}
}
