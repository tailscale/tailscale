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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"

	"github.com/tailscale/netlink"
	"golang.org/x/sys/unix"
	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/tstest"
	"tailscale.com/types/logger"
)

// Exercise the real coordinator and iptables, injecting only a transient
// inspection failure after both independently authenticated profiles are live.
func TestHostNetworkTransientFirewallFailure(t *testing.T)        { testHostFirewallRepair(t, "fail") }
func TestHostNetworkDNSDoesNotWaitForFirewallRepair(t *testing.T) { testHostFirewallRepair(t, "slow") }

func TestHostNetworkDNSRejectsStaleSecondaryRoute(t *testing.T) { testHostFirewallRepair(t, "stale") }
func TestHostNetworkDNSRejectsUnpublishedRoute(t *testing.T)    { testHostFirewallRepair(t, "new-link") }

func testHostFirewallRepair(t *testing.T, mode string) {
	slow := mode != "fail"
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" {
		t.Skip("isolated wrapper required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	homeURL, home := startControl(t)
	var filtering atomic.Int32
	upstream := networkDNSFixture(t, &filtering, netip.MustParseAddr("192.0.2.42"))
	home.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true, Resolvers: []*dnstype.Resolver{{Addr: upstream}}})
	workURL, _ := startControl(t)
	primary, _, workID, _, _, state := savedNetworkFixture(t, ctx, homeURL, workURL)
	p, err := primary.NewProfileNetwork(ctx, workID)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.persistClaims(); err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	dir := primary.Dir
	if err := primary.Close(); err != nil {
		t.Fatal(err)
	}
	var inject atomic.Bool
	entered, release := make(chan struct{}, 1), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	injected := errors.New("temporary firewall fixture failure")
	configured := make(chan *hostNetwork, 1)
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	done := make(chan error, 1)
	go func() {
		done <- serveHost(ctx, HostOptions{StatePath: state, StateDir: dir, Socket: socket, TunName: "tsretry0", Logf: logger.Discard}, func(h *hostNetwork) {
			h.firewallCommand = func(bin string, args ...string) ([]byte, error) {
				if inject.Load() && slices.Contains(args, "-S") {
					if !slow {
						return nil, injected
					}
					select {
					case entered <- struct{}{}:
					default:
					}
					select {
					case <-release:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				call, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				return exec.CommandContext(call, bin, args...).CombinedOutput()
			}
			configured <- h
		})
	}()
	defer func() {
		inject.Store(false)
		unblock()
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(10 * time.Second):
			t.Error("coordinator did not shut down")
		}
	}()
	var h *hostNetwork
	select {
	case h = <-configured:
	case <-ctx.Done():
		t.Fatal("host initialization stalled")
	}
	client := &local.Client{Socket: socket, UseSocketOnly: true}
	status := func() (ProfileNetworkStatus, error) {
		requestCtx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		request, err := http.NewRequestWithContext(requestCtx, "GET", "http://local-tailscaled.sock/localapi/v0/profile-network", nil)
		if err != nil {
			return ProfileNetworkStatus{}, err
		}
		response, err := client.DoLocalRequest(request)
		if err != nil {
			return ProfileNetworkStatus{}, err
		}
		defer response.Body.Close()
		var result ProfileNetworkStatus
		err = json.NewDecoder(response.Body).Decode(&result)
		return result, err
	}
	running := func(wantError bool) error {
		result, err := status()
		if err != nil {
			return err
		}
		if len(result.Profiles) != 2 || len(result.RestoreErrors) != 0 || len(result.HostErrors) != 0 {
			return fmt.Errorf("profiles unavailable: %+v", result)
		}
		for _, profile := range result.Profiles {
			if profile.State != ipn.Running {
				return errors.New("profile not Running")
			}
		}
		if !wantError {
			h.routeMu.Lock()
			n, installed := h.network.load(), h.routing.Load()
			ready := h.routingStable(installed, n) && len(n.members) == 2 && len(n.pending) == 0 && len(installed.links) == 2
			if ready {
				for _, state := range installed.input.states {
					ready = ready && state == ipn.Running
				}
			}
			h.routeMu.Unlock()
			if !ready {
				return errors.New("profile routing not installed")
			}
		}
		if wantError != (result.HostError == injected.Error()) {
			return fmt.Errorf("coordinator error %q, want failure=%v", result.HostError, wantError)
		}
		return nil
	}
	if err := tstest.WaitFor(12*time.Second, func() error { return running(false) }); err != nil {
		t.Fatal(err)
	}
	before, err := netlink.LinkByName("tsretry0")
	if err != nil {
		t.Fatal(err)
	}
	if slow {
		resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.3:53")
		}}
		if err := tstest.WaitFor(5*time.Second, func() error {
			request, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			ips, err := resolver.LookupNetIP(request, "ip4", "preflight.example.")
			if err != nil {
				return err
			}
			if len(ips) != 1 || ips[0] != netip.MustParseAddr("192.0.2.42") {
				return fmt.Errorf("DNS preflight: %v", ips)
			}
			return nil
		}); err != nil {
			t.Fatal("DNS was not ready before firewall stall", err)
		}
	}
	if mode == "stale" || mode == "new-link" {
		// Model a withdrawn secondary route before the worker removes it. A
		// primary default-DNS answer for this now-unclaimed public IP must not
		// send an application's traffic through that stale secondary interface.
		workLink := 0
		for name, index := range h.routing.Load().links {
			if name != "tsretry0" {
				workLink = index
			}
		}
		if workLink == 0 {
			t.Fatal("secondary route fixture has no installed TUN")
		}
		if mode == "new-link" {
			// Model a partially installed member that was never published in
			// routing.links. A route left by that member must not be treated
			// as ordinary underlay egress just because its link is unknown.
			device, err := h.newTun("tsnew-stale")
			if err != nil {
				t.Fatal(err)
			}
			defer device.Close()
			link, err := netlink.LinkByName("tsnew-stale")
			if err != nil {
				t.Fatal(err)
			}
			if err := netlink.LinkSetUp(link); err != nil {
				t.Fatal(err)
			}
			workLink = link.Attrs().Index
		}
		stale := netlink.Route{Table: hostRouteTable, Protocol: hostRouteProtocol, Dst: prefixIPNet(netip.MustParsePrefix("192.0.2.42/32")), LinkIndex: workLink, Priority: 10}
		h.routeMu.Lock()
		err := netlink.RouteReplace(&stale)
		if err == nil {
			h.routes["192.0.2.42/32"] = stale
		}
		h.routeMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	inject.Store(true)
	h.routeMu.Lock()
	h.lastFirewallCheck = time.Time{}
	h.routeMu.Unlock()
	if slow {
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("firewall inspection did not start")
		}
		resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.3:53")
		}}
		if mode == "stale" || mode == "new-link" {
			request, cancel := context.WithTimeout(ctx, time.Second)
			ips, err := resolver.LookupNetIP(request, "ip4", "public-stale.example.")
			cancel()
			if err == nil || len(ips) != 0 {
				t.Fatal("primary DNS allowed a stale secondary route", ips, err)
			}
		} else {
			start := time.Now()
			for i := range 100 {
				query, cancel := context.WithTimeout(ctx, time.Second)
				ips, err := resolver.LookupNetIP(query, "ip4", fmt.Sprintf("public-%d.example.", i))
				cancel()
				if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("192.0.2.42") {
					t.Fatal("DNS waited on firewall repair", ips, err)
				}
			}
			t.Logf("100 DNS lookups while firewall inspection was blocked: %v", time.Since(start))
		}
		if filtering.Load() == 0 {
			t.Fatal("DNS positive control did not reach primary resolver")
		}
		inject.Store(false)
		unblock()
	} else {
		if err := tstest.WaitFor(3*time.Second, func() error { return running(true) }); err != nil {
			t.Fatal("transient error killed or hid the coordinator", err)
		}
		if result, err := client.Status(ctx); err != nil || result.BackendState != "Running" {
			t.Fatal("native LocalAPI lost connectivity", result, err)
		}
		routes, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: hostRouteTable}, netlink.RT_FILTER_TABLE)
		if err != nil || len(routes) == 0 {
			t.Fatal("transient failure removed installed routing guards", routes, err)
		}
		after, err := netlink.LinkByName("tsretry0")
		if err != nil || after.Attrs().Index != before.Attrs().Index {
			t.Fatal("transient failure recreated the primary interface", err)
		}
	}
	inject.Store(false)
	if err := tstest.WaitFor(5*time.Second, func() error { return running(false) }); err != nil {
		t.Fatal("coordinator did not recover after transient failure", err)
	}
	if mode == "stale" || mode == "new-link" {
		resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.3:53")
		}}
		request, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		ips, err := resolver.LookupNetIP(request, "ip4", "public-recovered.example.")
		if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("192.0.2.42") {
			t.Fatal("primary DNS did not recover after stale route withdrawal", ips, err)
		}
	}
}
