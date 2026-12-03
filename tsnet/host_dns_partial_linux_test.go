// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"bytes"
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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/logger"
)

// A transient failure after a routing pass has started (here: the atomic
// underlay chain rewrite) leaves no published generation. Does unrelated
// primary DNS keep working while the coordinator retries?
func TestHostNetworkDNSAfterChangedRepairFailure(t *testing.T) {
	testHostDNSChangedRepairFailure(t, hostRepairFault{})
}
func TestHostNetworkDNSAfterPartialOwnershipFailure(t *testing.T) {
	testHostDNSChangedRepairFailure(t, hostRepairFault{partial: true})
}
func TestHostNetworkDNSAfterDetachRepairFailure(t *testing.T) {
	testHostDNSChangedRepairFailure(t, hostRepairFault{detach: true})
}
func TestHostNetworkDNSAfterDetachPartialFailure(t *testing.T) {
	testHostDNSChangedRepairFailure(t, hostRepairFault{detach: true, partial: true})
}
func TestHostNetworkForcedFirewallRepairRetry(t *testing.T) {
	testHostDNSChangedRepairFailure(t, hostRepairFault{partial: true, retryOnly: true})
}

type hostRepairFault struct{ partial, detach, retryOnly bool }

func testHostDNSChangedRepairFailure(t *testing.T, fault hostRepairFault) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" {
		t.Skip("isolated wrapper required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	homeURL, home := startControl(t)
	var filtering atomic.Int32
	upstream := networkDNSFixture(t, &filtering, netip.MustParseAddr("192.0.2.42"))
	home.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true, Resolvers: []*dnstype.Resolver{{Addr: upstream}}})
	workURL, work := startControl(t)
	workPeer, _, _ := startServer(t, ctx, workURL, "work-subnet")
	primary, _, workID, _, _, state := savedNetworkFixture(t, ctx, homeURL, workURL)
	p, err := primary.NewProfileNetwork(ctx, workID)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.persistClaims(); err != nil {
		t.Fatal(err)
	}
	p.Close()
	dir := primary.Dir
	primary.Close()
	configured := make(chan *hostNetwork, 1)
	var inject atomic.Bool
	injected := errors.New("temporary chain restore failure")
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	done := make(chan error, 1)
	hostCtx, stop := context.WithCancel(ctx)
	go func() {
		done <- serveHost(hostCtx, HostOptions{StatePath: state, StateDir: dir, Socket: socket, TunName: "tstrans0", Logf: logger.Discard}, func(h *hostNetwork) {
			configured <- h
			h.firewallRestore = func(bin, input string) error {
				if inject.Load() && (!fault.partial || !strings.Contains(input, "tsmp-underlay")) {
					return injected
				}
				cmd := exec.Command(bin, "--wait", "5", "--noflush")
				cmd.Stdin = strings.NewReader(input)
				out, err := cmd.CombinedOutput()
				if err != nil {
					return fmt.Errorf("%s: %w", out, err)
				}
				return nil
			}
		})
	}()
	defer func() {
		inject.Store(false)
		stop()
		select {
		case err := <-done:
			if err != nil {
				t.Error("coordinator failed during transient repair", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("coordinator did not stop")
		}
	}()
	h := <-configured
	wantMembers := 2
	client := &local.Client{Socket: socket, UseSocketOnly: true}
	hostError := func() (string, error) {
		call, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(call, "GET", "http://local-tailscaled.sock/localapi/v0/profile-network", nil)
		res, err := client.DoLocalRequest(req)
		if err != nil {
			return "", err
		}
		defer res.Body.Close()
		var s ProfileNetworkStatus
		if err := json.NewDecoder(res.Body).Decode(&s); err != nil {
			return "", err
		}
		if len(s.Profiles) != wantMembers {
			return "", errors.New("not restored")
		}
		for _, profile := range s.Profiles {
			if profile.State != ipn.Running {
				return "", errors.New("profile not running")
			}
		}
		return s.HostError, nil
	}
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.3:53")
	}}
	lookup := func(name string) error {
		call, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		ips, err := resolver.LookupNetIP(call, "ip4", name)
		if err != nil {
			return err
		}
		if len(ips) != 1 || ips[0] != netip.MustParseAddr("192.0.2.42") {
			return fmt.Errorf("unexpected %v", ips)
		}
		return nil
	}
	if err := tstest.WaitFor(20*time.Second, func() error {
		if e, err := hostError(); err != nil || e != "" {
			return fmt.Errorf("%q %v", e, err)
		}
		h.routeMu.Lock()
		n, installed := h.network.load(), h.routing.Load()
		ready := h.routingStable(installed, n) && len(n.members) == 2 && len(n.pending) == 0
		if ready {
			for _, state := range installed.input.states {
				ready = ready && state == ipn.Running
			}
		}
		h.routeMu.Unlock()
		if !ready {
			return errors.New("routing not fully restored")
		}
		return lookup("preflight.example.")
	}); err != nil {
		t.Fatal(err)
	}
	// Serialize the fixture's detach and fault setup with both lifecycle and
	// kernel work, in the same lock order as the LocalAPI handler.
	h.mu.Lock()
	h.routeMu.Lock()
	chain := fmt.Sprintf("tsmp-%d", h.identities[hostIdentityKey(h.network.load().members[0].server)].table)
	before, err := exec.Command("iptables", "-w", "-t", "mangle", "-S", chain).CombinedOutput()
	if err != nil {
		h.routeMu.Unlock()
		h.mu.Unlock()
		t.Fatal(err, string(before))
	}
	inject.Store(true)
	if fault.partial {
		if out, err := exec.Command("iptables", "-w", "-t", "mangle", "-F", chain).CombinedOutput(); err != nil {
			h.routeMu.Unlock()
			h.mu.Unlock()
			t.Fatalf("flush owned identity chain: %v %s", err, out)
		}
	}
	if fault.detach {
		err = h.profiles.Disconnect(workID)
		wantMembers = 1
	}
	h.forceKernelRepair.Store(true)
	if !fault.retryOnly {
		// Keep the injected fault active across attempts even on the old code
		// that forgets forced repairs. The retry-only fixture tests that bug
		// separately without resetting this timestamp.
		h.lastFirewallCheck = time.Time{}
	}
	h.routeMu.Unlock()
	h.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if !fault.detach && !fault.retryOnly {
		// A routine ownership change forces an underlay chain rewrite.
		work.SetSubnetRoutes(workPeer.lb.NodeKey(), []netip.Prefix{netip.MustParsePrefix("10.93.0.0/16")})
		if err := tstest.WaitFor(3*time.Second, func() error {
			for _, member := range h.network.load().members {
				if snapshot := member.snapshot(); snapshot != nil {
					for _, prefix := range snapshot.Routes {
						if prefix == netip.MustParsePrefix("10.93.0.0/16") {
							return nil
						}
					}
				}
			}
			return errors.New("changed ownership not captured")
		}); err != nil {
			t.Fatal(err)
		}
		h.forceKernelRepair.Store(true)
	}
	if err := tstest.WaitFor(10*time.Second, func() error {
		e, err := hostError()
		if err != nil {
			return err
		}
		if !fault.retryOnly && fault.partial && h.routingStable(h.routing.Load(), h.network.load()) {
			return errors.New("changed ownership has not reached partial repair")
		}
		if !strings.Contains(e, injected.Error()) {
			return fmt.Errorf("no injected failure yet: %q", e)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !fault.retryOnly && fault.partial && h.routingStable(h.routing.Load(), h.network.load()) {
		t.Fatal("fixture did not fail after starting a new ownership generation")
	}
	if fault.retryOnly {
		inject.Store(false)
		if err := tstest.WaitFor(10*time.Second, func() error {
			health, err := hostError()
			if err != nil || health != "" {
				return fmt.Errorf("health %q: %v", health, err)
			}
			after, err := exec.Command("iptables", "-w", "-t", "mangle", "-S", chain).CombinedOutput()
			if err != nil {
				return err
			}
			if !bytes.Equal(before, after) {
				return fmt.Errorf("health cleared before firewall repair: %s", after)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return
	}
	failures := 0
	var lastErr error
	for i := range 5 {
		if err := lookup(fmt.Sprintf("public-%d.example.", i)); err != nil {
			failures++
			lastErr = err
		}
	}
	t.Logf("primary public lookups failing during transient repair failure: %d/5 (last: %v)", failures, lastErr)
	if health, err := hostError(); err != nil || !strings.Contains(health, injected.Error()) {
		t.Fatalf("fixture lost persistent repair failure: %q %v", health, err)
	}
	inject.Store(false)
	if err := tstest.WaitFor(10*time.Second, func() error { return lookup("public-recovered.example.") }); err != nil {
		t.Fatal("did not recover", err)
	}
	if failures > 0 {
		t.Errorf("a transient failure after a routine claim change failed unrelated primary DNS (%d/5)", failures)
	}
}
