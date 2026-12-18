// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package vmtest_test

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"tailscale.com/tstest"
	"tailscale.com/tstest/natlab/vmtest"
	"tailscale.com/tstest/natlab/vnet"
)

// TestControlClientBadDNSSinkholeRecovery reproduces
// https://github.com/tailscale/tailscale/issues/19199:
//
//  1. tailscaled starts on a network whose DNS resolves the control plane
//     hostname to a public sinkhole IP that accepts TCP:443 and fails the TLS
//     handshake.
//  2. The node switches to a clean network where DNS resolves the real control
//     plane IP.
//  3. tailscaled must recover and reach BackendState "Running" without being
//     restarted.
func TestControlClientBadDNSSinkholeRecovery(t *testing.T) {
	env := vmtest.New(t, vmtest.HTTPSControl())

	badNet := env.AddNetwork("1.0.0.1", "192.168.1.0/24", vnet.EasyNAT)
	badNet.SetDNSOverride("control.tailscale", vnet.FakeTLSSinkholeIPv4())

	goodNet := env.AddNetwork("2.0.0.1", "10.0.0.0/24", vnet.EasyNAT)

	node := env.AddNode("client", badNet, goodNet,
		vmtest.OS(vmtest.Ubuntu2404),
		vmtest.NoAutoUp(),
		vnet.TailscaledEnv{Key: "TS_DEBUG_DNS_CACHE", Value: "1"},
	)

	stepBadNet := env.AddStep("Start login on bad-DNS network")
	stepSwitch := env.AddStep("Switch to clean network")
	stepRecover := env.AddStep("Verify control recovery without restart")

	env.Start()

	// Isolate the node on badNet first so only the bad DNS server is reachable.
	stepBadNet.Begin()
	env.SetLinkUp(node, goodNet, false)

	// Start login against HTTPS control; --timeout=5s lets the CLI return while
	// tailscaled's authRoutine continues retrying in the background.
	out, err := env.Tailscale(node, "up", "--login-server=https://control.tailscale", "--timeout=5s")
	t.Logf("initial tailscale up on badNet: err=%v out=%q", err, strings.TrimSpace(out))

	// Wait until tailscaled has actually hit the sinkhole and failed TLS
	// handshake, poisoning dnscache with the sinkhole IP.
	if err := tstest.WaitFor(30*time.Second, func() error {
		logs := env.NodeLogs(node)
		if !strings.Contains(logs, "fetch control key") || !strings.Contains(logs, "tls:") {
			return fmt.Errorf("waiting for TLS handshake failure in logs")
		}
		return nil
	}); err != nil {
		stepBadNet.Fatalf("did not observe TLS handshake failure on badNet: %v", err)
	}
	stepBadNet.End(nil)

	// Switch from badNet to goodNet.
	stepSwitch.Begin()
	env.SetLinkUp(node, goodNet, true)
	env.SetLinkUp(node, badNet, false)

	reconnectCtx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	if err := env.WaitForAgentConn(reconnectCtx, node); err != nil {
		stepSwitch.Fatalf("agent did not reconnect on goodNet: %v", err)
	}

	// Confirm the OS on goodNet resolves and reaches control.tailscale cleanly
	// (matching step 4 of #19199: curl works fine on the clean network).
	if err := tstest.WaitFor(30*time.Second, func() error {
		out, err := env.SSHExec(node, "curl --fail --silent --show-error --cacert /etc/ssl/certs/vnet-control.pem 'https://control.tailscale/key?v=1' >/dev/null")
		if err != nil {
			return fmt.Errorf("curl control on goodNet: %v (%s)", err, strings.TrimSpace(out))
		}
		return nil
	}); err != nil {
		stepSwitch.Fatalf("clean network cannot reach control: %v", err)
	}
	stepSwitch.End(nil)

	// tailscaled should recover on its own (well within the 10-minute dnscache
	// TTL) without restarting.
	stepRecover.Begin()
	if err := tstest.WaitFor(45*time.Second, func() error {
		st := env.Status(node)
		if st.BackendState != "Running" {
			return fmt.Errorf("BackendState = %q, want Running (health=%v)", st.BackendState, st.Health)
		}
		return nil
	}); err != nil {
		stepRecover.Fatalf("tailscaled did not recover after switching to clean network: %v", err)
	}
	stepRecover.End(nil)
}

// TestControlClientCaptivePortalRecovery verifies that tailscaled recovers
// when a captive portal transitions from intercepting DNS (returning a public
// portal IP that accepts HTTP/HTTPS and responds with 302 Found) to allowing
// real DNS resolution, with NO link-change event and NO tailscaled restart.
func TestControlClientCaptivePortalRecovery(t *testing.T) {
	env := vmtest.New(t)

	wifiNet := env.AddNetwork("1.0.0.1", "192.168.1.0/24", vnet.EasyNAT)
	wifiNet.SetDNSOverride("control.tailscale", vnet.FakeCaptivePortalIPv4())

	node := env.AddNode("client", wifiNet,
		vmtest.OS(vmtest.Ubuntu2404),
		vmtest.NoAutoUp(),
		vnet.TailscaledEnv{Key: "TS_DEBUG_DNS_CACHE", Value: "1"},
	)

	stepPortal := env.AddStep("Start login behind captive portal")
	stepAllow := env.AddStep("Allow traffic through portal (no link change)")
	stepRecover := env.AddStep("Verify recovery without restart or link change")

	env.Start()

	stepPortal.Begin()
	out, err := env.Tailscale(node, "up", "--login-server=http://control.tailscale", "--timeout=5s")
	t.Logf("initial tailscale up behind captive portal: err=%v out=%q", err, strings.TrimSpace(out))

	// Wait until tailscaled has hit the captive portal and failed key fetch.
	if err := tstest.WaitFor(30*time.Second, func() error {
		logs := env.NodeLogs(node)
		if !strings.Contains(logs, "fetch control key") {
			return fmt.Errorf("waiting for failed key fetch against captive portal in logs")
		}
		return nil
	}); err != nil {
		stepPortal.Fatalf("did not observe captive portal failure: %v", err)
	}
	stepPortal.End(nil)

	// Simulate completing captive portal auth: DNS now resolves to the real
	// control server with NO interface flap or link-change event.
	stepAllow.Begin()
	wifiNet.SetDNSOverride("control.tailscale", netip.Addr{})
	stepAllow.End(nil)

	stepRecover.Begin()
	if err := tstest.WaitFor(45*time.Second, func() error {
		st := env.Status(node)
		if st.BackendState != "Running" {
			return fmt.Errorf("BackendState = %q, want Running (health=%v)", st.BackendState, st.Health)
		}
		return nil
	}); err != nil {
		stepRecover.Fatalf("tailscaled did not recover after captive portal opened: %v", err)
	}
	stepRecover.End(nil)
}
