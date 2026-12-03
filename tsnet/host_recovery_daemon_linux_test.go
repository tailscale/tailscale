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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/tailscale/netlink"
	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/types/dnstype"
)

func TestHostNetworkDaemonCrashRecovery(t *testing.T) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" {
		t.Skip("isolated wrapper required")
	}
	binary := os.Getenv("HOST_TEST_DAEMON")
	if binary == "" {
		t.Skip("real tagged daemon required for SIGKILL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	homeURL, home := startControl(t)
	workURL, _ := startControl(t)
	var queries atomic.Int32
	filter := networkDNSFixture(t, &queries, netip.MustParseAddr("192.0.2.42"))
	home.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true, Resolvers: []*dnstype.Resolver{{Addr: filter}}})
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
	before, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		t.Fatal(err)
	}
	original := replySysctlValues(t)
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	client := &local.Client{Socket: socket, UseSocketOnly: true}
	common := []string{"--state=" + state, "--statedir=" + dir, "--socket=" + socket, "--tun=tscrash0", "--port=0", "--no-logs-no-support"}
	type child struct {
		cmd  *exec.Cmd
		done chan struct{}
		err  error
	}
	launch := func() *child {
		t.Helper()
		log, err := os.CreateTemp(t.TempDir(), "daemon-log")
		if err != nil {
			t.Fatal(err)
		}
		args := append([]string{"--experimental-multi-profile", "--encrypt-state=false"}, common...)
		c := &child{cmd: exec.Command(binary, args...), done: make(chan struct{})}
		c.cmd.Stdout, c.cmd.Stderr = log, log
		if err := c.cmd.Start(); err != nil {
			t.Fatal(err)
		}
		go func() { c.err = c.cmd.Wait(); close(c.done) }()
		t.Cleanup(func() {
			_ = c.cmd.Process.Kill()
			<-c.done
			log.Close()
			if t.Failed() {
				data, _ := os.ReadFile(log.Name())
				if len(data) > 16000 {
					data = data[len(data)-16000:]
				}
				t.Log(string(data))
			}
		})
		return c
	}
	stop := func(c *child, signal os.Signal) {
		t.Helper()
		if err := c.cmd.Process.Signal(signal); err != nil {
			t.Fatal(err)
		}
		select {
		case <-c.done:
			if signal != syscall.SIGKILL && c.err != nil {
				t.Fatal("graceful stop", c.err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("daemon did not exit")
		}
	}
	ready := func(c *child) {
		t.Helper()
		if err := tstest.WaitFor(15*time.Second, func() error {
			select {
			case <-c.done:
				return fmt.Errorf("daemon exited: %v", c.err)
			default:
			}
			attempt, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			request, _ := http.NewRequestWithContext(attempt, "GET", "http://local-tailscaled.sock/localapi/v0/profile-network", nil)
			response, err := client.DoLocalRequest(request)
			if err != nil {
				return err
			}
			defer response.Body.Close()
			var status ProfileNetworkStatus
			if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
				return err
			}
			if len(status.Profiles) != 2 || status.HostError != "" || len(status.HostErrors) != 0 || len(status.RestoreErrors) != 0 {
				return fmt.Errorf("restoration pending: %+v", status)
			}
			for _, profile := range status.Profiles {
				if profile.State != ipn.Running {
					return errors.New("profile not Running")
				}
			}
			config, err := os.ReadFile("/etc/resolv.conf")
			if err != nil || !bytes.Contains(config, []byte("nameserver 127.0.0.3")) {
				return errors.New("host DNS not installed")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.3:53")
		}}
		if err := tstest.WaitFor(5*time.Second, func() error {
			attempt, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			_, err := resolver.LookupIP(attempt, "ip4", "blocked.example.")
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				return nil
			}
			return fmt.Errorf("primary filtering: %v", err)
		}); err != nil {
			t.Fatal(err)
		}
	}
	first := launch()
	ready(first)
	if queries.Load() == 0 {
		t.Fatal("filtering fixture was not queried")
	}
	path, err := hostRecoveryPath()
	if err != nil {
		t.Fatal(err)
	}
	bs, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var journal hostRecoveryJournal
	if err := json.Unmarshal(bs, &journal); err != nil {
		t.Fatal(err)
	}
	ledger := &hostRecovery{path: path, journal: journal}
	stop(first, syscall.SIGKILL)
	// Model systemd's failure cleanup hook before automatic restart. Passing
	// exact state arguments must not turn an unexpected crash into DNS release.
	for _, experimental := range []bool{true, false} {
		hookArgs := append(slices.Clone(common), "--cleanup")
		if experimental {
			hookArgs = append(hookArgs, "--experimental-multi-profile")
		}
		hook := exec.CommandContext(ctx, binary, hookArgs...)
		hook.Env = append(os.Environ(), "SERVICE_RESULT=signal", "EXIT_CODE=killed")
		if output, err := hook.CombinedOutput(); err != nil {
			t.Fatalf("failure hook experimental=%v: %v %s", experimental, err, output)
		}
		if raw, err := os.ReadFile("/etc/resolv.conf"); err != nil || !bytes.Contains(raw, []byte("nameserver 127.0.0.3")) {
			t.Fatal("failure hook released DNS capture", experimental, err)
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatal("failure hook discarded journal", err)
		}
		if routes, err := netlink.RouteGet(net.ParseIP("100.64.0.1")); err == nil && len(routes) > 0 {
			t.Fatal("failure hook removed guards", routes)
		}
	}
	// A normal startup must refuse the reservation before stock cleanup can
	// destroy its provenance. Unknown state paths cannot clean it either.
	args := append(slices.Clone(common), "--encrypt-state=false")
	refused, err := exec.CommandContext(ctx, binary, args...).CombinedOutput()
	if err == nil || !strings.Contains(string(refused), "multi-profile state remains") {
		t.Fatalf("normal startup did not refuse leftover state: %v %s", err, refused)
	}
	wrong := append([]string{"--experimental-multi-profile", "--cleanup", "--state=" + state + "-other", "--statedir=" + dir}, "--no-logs-no-support")
	refused, err = exec.CommandContext(ctx, binary, wrong...).CombinedOutput()
	if err == nil || !strings.Contains(string(refused), "another state path") {
		t.Fatalf("incompatible cleanup not refused: %v %s", err, refused)
	}
	// Observe the whole guarded restart, not only its final resolver state.
	// No application question may see the pre-VPN resolver in between stubs.
	watchDone, watched := make(chan struct{}), make(chan struct{})
	var samples, reopened atomic.Int32
	go func() {
		defer close(watched)
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-watchDone:
				return
			case <-ticker.C:
				if raw, err := os.ReadFile("/etc/resolv.conf"); err == nil {
					samples.Add(1)
					if bytes.Equal(raw, before) {
						reopened.Add(1)
					}
				}
			}
		}
	}()
	stopWatching := sync.OnceFunc(func() { close(watchDone); <-watched })
	defer stopWatching()
	second := launch()
	ready(second)
	stopWatching()
	if samples.Load() == 0 || reopened.Load() != 0 {
		t.Fatalf("guarded restart exposed pre-VPN DNS: %d of %d observations", reopened.Load(), samples.Load())
	}
	stop(second, syscall.SIGTERM)
	assertReplySysctls(t, original)
	restored, err := os.ReadFile("/etc/resolv.conf")
	if err != nil || !bytes.Equal(before, restored) {
		t.Fatalf("original DNS not restored: %q, %v", restored, err)
	}
	assertNoHostRecoveryResources(t, ledger)
	for _, experimental := range []bool{true, false} {
		c := launch()
		ready(c)
		stop(c, syscall.SIGKILL)
		args := append(slices.Clone(common), "--cleanup")
		if experimental {
			args = append(args, "--experimental-multi-profile")
		}
		output, err := exec.CommandContext(ctx, binary, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("cleanup experimental=%v: %v %s", experimental, err, output)
		}
		assertReplySysctls(t, original)
		restored, err := os.ReadFile("/etc/resolv.conf")
		if err != nil || !bytes.Equal(before, restored) {
			t.Fatal("cleanup did not restore DNS", err)
		}
		assertNoHostRecoveryResources(t, ledger)
	}
}

// A manual stop must remain recoverable when the first cleanup attempt cannot
// inspect the firewall. systemd reports exit-code (or timeout), so its
// failure hook needs the durable stop intent rather than SERVICE_RESULT alone.
func TestHostNetworkOrderlyStopCleanupRetry(t *testing.T) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" {
		t.Skip("isolated wrapper required")
	}
	binary := os.Getenv("HOST_TEST_DAEMON")
	if binary == "" {
		t.Skip("real tagged daemon required for SIGTERM")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	homeURL, home := startControl(t)
	var queries atomic.Int32
	upstream := networkDNSFixture(t, &queries, netip.MustParseAddr("192.0.2.42"))
	home.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true, Resolvers: []*dnstype.Resolver{{Addr: upstream}}})
	workURL, _ := startControl(t)
	primary, _, _, _, _, state := savedNetworkFixture(t, ctx, homeURL, workURL)
	dir := primary.Dir
	if err := primary.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		t.Fatal(err)
	}
	original := replySysctlValues(t)
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	common := []string{"--state=" + state, "--statedir=" + dir, "--socket=" + socket, "--tun=tsstop0", "--port=0", "--encrypt-state=false", "--no-logs-no-support"}
	// A child-only command shim faults cleanup without adding a production
	// fault knob or relying on the backend-specific xtables lock behavior.
	commands := t.TempDir()
	failFile := filepath.Join(commands, "fail-cleanup")
	shell := os.Getenv("HOST_TEST_SHELL")
	if !filepath.IsAbs(shell) {
		t.Fatal("isolation wrapper did not supply its resolved shell")
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }
	for _, name := range []string{"iptables", "ip6tables", "iptables-restore", "ip6tables-restore"} {
		real, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		script := fmt.Sprintf("#!%s\nif [ -e %s ]; then echo injected-cleanup-failure >&2; exit 1; fi\nexec %s \"$@\"\n", shell, quote(failFile), quote(real))
		if err := os.WriteFile(filepath.Join(commands, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	var output bytes.Buffer
	command := exec.CommandContext(ctx, binary, append(slices.Clone(common), "--experimental-multi-profile")...)
	command.Env = append(os.Environ(), "PATH="+commands+":"+os.Getenv("PATH"))
	command.Stdout, command.Stderr = &output, &output
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	defer func() { command.Process.Kill() }()
	client := &local.Client{Socket: socket, UseSocketOnly: true}
	if err := tstest.WaitFor(15*time.Second, func() error {
		status, err := client.Status(ctx)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile("/etc/resolv.conf")
		if err != nil {
			return err
		}
		if status.BackendState != "Running" || !bytes.Contains(raw, []byte("127.0.0.3")) {
			return errors.New("host DNS not installed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(failFile, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := command.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cleanup unexpectedly succeeded despite injected failure")
		}
	case <-time.After(25 * time.Second):
		t.Fatal("stop was not bounded")
	}
	if !strings.Contains(output.String(), "host recovery cleanup") {
		t.Fatal("expected cleanup failure", output.String())
	}
	path, err := hostRecoveryPath()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("failed cleanup lost journal", err)
	}
	var journal hostRecoveryJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		t.Fatal(err)
	}
	if !journal.StopRequested {
		t.Fatal("SIGTERM did not durably record stop intent")
	}
	hook := exec.CommandContext(ctx, binary, append(slices.Clone(common), "--cleanup")...)
	hook.Env = append(os.Environ(), "SERVICE_RESULT=exit-code", "EXIT_CODE=exited")
	if raw, err := hook.CombinedOutput(); err != nil {
		t.Fatalf("deliberate-stop failure hook: %v %s", err, raw)
	}
	assertReplySysctls(t, original)
	raw, err = os.ReadFile("/etc/resolv.conf")
	if err != nil || !bytes.Equal(before, raw) {
		t.Fatal("stop retry did not restore DNS", err, string(raw))
	}
	assertNoHostRecoveryResources(t, &hostRecovery{path: path, journal: journal})
}
