// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package integration

//go:generate go run gen_deps.go

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/miekg/dns"
	"go4.org/mem"
	"tailscale.com/client/local"
	"tailscale.com/cmd/testwrapper/flakytest"
	"tailscale.com/envknob"
	"tailscale.com/feature"
	_ "tailscale.com/feature/clientupdate"
	"tailscale.com/health"
	"tailscale.com/hostinfo"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/tsaddr"
	"tailscale.com/net/tstun"
	"tailscale.com/net/udprelay/status"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tsconst"
	"tailscale.com/tstest"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
	"tailscale.com/types/opt"
	"tailscale.com/util/must"
	"tailscale.com/util/set"
	"tailscale.com/util/syspolicy/pkey"
)

func TestMain(m *testing.M) {
	// Have to disable UPnP which hits the network, otherwise it fails due to HTTP proxy.
	os.Setenv("TS_DISABLE_UPNP", "true")
	flag.Parse()
	if *runWindowsServiceTests && runtime.GOOS == "windows" {
		// On Windows the service is a singleton, so its tests run serially.
		// envknob.Setenv refreshes the TS_SERIAL_TESTS that tstest.Parallel reads.
		envknob.Setenv("TS_SERIAL_TESTS", "true")
	}
	v := m.Run()
	if v != 0 {
		os.Exit(v)
	}
	if err := MainError.Load(); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
		os.Exit(1)
	}
	os.Exit(0)
}

// fetchNetMapForTest fetches the current netmap from tailscaled via the
// "current-netmap" debug action. The debug action's payload shape is
// intentionally not part of any stable API; tests use it to inspect
// internal state.
func fetchNetMapForTest(ctx context.Context, lc *local.Client) (*netmap.NetworkMap, error) {
	return local.GetDebugResultJSON[*netmap.NetworkMap](ctx, lc, "current-netmap")
}

// Tests that tailscaled starts up in TUN mode, and also without data races:
// https://github.com/tailscale/tailscale/issues/7894
func TestTUNMode(t *testing.T) {
	tstest.RequireRoot(t)
	tstest.Parallel(t)
	env := NewTestEnv(t)
	n1 := NewTestNode(t, env, TUNMode(true))
	d1 := n1.StartDaemon()

	n1.AwaitResponding()
	n1.MustUp()

	t.Logf("Got IP: %v", n1.AwaitIP4())
	n1.AwaitRunning()

	d1.MustCleanShutdown(t)
}

func TestOneNodeUpNoAuth(t *testing.T) {
	tstest.Parallel(t)
	env := NewTestEnv(t)
	n1 := NewTestNode(t, env)

	d1 := n1.StartDaemon()
	n1.AwaitResponding()
	n1.MustUp()

	t.Logf("Got IP: %v", n1.AwaitIP4())
	n1.AwaitRunning()

	d1.MustCleanShutdown(t)

	t.Logf("number of HTTP logcatcher requests: %v", env.LogCatcher.numRequests())
}

// TestMachineKeySet tests that tailscaled sends a MachineKeySet with all
// known key types in its RegisterRequest and that the keys persist across
// restarts.
func TestMachineKeySet(t *testing.T) {
	tstest.Parallel(t)
	env := NewTestEnv(t, ConfigureControl(func(control *testcontrol.Server) {
		control.StrictRegisterMachineKeySet = true
	}))
	n1 := NewTestNode(t, env)

	d1 := n1.StartDaemon()
	n1.AwaitResponding()
	n1.MustUp()
	n1.AwaitRunning()

	nodes := env.Control.AllNodes()
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d nodes", len(nodes))
	}
	mk := nodes[0].Machine
	ks1 := env.Control.MachineKeySet(mk)
	for _, typ := range []key.Type{key.TypeP521, key.TypeMLKEM1024, key.TypeMLDSA44, key.TypeMLDSA65} {
		if ks1[typ] == "" {
			t.Errorf("MachineKeySet missing %q; got %v", typ, slices.Collect(maps.Keys(ks1)))
		}
	}
	d1.MustCleanShutdown(t)

	// Restart. tailscaled sends a RegisterRequest at startup, and
	// StrictRegisterMachineKeySet makes the server panic if its key set
	// differs from the first one.
	d2 := n1.StartDaemon()
	n1.AwaitResponding()
	n1.AwaitRunning()
	if ks2 := env.Control.MachineKeySet(mk); !maps.Equal(ks1, ks2) {
		t.Errorf("MachineKeySet changed across restart")
	}
	d2.MustCleanShutdown(t)

	if got, want := env.Control.NumRegisterRequests(), 2; got != want {
		t.Errorf("got %d RegisterRequests; want %d", got, want)
	}
}

// TestMachineKeySetUpgrade tests upgrading from a version of tailscaled that
// didn't know about machine key sets: an existing state file with a machine
// key and node key but no machine key set. The new version must generate and
// send a key set without changing the machine key or node key, and without
// needing to log in again.
func TestMachineKeySetUpgrade(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test edits the state file directly")
	}
	tstest.Parallel(t)
	env := NewTestEnv(t)
	n1 := NewTestNode(t, env)

	d1 := n1.StartDaemon()
	n1.AwaitResponding()
	n1.MustUp()
	n1.AwaitRunning()
	d1.MustCleanShutdown(t)

	nodes := env.Control.AllNodes()
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d nodes", len(nodes))
	}
	mk, nk := nodes[0].Machine, nodes[0].Key
	ks1 := env.Control.MachineKeySet(mk)

	// Remove the machine key set from the state file, making it look like
	// one written by an older version.
	stateKeys := func() map[string]json.RawMessage {
		t.Helper()
		b, err := os.ReadFile(n1.stateFile)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := stateKeys()
	if _, ok := m[string(ipn.MachineKeySetStateKey)]; !ok {
		t.Fatalf("state file has no %q key", ipn.MachineKeySetStateKey)
	}
	if _, ok := m[string(ipn.MachineKeyStateKey)]; !ok {
		t.Fatalf("state file has no %q key", ipn.MachineKeyStateKey)
	}
	delete(m, string(ipn.MachineKeySetStateKey))
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(n1.stateFile, b, 0600); err != nil {
		t.Fatal(err)
	}

	// Start the "upgraded" tailscaled. It must come back up without
	// logging in again.
	d2 := n1.StartDaemon()
	n1.AwaitResponding()
	n1.AwaitRunning()
	d2.MustCleanShutdown(t)

	nodes = env.Control.AllNodes()
	if len(nodes) != 1 {
		t.Fatalf("after upgrade: expected 1 node, got %d nodes", len(nodes))
	}
	if nodes[0].Machine != mk {
		t.Errorf("machine key changed on upgrade")
	}
	if nodes[0].Key != nk {
		t.Errorf("node key changed on upgrade")
	}
	ks2 := env.Control.MachineKeySet(mk)
	for _, typ := range []key.Type{key.TypeP521, key.TypeMLKEM1024, key.TypeMLDSA44, key.TypeMLDSA65} {
		if ks2[typ] == "" {
			t.Errorf("after upgrade: MachineKeySet missing %q; got %v", typ, slices.Collect(maps.Keys(ks2)))
		} else if ks2[typ] == ks1[typ] {
			t.Errorf("after upgrade: %q key not regenerated", typ)
		}
	}
	if _, ok := stateKeys()[string(ipn.MachineKeySetStateKey)]; !ok {
		t.Errorf("after upgrade: state file has no %q key", ipn.MachineKeySetStateKey)
	}

	// Restart once more. The newly generated set must have been persisted.
	d3 := n1.StartDaemon()
	n1.AwaitResponding()
	n1.AwaitRunning()
	d3.MustCleanShutdown(t)
	if ks3 := env.Control.MachineKeySet(mk); !maps.Equal(ks2, ks3) {
		t.Errorf("MachineKeySet changed on restart after upgrade")
	}

	if got, want := env.Control.NumRegisterRequests(), 3; got != want {
		t.Errorf("got %d RegisterRequests; want %d", got, want)
	}
}

func TestOneNodeExpiredKey(t *testing.T) {
	tstest.Parallel(t)
	env := NewTestEnv(t)
	n1 := NewTestNode(t, env)

	d1 := n1.StartDaemon()
	n1.AwaitResponding()
	n1.MustUp()
	n1.AwaitRunning()

	nodes := env.Control.AllNodes()
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d nodes", len(nodes))
	}

	nodeKey := nodes[0].Key
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := env.Control.AwaitNodeInMapRequest(ctx, nodeKey); err != nil {
		t.Fatal(err)
	}
	cancel()

	env.Control.SetExpireAllNodes(true)
	n1.AwaitNeedsLogin()
	ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
	if err := env.Control.AwaitNodeInMapRequest(ctx, nodeKey); err != nil {
		t.Fatal(err)
	}
	cancel()

	env.Control.SetExpireAllNodes(false)
	n1.AwaitRunning()

	d1.MustCleanShutdown(t)
}

func TestControlKnobs(t *testing.T) {
	tstest.Parallel(t)
	env := NewTestEnv(t)
	n1 := NewTestNode(t, env)

	d1 := n1.StartDaemon()
	defer d1.MustCleanShutdown(t)
	n1.AwaitResponding()
	n1.MustUp()

	t.Logf("Got IP: %v", n1.AwaitIP4())
	n1.AwaitRunning()

	cmd := n1.Tailscale("debug", "control-knobs")
	cmd.Stdout = nil // in case --verbose-tailscale was set
	cmd.Stderr = nil // in case --verbose-tailscale was set
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("control-knobs output:\n%s", out)
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	if got, want := m["DisableUPnP"], true; got != want {
		t.Errorf("control-knobs DisableUPnP = %v; want %v", got, want)
	}
}

func TestExpectedFeaturesLinked(t *testing.T) {
	tstest.Parallel(t)
	env := NewTestEnv(t)
	n1 := NewTestNode(t, env)

	d1 := n1.StartDaemon()
	n1.AwaitResponding()
	lc := n1.LocalClient()
	got, err := lc.QueryOptionalFeatures(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Features["portmapper"] {
		t.Errorf("optional feature portmapper unexpectedly not found: got %v", got.Features)
	}

	d1.MustCleanShutdown(t)

	t.Logf("number of HTTP logcatcher requests: %v", env.LogCatcher.numRequests())
}

func TestCollectPanic(t *testing.T) {
	tstest.Parallel(t)
	env := NewTestEnv(t)
	// Use userspace mode, not the Windows service: the service's crash
	// detector reads its uploaded logs, which include the replayed panic.
	n := NewTestNode(t, env, TUNMode(false))

	// Wait for the binary to be executable, working around a
	// mysterious ETXTBSY on GitHub Actions.
	// See https://github.com/tailscale/tailscale/issues/15868.
	if err := n.awaitTailscaledRunnable(); err != nil {
		t.Fatal(err)
	}

	// Panic once at startup, after logtail has been set up to capture
	// stderr to its on-disk buffer.
	cmd := exec.Command(env.daemon, "--statedir="+n.dir, "--tun=userspace-networking")
	cmd.Env = append(os.Environ(),
		"TS_PLEASE_PANIC=1",
		"TS_LOG_TARGET="+n.env.LogCatcherServer.URL,
		"TS_LOGS_DIR="+n.dir,
	)
	got, _ := cmd.CombinedOutput() // we expect it to fail, ignore err
	t.Logf("initial run: %s", got)

	// Now start it normally. On start, it uploads the previous run's logs,
	// including the panic, to the logcatcher.
	d := n.StartDaemon()
	// Wait for tailscaled to finish starting and install its signal handler
	// before MustCleanShutdown sends SIGINT.
	n.AwaitResponding()
	defer d.MustCleanShutdown(t)
	if err := tstest.WaitFor(20*time.Second, func() error {
		const sub = `panic`
		if !n.env.LogCatcher.logsContains(mem.S(sub)) {
			return fmt.Errorf("log catcher didn't see %#q; got %s", sub, n.env.LogCatcher.logsString())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestCleanupDoesNotUploadLogs verifies that "tailscaled --cleanup" doesn't
// start logtail. Service managers such as systemd run it without the main
// daemon's flags, so it can't honor --no-logs-no-support.
// See tailscale/tailscale#22836.
func TestCleanupDoesNotUploadLogs(t *testing.T) {
	tstest.Parallel(t)
	env := NewTestEnv(t)
	// This node never runs as a daemon, so it doesn't need a TUN slot.
	n := NewTestNode(t, env, TUNMode(false))
	if err := n.awaitTailscaledRunnable(); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(env.daemon, "--cleanup", "--statedir="+n.dir, "--tun=userspace-networking")
	cmd.Env = append(os.Environ(), n.daemonEnv(runtime.GOOS)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cleanup failed: %v: %q", err, out)
	}
	if got := env.LogCatcher.numRequests(); got != 0 {
		t.Errorf("logcatcher got %d requests from --cleanup; want 0; logs: %s", got, env.LogCatcher.logsString())
	}
	if ents, err := os.ReadDir(n.dir); err != nil {
		t.Fatal(err)
	} else {
		for _, de := range ents {
			if strings.HasPrefix(de.Name(), "tailscaled.log") {
				t.Errorf("--cleanup created log file %q", de.Name())
			}
		}
	}
}

// TestLogLineHooks checks that a node's log line hooks see its output, even as the Windows service.
func TestLogLineHooks(t *testing.T) {
	tstest.Parallel(t)
	env := NewTestEnv(t)
	n1 := NewTestNode(t, env)
	started := make(chan bool, 1)
	n1.addLogLineHook(func(line []byte) {
		if mem.Contains(mem.B(line), mem.S("Program starting: ")) {
			select {
			case started <- true:
			default:
			}
		}
	})

	d1 := n1.StartDaemon()
	n1.AwaitResponding()
	select {
	case <-started:
	case <-time.After(20 * time.Second):
		t.Fatal("log line hooks never saw tailscaled's startup line")
	}

	d1.MustCleanShutdown(t)
}

func TestControlTimeLogLine(t *testing.T) {
	tstest.Parallel(t)
	env := NewTestEnv(t)
	env.LogCatcher.StoreRawJSON()
	n := NewTestNode(t, env)

	n.StartDaemon()
	n.AwaitResponding()
	n.MustUp()
	n.AwaitRunning()

	if err := tstest.WaitFor(20*time.Second, func() error {
		const sub = `"controltime":"2024-01-01T00:00:00.000000001Z"`
		if !n.env.LogCatcher.logsContains(mem.S(sub)) {
			return fmt.Errorf("log catcher didn't see %#q; got %s", sub, n.env.LogCatcher.logsString())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestClientMetricsUploaded tests that the client metrics of the process
// running the backend are uploaded with the logs. On Windows, that process
// is a subprocess of the service, which is the one uploading the logs.
func TestClientMetricsUploaded(t *testing.T) {
	tstest.Parallel(t)
	env := NewTestEnv(t)
	env.LogCatcher.StoreRawJSON()
	n := NewTestNode(t, env)

	n.StartDaemon()
	n.AwaitResponding()
	n.MustUp()
	n.AwaitRunning()

	// The log lines are uploaded as JSON objects, some of which have
	// the changed metrics encoded in the "metrics" member.
	metricRx := regexp.MustCompile(`"metrics":"[^"]*controlclient_map_requests`)

	// Metrics are only uploaded along with log lines, at most every 15 seconds
	// in each of the processes involved, so keep logging until they show up.
	body := must.Get(json.Marshal(struct{ Lines []string }{[]string{"waiting for metrics"}}))
	if err := tstest.WaitFor(90*time.Second, func() error {
		req := must.Get(http.NewRequestWithContext(t.Context(), "POST", "http://local-tailscaled.sock/localapi/v0/debug-log", bytes.NewReader(body)))
		res, err := n.LocalClient().DoLocalRequest(req)
		if err != nil {
			return err
		}
		res.Body.Close()
		if res.StatusCode != http.StatusNoContent {
			return fmt.Errorf("debug-log: %v", res.Status)
		}
		if !metricRx.MatchString(n.env.LogCatcher.logsString()) {
			return errors.New("log catcher didn't see the controlclient_map_requests metric")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// test Issue 2321: Start with UpdatePrefs should save prefs to disk
func TestStateSavedOnStart(t *testing.T) {
	tstest.Parallel(t)
	env := NewTestEnv(t)
	n1 := NewTestNode(t, env)

	d1 := n1.StartDaemon()
	n1.AwaitResponding()
	n1.MustUp()

	t.Logf("Got IP: %v", n1.AwaitIP4())
	n1.AwaitRunning()

	p1 := n1.diskPrefs()
	t.Logf("Prefs1: %v", p1.Pretty())

	// Bring it down, to prevent an EditPrefs call in the
	// subsequent "up", as we want to test the bug when
	// cmd/tailscale implements "up" via LocalBackend.Start.
	n1.MustDown()

	// And change the hostname to something:
	if err := n1.Tailscale("up", "--login-server="+n1.env.ControlURL(), "--hostname=foo").Run(); err != nil {
		t.Fatalf("up: %v", err)
	}

	p2 := n1.diskPrefs()
	if pretty := p1.Pretty(); pretty == p2.Pretty() {
		t.Errorf("Prefs didn't change on disk after 'up', still: %s", pretty)
	}
	if p2.Hostname != "foo" {
		t.Errorf("Prefs.Hostname = %q; want foo", p2.Hostname)
	}

	d1.MustCleanShutdown(t)
}

// This handler receives auth URLs, and logs into control.
//
// It counts how many URLs it sees, and will fail the test if it
// sees multiple login URLs.
func completeLogin(t *testing.T, control *testcontrol.Server, counter *atomic.Int32) func(string) error {
	return func(urlStr string) error {
		t.Logf("saw auth URL %q", urlStr)
		if control.CompleteAuth(urlStr) {
			if counter.Add(1) > 1 {
				err := errors.New("completed multiple auth URLs")
				t.Error(err)
				return err
			}
			t.Logf("completed login to %s", urlStr)
			return nil
		} else {
			err := fmt.Errorf("failed to complete initial login to %q", urlStr)
			t.Fatal(err)
			return err
		}
	}
}

// This handler receives device approval URLs, and approves the device.
//
// It counts how many URLs it sees, and will fail the test if it
// sees multiple device approval URLs, or if you try to approve a device
// with the wrong control server.
func completeDeviceApproval(t *testing.T, node *TestNode, counter *atomic.Int32) func(string) error {
	return func(urlStr string) error {
		control := node.env.Control
		nodeKey := node.MustStatus().Self.PublicKey
		t.Logf("saw device approval URL %q", urlStr)
		if control.CompleteDeviceApproval(node.env.ControlURL(), urlStr, &nodeKey) {
			if counter.Add(1) > 1 {
				err := errors.New("completed multiple device approval URLs")
				t.Error(err)
				return err
			}
			t.Log("completed device approval")
			return nil
		} else {
			err := errors.New("failed to complete device approval")
			t.Fatal(err)
			return err
		}
	}
}

func TestOneNodeUpAuth(t *testing.T) {
	type step struct {
		args []string
		//
		// Do we expect to log in again with a new /auth/ URL?
		wantAuthURL bool
		//
		// Do we expect to need a device approval URL?
		wantDeviceApprovalURL bool
	}

	for _, tt := range []struct {
		name string
		args []string
		//
		// What auth key should we use for control?
		authKey string
		//
		// Do we require device approval in the tailnet?
		requireDeviceApproval bool
		//
		// What CLI commands should we run in this test?
		steps []step
	}{
		{
			name: "up",
			steps: []step{
				{args: []string{"up"}, wantAuthURL: true},
			},
		},
		{
			name: "up-with-machine-auth",
			steps: []step{
				{args: []string{"up"}, wantAuthURL: true, wantDeviceApprovalURL: true},
			},
			requireDeviceApproval: true,
		},
		{
			name: "up-with-force-reauth",
			steps: []step{
				{args: []string{"up", "--force-reauth"}, wantAuthURL: true},
			},
		},
		{
			name:    "up-with-auth-key",
			authKey: "opensesame",
			steps: []step{
				{args: []string{"up", "--auth-key=opensesame"}},
			},
		},
		{
			name:    "up-with-auth-key-with-machine-auth",
			authKey: "opensesame",
			steps: []step{
				{
					args:                  []string{"up", "--auth-key=opensesame"},
					wantAuthURL:           false,
					wantDeviceApprovalURL: true,
				},
			},
			requireDeviceApproval: true,
		},
		{
			name:    "up-with-force-reauth-and-auth-key",
			authKey: "opensesame",
			steps: []step{
				{args: []string{"up", "--force-reauth", "--auth-key=opensesame"}},
			},
		},
		{
			name: "up-after-login",
			steps: []step{
				{args: []string{"up"}, wantAuthURL: true},
				{args: []string{"up"}, wantAuthURL: false},
			},
		},
		{
			name: "up-after-login-with-machine-approval",
			steps: []step{
				{args: []string{"up"}, wantAuthURL: true, wantDeviceApprovalURL: true},
				{args: []string{"up"}, wantAuthURL: false, wantDeviceApprovalURL: false},
			},
			requireDeviceApproval: true,
		},
		{
			name: "up-with-force-reauth-after-login",
			steps: []step{
				{args: []string{"up"}, wantAuthURL: true},
				{args: []string{"up", "--force-reauth"}, wantAuthURL: true},
			},
		},
		{
			name: "up-with-force-reauth-after-login-with-machine-approval",
			steps: []step{
				{args: []string{"up"}, wantAuthURL: true, wantDeviceApprovalURL: true},
				{args: []string{"up", "--force-reauth"}, wantAuthURL: true, wantDeviceApprovalURL: false},
			},
			requireDeviceApproval: true,
		},
		{
			name:    "up-with-auth-key-after-login",
			authKey: "opensesame",
			steps: []step{
				{args: []string{"up", "--auth-key=opensesame"}},
				{args: []string{"up", "--auth-key=opensesame"}},
			},
		},
		{
			name:    "up-with-force-reauth-and-auth-key-after-login",
			authKey: "opensesame",
			steps: []step{
				{args: []string{"up", "--auth-key=opensesame"}},
				{args: []string{"up", "--force-reauth", "--auth-key=opensesame"}},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tstest.Parallel(t)

			env := NewTestEnv(t, ConfigureControl(
				func(control *testcontrol.Server) {
					if tt.authKey != "" {
						control.RequireAuthKey = tt.authKey
					} else {
						control.RequireAuth = true
					}

					if tt.requireDeviceApproval {
						control.RequireMachineAuth = true
					}

					control.AllNodesSameUser = true
				},
			))

			n1 := NewTestNode(t, env)
			d1 := n1.StartDaemon()
			defer d1.MustCleanShutdown(t)

			for i, step := range tt.steps {
				t.Logf("Running step %d", i)
				cmdArgs := append(step.args, "--login-server="+env.ControlURL())

				t.Logf("Running command: %s", strings.Join(cmdArgs, " "))

				var authURLCount atomic.Int32
				var deviceApprovalURLCount atomic.Int32

				handler := &authURLParserWriter{t: t,
					authURLFn:           completeLogin(t, env.Control, &authURLCount),
					deviceApprovalURLFn: completeDeviceApproval(t, n1, &deviceApprovalURLCount),
				}

				cmd := n1.Tailscale(cmdArgs...)
				cmd.Stdout = handler
				cmd.Stdout = handler
				cmd.Stderr = cmd.Stdout
				if err := cmd.Run(); err != nil {
					t.Fatalf("up: %v", err)
				}

				n1.AwaitRunning()

				var wantAuthURLCount int32
				if step.wantAuthURL {
					wantAuthURLCount = 1
				}
				if n := authURLCount.Load(); n != wantAuthURLCount {
					t.Errorf("Auth URLs completed = %d; want %d", n, wantAuthURLCount)
				}

				var wantDeviceApprovalURLCount int32
				if step.wantDeviceApprovalURL {
					wantDeviceApprovalURLCount = 1
				}
				if n := deviceApprovalURLCount.Load(); n != wantDeviceApprovalURLCount {
					t.Errorf("Device approval URLs completed = %d; want %d", n, wantDeviceApprovalURLCount)
				}
			}
		})
	}
}

func TestOneNodeUpAuthKeyPolicy(t *testing.T) {
	tstest.Parallel(t)
	const authKey = "opensesame"
	env := NewTestEnv(t, ConfigureControl(func(control *testcontrol.Server) {
		control.RequireAuthKey = authKey
	}))
	n1 := NewTestNode(t, env)
	n1.syspolicy = map[pkey.Key]any{pkey.AuthKey: authKey}

	d1 := n1.StartDaemon()
	n1.AwaitResponding()
	n1.MustUp()

	t.Logf("Got IP: %v", n1.AwaitIP4())
	n1.AwaitRunning()

	d1.MustCleanShutdown(t)
}

// TestRetagStaleMapRequestRace reproduces tailscale/tailscale#20365: a node
// tagged tag:tag1, where tag:tag1 owns tag:tag2, is retagged with "tailscale
// up --advertise-tags=tag:tag2". This should always succeed, but sometimes
// the machine is logged out instead.
//
// The cause is a race: "tailscale up" makes LocalBackend.Start shut down the
// old control client asynchronously while the new one starts, so a lite map
// update carrying the old Hostinfo.RequestTags can still be in flight when
// the new client's requests retag the node. If control processes the stale
// update after the tag transition, it looks like a request to change the
// node's tags from tag:tag2 back to tag:tag1. That fails the tag ownership
// check (tag:tag2 doesn't own tag:tag1), and control expires the node's key
// to force reauthentication, logging the machine out.
//
// The test recreates that interleaving deterministically: it triggers a lite
// map update carrying the old tags (any routine hostinfo change does that),
// holds it at the server, retags the node, and only then lets the held
// update be processed.
func TestRetagStaleMapRequestRace(t *testing.T) {
	tstest.Parallel(t)

	var (
		holdStale    atomic.Bool
		staleHeld    = make(chan struct{}, 1)
		staleRelease = make(chan struct{})
		staleDone    = make(chan struct{}, 1)
	)
	env := NewTestEnv(t, ConfigureControl(func(control *testcontrol.Server) {
		control.TagOwners = map[string][]string{
			"tag:tag1": nil,
			"tag:tag2": {"tag:tag1"},
		}
		control.HoldMapRequest = func(req *tailcfg.MapRequest) (done func()) {
			if req.Stream || req.Hostinfo == nil || !holdStale.Load() {
				return nil
			}
			if !slices.Equal(req.Hostinfo.RequestTags, []string{"tag:tag1"}) {
				return nil
			}
			select {
			case staleHeld <- struct{}{}:
			default:
			}
			<-staleRelease
			return func() {
				select {
				case staleDone <- struct{}{}:
				default:
				}
			}
		}
	}))

	n1 := NewTestNode(t, env)
	d1 := n1.StartDaemon()
	defer d1.MustCleanShutdown(t)
	n1.AwaitResponding()
	n1.MustUp("--advertise-tags=tag:tag1")
	n1.AwaitRunning()

	nodes := env.Control.AllNodes()
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(nodes))
	}
	origKey := nodes[0].Key
	if got, want := nodes[0].Tags, []string{"tag:tag1"}; !slices.Equal(got, want) {
		t.Fatalf("node tags = %v; want %v", got, want)
	}

	// Make the current control client send a lite map update carrying the
	// old RequestTags, as any routine hostinfo change does. Control holds
	// it (per HoldMapRequest above) so that it's still outstanding when
	// the node is retagged below. Shutting down that control client
	// cancels the request but can't unsend it; control still has it.
	holdStale.Store(true)
	if out, err := n1.Tailscale("set", "--hostname=retag-race-test").CombinedOutput(); err != nil {
		t.Fatalf("tailscale set: %v, %s", err, out)
	}
	select {
	case <-staleHeld:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the stale map update to reach control")
	}

	// Retag the node while the stale update is still outstanding. This
	// doesn't block on the held update: the new control client's requests
	// are processed while it is held.
	n1.MustUp("--advertise-tags=tag:tag2")
	if err := tstest.WaitFor(10*time.Second, func() error {
		n := env.Control.Node(origKey)
		if n == nil {
			return fmt.Errorf("node %v not found in control", origKey.ShortString())
		}
		if !slices.Equal(n.Tags, []string{"tag:tag2"}) {
			return fmt.Errorf("node tags = %v; want [tag:tag2]", n.Tags)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Let control process the stale update, now that the retag has been
	// committed, and wait for it to finish.
	close(staleRelease)
	select {
	case <-staleDone:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for control to process the stale map update")
	}

	// The retag should stick, and the machine should stay logged in with
	// the same node key. With the bug present, control instead expires the
	// node key when it processes the stale update.
	n := env.Control.Node(origKey)
	if n == nil {
		t.Fatalf("node %v disappeared from control", origKey.ShortString())
	}
	if !n.KeyExpiry.IsZero() {
		t.Fatalf("control expired the node key after processing a stale map update; the machine was logged out (issue 20365)")
	}
	if got, want := n.Tags, []string{"tag:tag2"}; !slices.Equal(got, want) {
		t.Fatalf("node tags = %v; want %v", got, want)
	}
	st := n1.MustStatus()
	if st.BackendState != "Running" {
		t.Errorf("BackendState = %q; want Running", st.BackendState)
	}
	if st.Self.PublicKey != origKey {
		t.Errorf("node key changed from %v to %v; the machine was logged out and re-registered", origKey.ShortString(), st.Self.PublicKey.ShortString())
	}
}

// Returns true if the error returned by [exec.Run] fails with a non-zero
// exit code, false otherwise.
func isNonZeroExitCode(err error) bool {
	if err == nil {
		return false
	}

	exitError, ok := err.(*exec.ExitError)
	if !ok {
		return false
	}

	return exitError.ExitCode() != 0
}

// If we interrupt `tailscale up` and then run it again, we should only
// print a single auth URL.
func TestOneNodeUpInterruptedAuth(t *testing.T) {
	tstest.Parallel(t)

	env := NewTestEnv(t, ConfigureControl(
		func(control *testcontrol.Server) {
			control.RequireAuth = true
			control.AllNodesSameUser = true
		},
	))

	n := NewTestNode(t, env)
	d := n.StartDaemon()
	defer d.MustCleanShutdown(t)

	cmdArgs := []string{"up", "--login-server=" + env.ControlURL()}

	// The first time we run the command, we wait for an auth URL to be
	// printed, and then we cancel the command -- equivalent to ^C.
	//
	// At this point, we've connected to control to get an auth URL,
	// and printed it in the CLI, but not clicked it.
	t.Logf("Running command for the first time: %s", strings.Join(cmdArgs, " "))
	cmd1 := n.Tailscale(cmdArgs...)

	// This handler watches for auth URLs in stdout, then cancels the
	// running `tailscale up` CLI command.
	cmd1.Stdout = &authURLParserWriter{t: t, authURLFn: func(urlStr string) error {
		t.Logf("saw auth URL %q", urlStr)
		cmd1.Process.Kill()
		return nil
	}}
	cmd1.Stderr = cmd1.Stdout

	if err := cmd1.Run(); !isNonZeroExitCode(err) {
		t.Fatalf("Command did not fail with non-zero exit code: %q", err)
	}

	// Because we didn't click the auth URL, we should still be in NeedsLogin.
	n.AwaitBackendState("NeedsLogin")

	// The second time we run the command, we click the first auth URL we see
	// and check that we log in correctly.
	//
	// In #17361, there was a bug where we'd print two auth URLs, and you could
	// click either auth URL and log in to control, but logging in through the
	// first URL would leave `tailscale up` hanging.
	//
	// Using `authURLHandler` ensures we only print the new, correct auth URL.
	//
	// If we print both URLs, it will throw an error because it only expects
	// to log in with one auth URL.
	//
	// If we only print the stale auth URL, the test will timeout because
	// `tailscale up` will never return.
	t.Logf("Running command for the second time: %s", strings.Join(cmdArgs, " "))

	var authURLCount atomic.Int32

	cmd2 := n.Tailscale(cmdArgs...)
	cmd2.Stdout = &authURLParserWriter{
		t: t, authURLFn: completeLogin(t, env.Control, &authURLCount),
	}
	cmd2.Stderr = cmd2.Stdout

	if err := cmd2.Run(); err != nil {
		t.Fatalf("up: %v", err)
	}

	if urls := authURLCount.Load(); urls != 1 {
		t.Errorf("Auth URLs completed = %d; want %d", urls, 1)
	}

	n.AwaitRunning()
}

// TestBareUpPreservesPrefsAfterKeyExpiry verifies that running bare "tailscale up"
// with no flags preserves existing preferences (such as --accept-routes and a
// non-default --login-server) both while running and when re-authenticating
// after key expiry in NeedsLogin state.
func TestBareUpPreservesPrefsAfterKeyExpiry(t *testing.T) {
	tstest.Parallel(t)

	env := NewTestEnv(t, ConfigureControl(
		func(control *testcontrol.Server) {
			control.RequireAuth = true
			control.AllNodesSameUser = true
		},
	))

	n := NewTestNode(t, env)
	d := n.StartDaemon()
	defer d.MustCleanShutdown(t)
	n.AwaitResponding()

	// Log in initially with non-default settings.
	var authURLCount atomic.Int32
	cmd1 := n.Tailscale("up", "--login-server="+env.ControlURL(), "--accept-routes")
	cmd1.Stdout = &authURLParserWriter{
		t: t, authURLFn: completeLogin(t, env.Control, &authURLCount),
	}
	cmd1.Stderr = cmd1.Stdout
	if err := cmd1.Run(); err != nil {
		t.Fatalf("initial up: %v", err)
	}
	n.AwaitRunning()

	// Running bare "tailscale up" while already running should succeed and keep settings.
	if out, err := n.TailscaleForOutput("up").CombinedOutput(); err != nil {
		t.Fatalf("bare up while running: %v\n%s", err, out)
	}

	// Running bare "tailscale up" after "tailscale down" should bring it back up
	// without changing settings.
	n.MustDown()
	if out, err := n.TailscaleForOutput("up").CombinedOutput(); err != nil {
		t.Fatalf("bare up after down: %v\n%s", err, out)
	}
	n.AwaitRunning()

	// Expire the node's key so it transitions to NeedsLogin.
	nodes := env.Control.AllNodes()
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(nodes))
	}
	expired := nodes[0].Clone()
	expired.KeyExpiry = time.Now().Add(-time.Minute)
	env.Control.UpdateNode(expired)
	n.AwaitNeedsLogin()

	// Running bare "tailscale up" should re-authenticate without erroring about
	// non-default flags and without resetting RouteAll or ControlURL.
	var reauthURLCount atomic.Int32
	cmd2 := n.Tailscale("up")
	cmd2.Stdout = &authURLParserWriter{
		t: t, authURLFn: completeLogin(t, env.Control, &reauthURLCount),
	}
	cmd2.Stderr = cmd2.Stdout
	if err := cmd2.Run(); err != nil {
		t.Fatalf("bare up after key expiry: %v", err)
	}
	if urls := reauthURLCount.Load(); urls != 1 {
		t.Errorf("reauth URLs completed = %d; want 1", urls)
	}
	n.AwaitRunning()

	prefs, err := n.LocalClient().GetPrefs(t.Context())
	if err != nil {
		t.Fatalf("GetPrefs: %v", err)
	}
	if !prefs.RouteAll {
		t.Errorf("RouteAll = false after bare up; want true")
	}
	if prefs.ControlURL != env.ControlURL() {
		t.Errorf("ControlURL = %q after bare up; want %q", prefs.ControlURL, env.ControlURL())
	}
}

// If we interrupt `tailscale up` and login successfully, but don't
// complete the device approval, we should see the device approval URL
// when we run `tailscale up` a second time.
func TestOneNodeUpInterruptedDeviceApproval(t *testing.T) {
	tstest.Parallel(t)

	env := NewTestEnv(t, ConfigureControl(
		func(control *testcontrol.Server) {
			control.RequireAuth = true
			control.RequireMachineAuth = true
			control.AllNodesSameUser = true
		},
	))

	n := NewTestNode(t, env)
	d := n.StartDaemon()
	defer d.MustCleanShutdown(t)

	// The first time we run the command, we:
	//
	//    * set a custom login URL
	//    * wait for an auth URL to be printed
	//    * click it to complete the login process
	//    * wait for a device approval URL to be printed
	//    * cancel the command, equivalent to ^C
	//
	// At this point, we've logged in to control, but our node isn't
	// approved to connect to the tailnet.
	cmd1Args := []string{"up", "--login-server=" + env.ControlURL()}
	t.Logf("Running command: %s", strings.Join(cmd1Args, " "))
	cmd1 := n.Tailscale(cmd1Args...)

	handler1 := &authURLParserWriter{t: t,
		authURLFn: completeLogin(t, env.Control, &atomic.Int32{}),
		deviceApprovalURLFn: func(urlStr string) error {
			t.Logf("saw device approval URL %q", urlStr)
			cmd1.Process.Kill()
			return nil
		},
	}
	cmd1.Stdout = handler1
	cmd1.Stderr = cmd1.Stdout

	if err := cmd1.Run(); !isNonZeroExitCode(err) {
		t.Fatalf("Command did not fail with non-zero exit code: %q", err)
	}

	// Because we logged in but we didn't complete the device approval, we
	// should be in state NeedsMachineAuth.
	n.AwaitBackendState("NeedsMachineAuth")

	// The second time we run the command, we expect not to get an auth URL
	// and go straight to the device approval URL. We don't need to pass the
	// login server, because `tailscale up` should remember our control URL.
	cmd2Args := []string{"up"}
	t.Logf("Running command: %s", strings.Join(cmd2Args, " "))

	var deviceApprovalURLCount atomic.Int32

	cmd2 := n.Tailscale(cmd2Args...)
	cmd2.Stdout = &authURLParserWriter{t: t,
		authURLFn: func(urlStr string) error {
			t.Fatalf("got unexpected auth URL: %q", urlStr)
			cmd2.Process.Kill()
			return nil
		},
		deviceApprovalURLFn: completeDeviceApproval(t, n, &deviceApprovalURLCount),
	}
	cmd2.Stderr = cmd2.Stdout

	if err := cmd2.Run(); err != nil {
		t.Fatalf("up: %v", err)
	}

	wantDeviceApprovalURLCount := int32(1)
	if n := deviceApprovalURLCount.Load(); n != wantDeviceApprovalURLCount {
		t.Errorf("Device approval URLs completed = %d; want %d", n, wantDeviceApprovalURLCount)
	}

	n.AwaitRunning()
}

func TestConfigFileAuthKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Windows service gets no --config, and outside it a CLI command swaps the config's profile for the user's own; see #20871")
	}
	t.Parallel()
	const authKey = "opensesame"
	env := NewTestEnv(t, ConfigureControl(func(control *testcontrol.Server) {
		control.RequireAuthKey = authKey
	}))

	n1 := NewTestNode(t, env)
	n1.configFile = filepath.Join(n1.dir, "config.json")
	authKeyFile := filepath.Join(n1.dir, "my-auth-key")
	must.Do(os.WriteFile(authKeyFile, fmt.Appendf(nil, "%s\n", authKey), 0666))
	must.Do(os.WriteFile(n1.configFile, must.Get(json.Marshal(ipn.ConfigVAlpha{
		Version:   "alpha0",
		AuthKey:   new("file:" + authKeyFile),
		ServerURL: new(n1.env.ControlServer.URL),
	})), 0644))
	d1 := n1.StartDaemon()

	n1.AwaitListening()
	t.Logf("Got IP: %v", n1.AwaitIP4())
	n1.AwaitRunning()

	d1.MustCleanShutdown(t)
}

func TestTwoNodes(t *testing.T) {
	tstest.Parallel(t)
	env := NewTestEnv(t)

	// Create two nodes:
	n1 := NewTestNode(t, env)
	n1SocksAddrCh := n1.socks5AddrChan()
	d1 := n1.StartDaemon()

	n2 := NewTestNode(t, env)
	n2SocksAddrCh := n2.socks5AddrChan()
	d2 := n2.StartDaemon()

	// Drop some logs to disk on test failure.
	//
	// TODO(bradfitz): make all nodes for all tests do this? give each node a
	// unique integer within the test? But for now only do this test because
	// this is what we often saw flaking.
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		n1.mu.Lock()
		n2.mu.Lock()
		defer n1.mu.Unlock()
		defer n2.mu.Unlock()

		rxNoDates := regexp.MustCompile(`(?m)^\d{4}.\d{2}.\d{2}.\d{2}:\d{2}:\d{2}`)
		cleanLog := func(n *TestNode) []byte {
			b := n.tailscaledParser.allBuf.Bytes()
			b = rxNoDates.ReplaceAll(b, nil)
			return b
		}

		t.Logf("writing tailscaled logs to n1.log and n2.log")
		os.WriteFile("n1.log", cleanLog(n1), 0666)
		os.WriteFile("n2.log", cleanLog(n2), 0666)
	})

	// The Windows service runs tailscaled without --socks5-server.
	if d1.svc == nil {
		t.Logf("node1 SOCKS5 addr: %v", n1.AwaitSocksAddr(n1SocksAddrCh))
	}
	t.Logf("node2 SOCKS5 addr: %v", n1.AwaitSocksAddr(n2SocksAddrCh))

	n1.AwaitListening()
	t.Logf("n1 is listening")
	n2.AwaitListening()
	t.Logf("n2 is listening")
	n1.MustUp()
	t.Logf("n1 is up")
	n2.MustUp()
	t.Logf("n2 is up")
	n1.AwaitRunning()
	t.Logf("n1 is running")
	n2.AwaitRunning()
	t.Logf("n2 is running")

	if err := tstest.WaitFor(2*time.Second, func() error {
		st := n1.MustStatus()
		if len(st.Peer) == 0 {
			return errors.New("no peers")
		}
		if len(st.Peer) > 1 {
			return fmt.Errorf("got %d peers; want 1", len(st.Peer))
		}
		peer := st.Peer[st.Peers()[0]]
		if peer.ID == st.Self.ID {
			return errors.New("peer is self")
		}

		if len(st.TailscaleIPs) == 0 {
			return errors.New("no Tailscale IPs")
		}

		return nil
	}); err != nil {
		t.Error(err)
	}

	d1.MustCleanShutdown(t)
	d2.MustCleanShutdown(t)
}

// tests two nodes where the first gets a incremental MapResponse (with only
// PeersRemoved set) saying that the second node disappeared.
func TestIncrementalMapUpdatePeersRemoved(t *testing.T) {
	tstest.Parallel(t)
	env := NewTestEnv(t)

	// Create one node:
	n1 := NewTestNode(t, env)
	d1 := n1.StartDaemon()
	n1.AwaitListening()
	n1.MustUp()
	n1.AwaitRunning()

	all := env.Control.AllNodes()
	if len(all) != 1 {
		t.Fatalf("expected 1 node, got %d nodes", len(all))
	}
	tnode1 := all[0]

	n2 := NewTestNode(t, env)
	d2 := n2.StartDaemon()
	n2.AwaitListening()
	n2.MustUp()
	n2.AwaitRunning()

	all = env.Control.AllNodes()
	if len(all) != 2 {
		t.Fatalf("expected 2 node, got %d nodes", len(all))
	}
	var tnode2 *tailcfg.Node
	for _, n := range all {
		if n.ID != tnode1.ID {
			tnode2 = n
			break
		}
	}
	if tnode2 == nil {
		t.Fatalf("failed to find second node ID (two dups?)")
	}

	t.Logf("node1=%v, node2=%v", tnode1.ID, tnode2.ID)

	if err := tstest.WaitFor(2*time.Second, func() error {
		st := n1.MustStatus()
		if len(st.Peer) == 0 {
			return errors.New("no peers")
		}
		if len(st.Peer) > 1 {
			return fmt.Errorf("got %d peers; want 1", len(st.Peer))
		}
		peer := st.Peer[st.Peers()[0]]
		if peer.ID == st.Self.ID {
			return errors.New("peer is self")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	t.Logf("node1 saw node2")

	// Now tell node1 that node2 is removed.
	if !env.Control.AddRawMapResponse(tnode1.Key, &tailcfg.MapResponse{
		PeersRemoved: []tailcfg.NodeID{tnode2.ID},
	}) {
		t.Fatalf("failed to add map response")
	}

	// And see that node1 saw that.
	if err := tstest.WaitFor(2*time.Second, func() error {
		st := n1.MustStatus()
		if len(st.Peer) == 0 {
			return nil
		}
		return fmt.Errorf("got %d peers; want 0", len(st.Peer))
	}); err != nil {
		t.Fatal(err)
	}

	t.Logf("node1 saw node2 disappear")

	d1.MustCleanShutdown(t)
	d2.MustCleanShutdown(t)
}

// TestIncrementalMapUpdatePeerAllowedIPsReachability verifies that an incremental
// peer upsert changing a peer's AllowedIPs reprograms the local WireGuard config.
// This covers VIP additions at runtime, where the VIP route is not reachable
// before the map mutation but is reachable over TSMP afterward.
func TestIncrementalMapUpdatePeerAllowedIPsReachability(t *testing.T) {
	tstest.Parallel(t)
	env := NewTestEnv(t)

	n1 := NewTestNode(t, env)
	d1 := n1.StartDaemon()
	defer d1.MustCleanShutdown(t)
	n1.AwaitListening()
	n1.MustUp()
	n1.AwaitRunning()

	n2 := NewTestNode(t, env)
	d2 := n2.StartDaemon()
	defer d2.MustCleanShutdown(t)
	n2.AwaitListening()
	n2.MustUp()
	n2.AwaitRunning()

	n1Status := n1.MustStatus()
	n2Status := n2.MustStatus()
	tnode1 := env.Control.Node(n1Status.Self.PublicKey)
	if tnode1 == nil {
		t.Fatalf("control has no node for %v", n1Status.Self.PublicKey)
	}
	tnode2 := env.Control.Node(n2Status.Self.PublicKey)
	if tnode2 == nil {
		t.Fatalf("control has no node for %v", n2Status.Self.PublicKey)
	}

	vip := netip.MustParseAddr("100.99.99.99")
	vipPrefix := netip.PrefixFrom(vip, vip.BitLen())

	if err := n1.Tailscale("ping", "--tsmp", "--c=1", "--timeout=5s", n2.AwaitIP4().String()).Run(); err != nil {
		t.Fatalf("initial ping n1 -> n2: %v", err)
	}
	if err := n1.Tailscale("ping", "--tsmp", "--c=1", "--timeout=1s", vip.String()).Run(); err == nil {
		t.Fatalf("ping n1 -> n2 VIP %v before AllowedIPs delta succeeded unexpectedly", vip)
	}

	mr, err := env.Control.MapResponse(&tailcfg.MapRequest{NodeKey: tnode1.Key})
	if err != nil {
		t.Fatalf("MapResponse: %v", err)
	}
	var replacement *tailcfg.Node
	for _, p := range mr.Peers {
		if p.ID == tnode2.ID {
			replacement = p.Clone()
			break
		}
	}
	if replacement == nil {
		t.Fatalf("MapResponse for n1 has no peer n2")
	}

	replacement.AllowedIPs = append(replacement.AllowedIPs, vipPrefix)
	if !env.Control.AddRawMapResponse(tnode1.Key, &tailcfg.MapResponse{
		PeersChanged: []*tailcfg.Node{replacement},
	}) {
		t.Fatalf("failed to add map response")
	}

	if err := tstest.WaitFor(5*time.Second, func() error {
		st := n1.MustStatus()
		p, ok := st.Peer[tnode2.Key]
		if !ok {
			return fmt.Errorf("node 1 doesn't see node 2 as a peer")
		}
		if p.AllowedIPs == nil {
			return fmt.Errorf("node 1 sees node 2 with no AllowedIPs")
		}
		for _, allowedIP := range p.AllowedIPs.All() {
			if allowedIP == vipPrefix {
				return nil
			}
		}
		return fmt.Errorf("node 1 sees node 2 AllowedIPs %v; want %v", p.AllowedIPs, vipPrefix)
	}); err != nil {
		t.Fatal(err)
	}

	if err := n1.Tailscale("ping", "--tsmp", "--c=1", "--timeout=5s", vip.String()).Run(); err != nil {
		t.Fatalf("ping n1 -> n2 VIP %v after AllowedIPs delta: %v", vip, err)
	}
}

func TestNodeAddressIPFields(t *testing.T) {
	flakytest.Mark(t, "https://github.com/tailscale/tailscale/issues/7008")
	tstest.Parallel(t)
	env := NewTestEnv(t)
	n1 := NewTestNode(t, env)
	d1 := n1.StartDaemon()

	n1.AwaitListening()
	n1.MustUp()
	n1.AwaitRunning()

	testNodes := env.Control.AllNodes()

	if len(testNodes) != 1 {
		t.Errorf("Expected %d nodes, got %d", 1, len(testNodes))
	}
	node := testNodes[0]
	if len(node.Addresses) == 0 {
		t.Errorf("Empty Addresses field in node")
	}
	if len(node.AllowedIPs) == 0 {
		t.Errorf("Empty AllowedIPs field in node")
	}

	d1.MustCleanShutdown(t)
}

func TestPeerProtocolStatus(t *testing.T) {
	tstest.Parallel(t)
	tests := []struct {
		name         string
		nodeCap      tailcfg.NodeCapMap
		wantProtocol string
	}{
		{name: "hybrid", wantProtocol: ipnstate.ProtocolWireGuardV1TSPQHybridV1},
		{
			name:         "disabled",
			nodeCap:      tailcfg.NodeCapMap{nodecap.DisableHybridHandshakes: nil},
			wantProtocol: ipnstate.ProtocolWireGuardV1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tstest.Parallel(t)
			env := NewTestEnv(t, ConfigureControl(func(control *testcontrol.Server) {
				if tt.nodeCap != nil {
					control.DefaultNodeCapabilities = &tt.nodeCap
				}
			}))
			nodes := []*TestNode{NewTestNode(t, env), NewTestNode(t, env)}
			for _, n := range nodes {
				n.StartDaemon()
				n.AwaitListening()
				n.MustUp()
				n.AwaitRunning()
			}

			// ensure that a WireGuard session is established
			n1, n2 := nodes[0], nodes[1]
			n2IP := n2.AwaitIP4().String()
			if err := tstest.WaitFor(20*time.Second, func() error {
				return n1.Tailscale("ping", "--tsmp", "-c", "1", "--timeout=5s", n2IP).Run()
			}); err != nil {
				t.Fatalf("ping: %v", err)
			}

			peerIDs := []tailcfg.StableNodeID{n2.MustStatus().Self.ID, n1.MustStatus().Self.ID}
			for i, n := range nodes {
				// Wait for the session on the IPN bus first: tailscaled updates
				// the peer's state asynchronously, and status reads the same state.
				if st := n.AwaitPeerWireGuardEstablished(peerIDs[i]); st.Protocol != tt.wantProtocol {
					t.Errorf("node %d: IPN bus Protocol = %q, want %q", i, st.Protocol, tt.wantProtocol)
				}

				var ps *ipnstate.PeerStatus
				for _, p := range n.MustStatus().Peer {
					if p.ID == peerIDs[i] {
						ps = p
					}
				}
				if ps == nil {
					t.Fatalf("node %d: peer not in status", i)
				}
				if ps.Protocol != tt.wantProtocol {
					t.Errorf("node %d: Protocol = %q, want %q", i, ps.Protocol, tt.wantProtocol)
				}
				if ps.LastProtocol != tt.wantProtocol {
					t.Errorf("node %d: LastProtocol = %q, want %q", i, ps.LastProtocol, tt.wantProtocol)
				}

				for _, verbose := range []bool{false, true} {
					out, err := n.TailscaleForOutput("status", fmt.Sprintf("--verbose=%v", verbose)).CombinedOutput()
					if err != nil {
						t.Fatalf("node %d: status: %v, %s", i, err, out)
					}
					want := verbose && tt.wantProtocol == ipnstate.ProtocolWireGuardV1TSPQHybridV1
					if got := strings.Contains(string(out), "hybrid-pq"); got != want {
						t.Errorf("node %d: status --verbose=%v shows hybrid-pq = %v, want %v:\n%s", i, verbose, got, want, out)
					}
				}
			}
		})
	}
}

func TestAddPingRequest(t *testing.T) {
	tstest.Parallel(t)
	env := NewTestEnv(t)
	n1 := NewTestNode(t, env)
	n1.StartDaemon()

	n1.AwaitListening()
	n1.MustUp()
	n1.AwaitRunning()

	gotPing := make(chan bool, 1)
	waitPing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPing <- true
	}))
	defer waitPing.Close()

	nodes := env.Control.AllNodes()
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d nodes", len(nodes))
	}

	nodeKey := nodes[0].Key

	// Check that we get at least one ping reply after 10 tries.
	for try := 1; try <= 10; try++ {
		t.Logf("ping %v ...", try)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := env.Control.AwaitNodeInMapRequest(ctx, nodeKey); err != nil {
			t.Fatal(err)
		}
		cancel()

		pr := &tailcfg.PingRequest{URL: fmt.Sprintf("%s/ping-%d", waitPing.URL, try), Log: true}
		if !env.Control.AddPingRequest(nodeKey, pr) {
			t.Logf("failed to AddPingRequest")
			continue
		}

		// Wait for PingRequest to come back
		pingTimeout := time.NewTimer(2 * time.Second)
		defer pingTimeout.Stop()
		select {
		case <-gotPing:
			t.Logf("got ping; success")
			return
		case <-pingTimeout.C:
			// Try again.
		}
	}
	t.Error("all ping attempts failed")
}

func TestC2NPingRequest(t *testing.T) {
	tstest.Parallel(t)

	env := NewTestEnv(t)

	n1 := NewTestNode(t, env)
	n1.StartDaemon()

	n1.AwaitListening()
	n1.MustUp()
	n1.AwaitRunning()

	nodes := env.Control.AllNodes()
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d nodes", len(nodes))
	}

	nodeKey := nodes[0].Key

	// Check that we get at least one ping reply after 10 tries.
	for try := 1; try <= 10; try++ {
		t.Logf("ping %v ...", try)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := env.Control.AwaitNodeInMapRequest(ctx, nodeKey); err != nil {
			t.Fatal(err)
		}
		cancel()

		ctx, cancel = context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()

		req, err := http.NewRequestWithContext(ctx, "POST", "/echo", bytes.NewReader([]byte("abc")))
		if err != nil {
			t.Errorf("failed to create request: %v", err)
			continue
		}
		r, err := env.Control.NodeRoundTripper(nodeKey).RoundTrip(req)
		if err != nil {
			t.Errorf("RoundTrip failed: %v", err)
			continue
		}
		if r.StatusCode != 200 {
			t.Errorf("unexpected status code: %d", r.StatusCode)
			continue
		}
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("error reading body: %v", err)
			continue
		}
		if string(b) != "abc" {
			t.Errorf("body = %q; want %q", b, "abc")
			continue
		}
		return
	}
	t.Error("all ping attempts failed")
}

// Issue 2434: when "down" (WantRunning false), tailscaled shouldn't
// be connected to control.
func TestNoControlConnWhenDown(t *testing.T) {
	tstest.Parallel(t)
	env := NewTestEnv(t)
	n1 := NewTestNode(t, env)

	d1 := n1.StartDaemon()
	n1.AwaitResponding()

	// Come up the first time.
	n1.MustUp()
	ip1 := n1.AwaitIP4()
	n1.AwaitRunning()

	// Then bring it down and stop the daemon.
	n1.MustDown()
	d1.MustCleanShutdown(t)

	env.LogCatcher.Reset()
	d2 := n1.StartDaemon()
	n1.AwaitResponding()

	n1.AwaitBackendState("Stopped")

	// The real test: verify our daemon doesn't have an HTTP request open.
	// Stopping the client may take some time to disconnect from testcontrol.
	if err := tstest.WaitFor(time.Second, func() error {
		if n := env.Control.InServeMap(); n != 0 {
			return fmt.Errorf("in serve map = %d; want 0", n)
		}
		return nil
	}); err != nil {
		t.Fatalf("unexpected connections while stopped: %v", err)
	}

	ip2 := n1.AwaitIP4()
	if ip1 != ip2 {
		t.Errorf("IPs different: %q vs %q", ip1, ip2)
	}

	if n := env.Control.InServeMap(); n != 0 {
		t.Fatalf("unexpected connection triggered by tailscale ip: in serve map = %d; want 0", n)
	}

	d2.MustCleanShutdown(t)
}

// TestNodeRemovedHealth tests that once control starts answering map requests
// with a 404, as it does after the node has been deleted, the node-removed
// health warning shows up on the IPN bus.
func TestNodeRemovedHealth(t *testing.T) {
	tstest.Parallel(t)
	var removed atomic.Bool
	env := NewTestEnv(t, ConfigureControl(func(control *testcontrol.Server) {
		control.MaybeRejectRequest = testcontrol.RejectRequestForPath("/machine/map", func() (int, string, string) {
			if removed.Load() {
				return http.StatusNotFound, "", "node not found"
			}
			return 0, "", ""
		})
	}))
	n1 := NewTestNode(t, env)

	d1 := n1.StartDaemon()
	n1.AwaitResponding()
	n1.MustUp()
	n1.AwaitRunning()

	// Restart so that the node starts a new map poll after the removal.
	removed.Store(true)
	d1.MustCleanShutdown(t)
	d2 := n1.StartDaemon()
	n1.AwaitResponding()

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	w, err := n1.LocalClient().WatchIPNBus(ctx, ipn.NotifyInitialHealthState)
	if err != nil {
		t.Fatalf("WatchIPNBus: %v", err)
	}
	defer w.Close()
	for {
		n, err := w.Next()
		if err != nil {
			t.Fatalf("waiting for %q health warning: %v", tsconst.HealthWarnableNodeRemoved, err)
		}
		if n.Health != nil {
			if _, ok := n.Health.Warnings[tsconst.HealthWarnableNodeRemoved]; ok {
				break
			}
		}
	}
	n1.AwaitNeedsLogin()

	d2.MustCleanShutdown(t)
}

// Issue 2137: make sure Windows tailscaled works with the CLI alone,
// without the GUI to kick off a Start.
func TestOneNodeUpWindowsStyle(t *testing.T) {
	tstest.Parallel(t)
	env := NewTestEnv(t)
	n1 := NewTestNode(t, env)
	n1.upFlagGOOS = "windows"

	d1 := n1.StartDaemonAsIPNGOOS("windows")
	n1.AwaitResponding()
	n1.MustUp("--unattended")

	t.Logf("Got IP: %v", n1.AwaitIP4())
	n1.AwaitRunning()

	d1.MustCleanShutdown(t)
}

// TestUnattendedModeOn checks that --unattended keeps a Windows node connected after the CLI exits.
func TestUnattendedModeOn(t *testing.T) {
	env, n1, d1 := startUnattendedModeNode(t)
	n1.MustUp("--unattended=true")

	stayed := regexp.MustCompile(`client disconnected \(.*\): staying on profile `)
	disconnects := regexp.MustCompile(`client disconnected .*`)
	if err := tstest.WaitFor(20*time.Second, func() error {
		logs := env.LogCatcher.logsString()
		if !stayed.MatchString(logs) {
			return fmt.Errorf("want a log line matching %#q, got %q", stayed, disconnects.FindAllString(logs, -1))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n := env.Control.InServeMap(); n == 0 {
		t.Fatalf("no control connection after the CLI exited: in serve map = %d; want 1", n)
	}

	d1.MustCleanShutdown(t)
}

// TestUnattendedModeOff checks that a Windows node with no GUI disconnects once the CLI exits.
func TestUnattendedModeOff(t *testing.T) {
	env, n1, d1 := startUnattendedModeNode(t)
	n1.MustUp("--unattended=false")

	if err := tstest.WaitFor(20*time.Second, func() error {
		if n := env.Control.InServeMap(); n != 0 {
			return fmt.Errorf("in serve map = %d; want 0", n)
		}
		return nil
	}); err != nil {
		t.Fatalf("control connection left open after the CLI exited: %v", err)
	}

	d1.MustCleanShutdown(t)
}

// startUnattendedModeNode starts a node that acts as Windows, so the tests run on every platform.
func startUnattendedModeNode(t *testing.T) (*TestEnv, *TestNode, *Daemon) {
	t.Helper()
	if !*windowsUnattended {
		t.Skip("tests unattended mode with no GUI attached (re-run with --windows-unattended)")
	}
	tstest.Parallel(t)
	env := NewTestEnv(t)
	n1 := NewTestNode(t, env)
	n1.upFlagGOOS = "windows"
	d1 := n1.StartDaemonAsIPNGOOS("windows")
	n1.AwaitResponding()
	return env, n1, d1
}

// TestClientSideJailing tests that when one node is jailed for another, the
// jailed node cannot initiate connections to the other node however the other
// node can initiate connections to the jailed node.
func TestClientSideJailing(t *testing.T) {
	tstest.Parallel(t)
	env := NewTestEnv(t)
	registerNode := func() (*TestNode, key.NodePublic) {
		// The dial being tested only reaches the listener in userspace networking mode.
		n := NewTestNode(t, env, TUNMode(false))
		n.StartDaemon()
		n.AwaitListening()
		n.MustUp()
		n.AwaitRunning()
		k := n.MustStatus().Self.PublicKey
		return n, k
	}
	n1, k1 := registerNode()
	n2, k2 := registerNode()

	ln, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	lc1 := &local.Client{
		Socket:        n1.sockFile,
		UseSocketOnly: true,
	}
	lc2 := &local.Client{
		Socket:        n2.sockFile,
		UseSocketOnly: true,
	}

	ip1 := n1.AwaitIP4()
	ip2 := n2.AwaitIP4()

	tests := []struct {
		name          string
		n1JailedForN2 bool
		n2JailedForN1 bool
	}{
		{
			name:          "not_jailed",
			n1JailedForN2: false,
			n2JailedForN1: false,
		},
		{
			name:          "uni_jailed",
			n1JailedForN2: true,
			n2JailedForN1: false,
		},
		{
			name:          "bi_jailed", // useless config?
			n1JailedForN2: true,
			n2JailedForN1: true,
		},
	}

	dialOnce := func(lc *local.Client, ip netip.Addr, port uint16) error {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		c, err := lc.DialTCP(ctx, ip.String(), port)
		if err != nil {
			return err
		}
		c.Close()
		return nil
	}
	testDial := func(t *testing.T, lc *local.Client, ip netip.Addr, port uint16, shouldFail bool) {
		t.Helper()
		if shouldFail {
			if err := dialOnce(lc, ip, port); err == nil {
				t.Errorf("dial %v succeeded; want failure", ip)
			}
			return
		}
		// Peer paths arrive asynchronously and WireGuard only retries
		// a dropped handshake after 5s, so retry.
		if err := tstest.WaitFor(20*time.Second, func() error {
			return dialOnce(lc, ip, port)
		}); err != nil {
			t.Errorf("dial %v: %v; want success", ip, err)
		}
	}

	b1, err := lc1.WatchIPNBus(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := lc2.WatchIPNBus(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	waitPeerIsJailed := func(t *testing.T, b *local.IPNBusWatcher, lc *local.Client, jailed bool) {
		t.Helper()
		for {
			_, err := b.Next()
			if err != nil {
				t.Fatal(err)
			}
			nm, err := fetchNetMapForTest(context.Background(), lc)
			if err != nil || nm == nil || len(nm.Peers) == 0 {
				continue
			}
			if j := nm.Peers[0].IsJailed(); j == jailed {
				break
			}
		}
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env.Control.SetJailed(k1, k2, tc.n2JailedForN1)
			env.Control.SetJailed(k2, k1, tc.n1JailedForN2)

			// Wait for the jailed status to propagate.
			waitPeerIsJailed(t, b1, lc1, tc.n2JailedForN1)
			waitPeerIsJailed(t, b2, lc2, tc.n1JailedForN2)

			testDial(t, lc1, ip2, port, tc.n1JailedForN2)
			testDial(t, lc2, ip1, port, tc.n2JailedForN1)
		})
	}
}

// TestNATPing creates two nodes, n1 and n2, sets up masquerades for both and
// tries to do bi-directional pings between them.
func TestNATPing(t *testing.T) {
	tstest.Parallel(t)
	for _, v6 := range []bool{false, true} {
		env := NewTestEnv(t)
		registerNode := func() (*TestNode, key.NodePublic) {
			n := NewTestNode(t, env)
			n.StartDaemon()
			n.AwaitListening()
			n.MustUp()
			n.AwaitRunning()
			k := n.MustStatus().Self.PublicKey
			return n, k
		}
		n1, k1 := registerNode()
		n2, k2 := registerNode()

		var n1IP, n2IP netip.Addr
		if v6 {
			n1IP = n1.AwaitIP6()
			n2IP = n2.AwaitIP6()
		} else {
			n1IP = n1.AwaitIP4()
			n2IP = n2.AwaitIP4()
		}

		n1ExternalIP := netip.MustParseAddr("100.64.1.1")
		n2ExternalIP := netip.MustParseAddr("100.64.2.1")
		if v6 {
			n1ExternalIP = netip.MustParseAddr("fd7a:115c:a1e0::1a")
			n2ExternalIP = netip.MustParseAddr("fd7a:115c:a1e0::1b")
		}

		tests := []struct {
			name       string
			pairs      []testcontrol.MasqueradePair
			n1SeesN2IP netip.Addr
			n2SeesN1IP netip.Addr
		}{
			{
				name:       "no_nat",
				n1SeesN2IP: n2IP,
				n2SeesN1IP: n1IP,
			},
			{
				name: "n1_has_external_ip",
				pairs: []testcontrol.MasqueradePair{
					{
						Node:              k1,
						Peer:              k2,
						NodeMasqueradesAs: n1ExternalIP,
					},
				},
				n1SeesN2IP: n2IP,
				n2SeesN1IP: n1ExternalIP,
			},
			{
				name: "n2_has_external_ip",
				pairs: []testcontrol.MasqueradePair{
					{
						Node:              k2,
						Peer:              k1,
						NodeMasqueradesAs: n2ExternalIP,
					},
				},
				n1SeesN2IP: n2ExternalIP,
				n2SeesN1IP: n1IP,
			},
			{
				name: "both_have_external_ips",
				pairs: []testcontrol.MasqueradePair{
					{
						Node:              k1,
						Peer:              k2,
						NodeMasqueradesAs: n1ExternalIP,
					},
					{
						Node:              k2,
						Peer:              k1,
						NodeMasqueradesAs: n2ExternalIP,
					},
				},
				n1SeesN2IP: n2ExternalIP,
				n2SeesN1IP: n1ExternalIP,
			},
		}

		// awaitPeerIP waits for n's status to report the peer with node
		// key peer as having the Tailscale IP want. Masquerade changes
		// reach the nodes asynchronously via their streaming map
		// responses, so the status can't be checked immediately after
		// SetMasqueradeAddresses.
		awaitPeerIP := func(t *testing.T, n *TestNode, peer key.NodePublic, want netip.Addr) {
			t.Helper()
			if err := tstest.WaitFor(20*time.Second, func() error {
				st, err := n.Status()
				if err != nil {
					return err
				}
				ps, ok := st.Peer[peer]
				if !ok {
					return fmt.Errorf("peer %v not in status", peer.ShortString())
				}
				if !slices.Contains(ps.TailscaleIPs, want) {
					return fmt.Errorf("peer %v has IPs %v; want %v", peer.ShortString(), ps.TailscaleIPs, want)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}

		// ping runs "tailscale ping" with the provided arguments from n,
		// retrying on failure. A ping can fail transiently right after a
		// map response changes the peer's addresses, before the engine
		// has been reconfigured with the new netmap.
		ping := func(t *testing.T, n *TestNode, args ...string) {
			t.Helper()
			args = append([]string{"ping"}, args...)
			if err := tstest.WaitFor(30*time.Second, func() error {
				out, err := n.TailscaleForOutput(args...).CombinedOutput()
				if err != nil {
					return fmt.Errorf("tailscale %v: %v; output: %s", args, err, out)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}

		for _, tc := range tests {
			t.Run(fmt.Sprintf("v6=%t/%v", v6, tc.name), func(t *testing.T) {
				env.Control.SetMasqueradeAddresses(tc.pairs)

				awaitPeerIP(t, n1, k2, tc.n1SeesN2IP)
				awaitPeerIP(t, n2, k1, tc.n2SeesN1IP)

				ping(t, n1, tc.n1SeesN2IP.String())
				ping(t, n1, "-peerapi", tc.n1SeesN2IP.String())
				ping(t, n2, tc.n2SeesN1IP.String())
				ping(t, n2, "-peerapi", tc.n2SeesN1IP.String())
			})
		}
	}
}

func TestLogoutRemovesAllPeers(t *testing.T) {
	tstest.Parallel(t)
	env := NewTestEnv(t)
	// Spin up some nodes.
	nodes := make([]*TestNode, 2)
	for i := range nodes {
		nodes[i] = NewTestNode(t, env)
		nodes[i].StartDaemon()
		nodes[i].AwaitResponding()
		nodes[i].MustUp()
		nodes[i].AwaitIP4()
		nodes[i].AwaitRunning()
	}
	expectedPeers := len(nodes) - 1

	// Make every node ping every other node.
	// This makes sure magicsock is fully populated.
	for i := range nodes {
		for j := range nodes {
			if i <= j {
				continue
			}
			if err := tstest.WaitFor(20*time.Second, func() error {
				return nodes[i].Ping(nodes[j])
			}); err != nil {
				t.Fatalf("ping %v -> %v: %v", nodes[i].AwaitIP4(), nodes[j].AwaitIP4(), err)
			}
		}
	}

	// wantNode0PeerCount waits until node[0] status includes exactly want peers.
	wantNode0PeerCount := func(want int) {
		if err := tstest.WaitFor(20*time.Second, func() error {
			s := nodes[0].MustStatus()
			if peers := s.Peers(); len(peers) != want {
				return fmt.Errorf("want %d peer(s) in status, got %v", want, peers)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	wantNode0PeerCount(expectedPeers) // all other nodes are peers
	nodes[0].MustLogOut()
	wantNode0PeerCount(0) // node[0] is logged out, so it should not have any peers

	nodes[0].MustUp() // This will create a new node
	expectedPeers++

	nodes[0].AwaitIP4()
	wantNode0PeerCount(expectedPeers) // all existing peers and the new node
}

func TestAutoUpdateDefaults(t *testing.T)     { testAutoUpdateDefaults(t, false) }
func TestAutoUpdateDefaults_cap(t *testing.T) { testAutoUpdateDefaults(t, true) }

// useCap is whether to use NodeAttrDefaultAutoUpdate (as opposed to the old
// DeprecatedDefaultAutoUpdate top-level MapResponse field).
func testAutoUpdateDefaults(t *testing.T, useCap bool) {
	t.Cleanup(feature.HookCanAutoUpdate.SetForTest(func() bool { return true }))

	env := NewTestEnv(t)

	var (
		modifyMu               sync.Mutex
		modifyFirstMapResponse = func(*tailcfg.MapResponse, *tailcfg.MapRequest) {}
	)
	env.Control.ModifyFirstMapResponse = func(mr *tailcfg.MapResponse, req *tailcfg.MapRequest) {
		modifyMu.Lock()
		defer modifyMu.Unlock()
		modifyFirstMapResponse(mr, req)
	}

	checkDefault := func(n *TestNode, want bool) error {
		enabled, ok := n.diskPrefs().AutoUpdate.Apply.Get()
		if !ok {
			return fmt.Errorf("auto-update for node is unset, should be set as %v", want)
		}
		if enabled != want {
			return fmt.Errorf("auto-update for node is %v, should be set as %v", enabled, want)
		}
		return nil
	}

	setDefaultAutoUpdate := func(send bool) {
		modifyMu.Lock()
		defer modifyMu.Unlock()
		modifyFirstMapResponse = func(mr *tailcfg.MapResponse, req *tailcfg.MapRequest) {
			if mr.Node == nil {
				mr.Node = &tailcfg.Node{}
			}
			if useCap {
				if mr.Node.CapMap == nil {
					mr.Node.CapMap = make(tailcfg.NodeCapMap)
				}
				mr.Node.CapMap[nodecap.DefaultAutoUpdate] = []tailcfg.RawMessage{
					tailcfg.RawMessage(fmt.Sprintf("%t", send)),
				}
			} else {
				mr.DeprecatedDefaultAutoUpdate = opt.NewBool(send)
			}
		}
	}

	tests := []struct {
		desc string
		run  func(t *testing.T, n *TestNode)
	}{
		{
			desc: "tailnet-default-false",
			run: func(t *testing.T, n *TestNode) {

				// First the server sends "false", and client should remember that.
				setDefaultAutoUpdate(false)
				n.MustUp()
				n.AwaitRunning()
				checkDefault(n, false)

				// Now we disconnect and change the server to send "true", which
				// the client should ignore, having previously remembered
				// "false".
				n.MustDown()
				setDefaultAutoUpdate(true) // control sends default "true"
				n.MustUp()
				n.AwaitRunning()
				checkDefault(n, false) // still false

				// But can be changed explicitly by the user.
				if out, err := n.TailscaleForOutput("set", "--auto-update").CombinedOutput(); err != nil {
					t.Fatalf("failed to enable auto-update on node: %v\noutput: %s", err, out)
				}
				checkDefault(n, true)
			},
		},
		{
			desc: "tailnet-default-true",
			run: func(t *testing.T, n *TestNode) {
				// Same as above but starting with default "true".

				// First the server sends "true", and client should remember that.
				setDefaultAutoUpdate(true)
				n.MustUp()
				n.AwaitRunning()
				checkDefault(n, true)

				// Now we disconnect and change the server to send "false", which
				// the client should ignore, having previously remembered
				// "true".
				n.MustDown()
				setDefaultAutoUpdate(false) // control sends default "false"
				n.MustUp()
				n.AwaitRunning()
				checkDefault(n, true) // still true

				// But can be changed explicitly by the user.
				if out, err := n.TailscaleForOutput("set", "--auto-update=false").CombinedOutput(); err != nil {
					t.Fatalf("failed to enable auto-update on node: %v\noutput: %s", err, out)
				}
				checkDefault(n, false)
			},
		},
		{
			desc: "user-sets-first",
			run: func(t *testing.T, n *TestNode) {
				// User sets auto-update first, before receiving defaults.
				if out, err := n.TailscaleForOutput("set", "--auto-update=false").CombinedOutput(); err != nil {
					t.Fatalf("failed to disable auto-update on node: %v\noutput: %s", err, out)
				}

				setDefaultAutoUpdate(true)
				n.MustUp()
				n.AwaitRunning()
				checkDefault(n, false)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			n := NewTestNode(t, env)
			n.allowUpdates = true
			d := n.StartDaemon()
			defer d.MustCleanShutdown(t)
			n.AwaitResponding()
			tt.run(t, n)
		})
	}
}

// TestDNSOverTCPIntervalResolver tests that the quad-100 resolver successfully
// serves TCP queries. It exercises the host's TCP stack, a TUN device, and
// gVisor/netstack.
// https://github.com/tailscale/corp/issues/22511
func TestDNSOverTCPIntervalResolver(t *testing.T) {
	tstest.RequireRoot(t)
	env := NewTestEnv(t)
	n1 := NewTestNode(t, env, TUNMode(true))
	d1 := n1.StartDaemon()

	n1.AwaitResponding()
	n1.MustUp()
	n1.AwaitRunning()

	const dnsSymbolicFQDN = "magicdns.localhost-tailscale-daemon."

	cases := []struct {
		network     string
		serviceAddr netip.Addr
	}{
		{
			"tcp4",
			tsaddr.TailscaleServiceIP(),
		},
		{
			"tcp6",
			tsaddr.TailscaleServiceIPv6(),
		},
	}
	for _, c := range cases {
		err := tstest.WaitFor(time.Second*5, func() error {
			m := new(dns.Msg)
			m.SetQuestion(dnsSymbolicFQDN, dns.TypeA)
			conn, err := net.DialTimeout(c.network, net.JoinHostPort(c.serviceAddr.String(), "53"), time.Second*1)
			if err != nil {
				return err
			}
			defer conn.Close()
			dnsConn := &dns.Conn{
				Conn: conn,
			}
			dnsClient := &dns.Client{}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			resp, _, err := dnsClient.ExchangeWithConnContext(ctx, m, dnsConn)
			if err != nil {
				return err
			}
			if len(resp.Answer) != 1 {
				return fmt.Errorf("unexpected DNS resp: %s", resp)
			}
			var gotAddr net.IP
			answer, ok := resp.Answer[0].(*dns.A)
			if !ok {
				return fmt.Errorf("unexpected answer type: %s", resp.Answer[0])
			}
			gotAddr = answer.A
			if !bytes.Equal(gotAddr, tsaddr.TailscaleServiceIP().AsSlice()) {
				return fmt.Errorf("got (%s) != want (%s)", gotAddr, tsaddr.TailscaleServiceIP())
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	d1.MustCleanShutdown(t)
}

// TestNetstackTCPLoopback tests netstack loopback of a TCP stream, in both
// directions.
func TestNetstackTCPLoopback(t *testing.T) {
	tstest.RequireRoot(t)

	env := NewTestEnv(t)
	loopbackPort := 5201
	env.loopbackPort = &loopbackPort
	loopbackPortStr := strconv.Itoa(loopbackPort)
	n1 := NewTestNode(t, env, TUNMode(true))
	d1 := n1.StartDaemon()

	n1.AwaitResponding()
	n1.MustUp()

	n1.AwaitIP4()
	n1.AwaitRunning()

	cases := []struct {
		lisAddr  string
		network  string
		dialAddr string
	}{
		{
			lisAddr:  net.JoinHostPort("127.0.0.1", loopbackPortStr),
			network:  "tcp4",
			dialAddr: net.JoinHostPort(tsaddr.TailscaleServiceIPString, loopbackPortStr),
		},
		{
			lisAddr:  net.JoinHostPort("::1", loopbackPortStr),
			network:  "tcp6",
			dialAddr: net.JoinHostPort(tsaddr.TailscaleServiceIPv6String, loopbackPortStr),
		},
	}

	writeBufSize := 128 << 10 // 128KiB, exercise GSO if enabled
	writeBufIterations := 100 // allow TCP send window to open up
	wantTotal := writeBufSize * writeBufIterations

	for _, c := range cases {
		lis, err := net.Listen(c.network, c.lisAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer lis.Close()

		writeFn := func(conn net.Conn) error {
			for range writeBufIterations {
				toWrite := make([]byte, writeBufSize)
				var wrote int
				for {
					n, err := conn.Write(toWrite)
					if err != nil {
						return err
					}
					wrote += n
					if wrote == len(toWrite) {
						break
					}
				}
			}
			return nil
		}

		readFn := func(conn net.Conn) error {
			var read int
			for {
				b := make([]byte, writeBufSize)
				n, err := conn.Read(b)
				if err != nil {
					return err
				}
				read += n
				if read == wantTotal {
					return nil
				}
			}
		}

		lisStepCh := make(chan error)
		go func() {
			conn, err := lis.Accept()
			if err != nil {
				lisStepCh <- err
				return
			}
			lisStepCh <- readFn(conn)
			lisStepCh <- writeFn(conn)
		}()

		var conn net.Conn
		err = tstest.WaitFor(time.Second*5, func() error {
			conn, err = net.DialTimeout(c.network, c.dialAddr, time.Second*1)
			if err != nil {
				return err
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		dialerStepCh := make(chan error)
		go func() {
			dialerStepCh <- writeFn(conn)
			dialerStepCh <- readFn(conn)
		}()

		var (
			dialerSteps int
			lisSteps    int
		)
		for {
			select {
			case lisErr := <-lisStepCh:
				if lisErr != nil {
					t.Fatal(err)
				}
				lisSteps++
				if dialerSteps == 2 && lisSteps == 2 {
					return
				}
			case dialerErr := <-dialerStepCh:
				if dialerErr != nil {
					t.Fatal(err)
				}
				dialerSteps++
				if dialerSteps == 2 && lisSteps == 2 {
					return
				}
			}
		}
	}

	d1.MustCleanShutdown(t)
}

// TestNetstackUDPLoopback tests netstack loopback of UDP packets, in both
// directions.
func TestNetstackUDPLoopback(t *testing.T) {
	tstest.RequireRoot(t)

	env := NewTestEnv(t)
	loopbackPort := 5201
	env.loopbackPort = &loopbackPort
	n1 := NewTestNode(t, env, TUNMode(true))
	d1 := n1.StartDaemon()

	n1.AwaitResponding()
	n1.MustUp()

	ip4 := n1.AwaitIP4()
	ip6 := n1.AwaitIP6()
	n1.AwaitRunning()

	cases := []struct {
		pingerLAddr *net.UDPAddr
		pongerLAddr *net.UDPAddr
		network     string
		dialAddr    *net.UDPAddr
	}{
		{
			pingerLAddr: &net.UDPAddr{IP: ip4.AsSlice(), Port: loopbackPort + 1},
			pongerLAddr: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: loopbackPort},
			network:     "udp4",
			dialAddr:    &net.UDPAddr{IP: tsaddr.TailscaleServiceIP().AsSlice(), Port: loopbackPort},
		},
		{
			pingerLAddr: &net.UDPAddr{IP: ip6.AsSlice(), Port: loopbackPort + 1},
			pongerLAddr: &net.UDPAddr{IP: net.ParseIP("::1"), Port: loopbackPort},
			network:     "udp6",
			dialAddr:    &net.UDPAddr{IP: tsaddr.TailscaleServiceIPv6().AsSlice(), Port: loopbackPort},
		},
	}

	writeBufSize := int(tstun.DefaultTUNMTU()) - 40 - 8 // mtu - ipv6 header - udp header
	wantPongs := 100

	for _, c := range cases {
		pongerConn, err := net.ListenUDP(c.network, c.pongerLAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer pongerConn.Close()

		var pingerConn *net.UDPConn
		err = tstest.WaitFor(time.Second*5, func() error {
			pingerConn, err = net.DialUDP(c.network, c.pingerLAddr, c.dialAddr)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		defer pingerConn.Close()

		pingerFn := func(conn *net.UDPConn) error {
			b := make([]byte, writeBufSize)
			n, err := conn.Write(b)
			if err != nil {
				return err
			}
			if n != len(b) {
				return fmt.Errorf("bad write size: %d", n)
			}
			err = conn.SetReadDeadline(time.Now().Add(time.Millisecond * 500))
			if err != nil {
				return err
			}
			n, err = conn.Read(b)
			if err != nil {
				return err
			}
			if n != len(b) {
				return fmt.Errorf("bad read size: %d", n)
			}
			return nil
		}

		pongerFn := func(conn *net.UDPConn) error {
			for {
				b := make([]byte, writeBufSize)
				n, from, err := conn.ReadFromUDP(b)
				if err != nil {
					return err
				}
				if n != len(b) {
					return fmt.Errorf("bad read size: %d", n)
				}
				n, err = conn.WriteToUDP(b, from)
				if err != nil {
					return err
				}
				if n != len(b) {
					return fmt.Errorf("bad write size: %d", n)
				}
			}
		}

		pongerErrCh := make(chan error, 1)
		go func() {
			pongerErrCh <- pongerFn(pongerConn)
		}()

		err = tstest.WaitFor(time.Second*5, func() error {
			err = pingerFn(pingerConn)
			if err != nil {
				return err
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}

		var pongsRX int
		for {
			pingerErrCh := make(chan error)
			go func() {
				pingerErrCh <- pingerFn(pingerConn)
			}()

			select {
			case err := <-pongerErrCh:
				t.Fatal(err)
			case err := <-pingerErrCh:
				if err != nil {
					t.Fatal(err)
				}
			}

			pongsRX++
			if pongsRX == wantPongs {
				break
			}
		}
	}

	d1.MustCleanShutdown(t)
}

func TestEncryptStateMigration(t *testing.T) {
	if !hostinfo.New().TPM.Present() {
		t.Skip("TPM not available")
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("--encrypt-state for tailscaled state not supported on this platform")
	}
	tstest.Parallel(t)
	env := NewTestEnv(t)
	// A userspace node, because runNode reads the state file from the test's own dir.
	n := NewTestNode(t, env, TUNMode(false))

	runNode := func(t *testing.T, wantStateKeys []string) {
		t.Helper()

		// Run the node.
		d := n.StartDaemon()
		n.AwaitResponding()
		n.MustUp()
		n.AwaitRunning()

		// Check the contents of the state file.
		buf, err := os.ReadFile(n.stateFile)
		if err != nil {
			t.Fatalf("reading %q: %v", n.stateFile, err)
		}
		t.Logf("state file content:\n%s", buf)
		var content map[string]any
		if err := json.Unmarshal(buf, &content); err != nil {
			t.Fatalf("parsing %q: %v", n.stateFile, err)
		}
		for _, k := range wantStateKeys {
			if _, ok := content[k]; !ok {
				t.Errorf("state file is missing key %q", k)
			}
		}

		// Stop the node.
		d.MustCleanShutdown(t)
	}

	wantPlaintextStateKeys := []string{"_machinekey", "_current-profile", "_profiles"}
	wantEncryptedStateKeys := []string{"key", "nonce", "data"}
	t.Run("regular-state", func(t *testing.T) {
		n.encryptState = false
		runNode(t, wantPlaintextStateKeys)
	})
	t.Run("migrate-to-encrypted", func(t *testing.T) {
		n.encryptState = true
		runNode(t, wantEncryptedStateKeys)
	})
	t.Run("migrate-to-plaintext", func(t *testing.T) {
		n.encryptState = false
		runNode(t, wantPlaintextStateKeys)
	})
}

// TestPeerRelayPing creates three nodes with one acting as a peer relay.
// The test succeeds when "tailscale ping" flows through the peer
// relay between all 3 nodes, and "tailscale debug peer-relay-sessions" returns
// expected values.
func TestPeerRelayPing(t *testing.T) {
	flakytest.Mark(t, "https://github.com/tailscale/tailscale/issues/17251")
	tstest.Parallel(t)

	env := NewTestEnv(t, ConfigureControl(func(server *testcontrol.Server) {
		server.PeerRelayGrants = true
	}))
	env.neverDirectUDP = true

	// Keep all nodes independent of the host TUN interface and DNS settings.
	n1 := NewTestNode(t, env, TUNMode(false))
	n2 := NewTestNode(t, env, TUNMode(false))
	peerRelay := NewTestNode(t, env, TUNMode(false))

	allNodes := []*TestNode{n1, n2, peerRelay}
	wantPeerRelayServers := make(set.Set[string])
	for _, n := range allNodes {
		n.StartDaemon()
		n.AwaitResponding()
		n.MustUp()
		wantPeerRelayServers.Add(n.AwaitIP4().String())
		n.AwaitRunning()
	}

	if err := peerRelay.Tailscale("set", "--relay-server-port=0").Run(); err != nil {
		t.Fatal(err)
	}
	st, err := peerRelay.LocalClient().DebugPeerRelaySessions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if st.UDPPort == nil || *st.UDPPort == 0 {
		t.Fatalf("relay server not listening: UDPPort=%v", st.UDPPort)
	}
	// Provide a loopback candidate without waiting for address discovery.
	if err := peerRelay.Tailscale("set", fmt.Sprintf("--relay-server-static-endpoints=127.0.0.1:%d", *st.UDPPort)).Run(); err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, len(allNodes))
	for _, a := range allNodes {
		go func() {
			err := tstest.WaitFor(time.Second*5, func() error {
				out, err := a.Tailscale("debug", "peer-relay-servers").CombinedOutput()
				if err != nil {
					return fmt.Errorf("debug peer-relay-servers failed: %v", err)
				}
				servers := make([]string, 0)
				err = json.Unmarshal(out, &servers)
				if err != nil {
					return fmt.Errorf("failed to unmarshal debug peer-relay-servers: %v", err)
				}
				gotPeerRelayServers := make(set.Set[string])
				for _, server := range servers {
					gotPeerRelayServers.Add(server)
				}
				if !gotPeerRelayServers.Equal(wantPeerRelayServers) {
					return fmt.Errorf("got peer relay servers: %v want: %v", gotPeerRelayServers, wantPeerRelayServers)
				}
				return nil
			})
			errCh <- err
		}()
	}
	for range allNodes {
		if err := <-errCh; err != nil {
			t.Error(err)
		}
	}
	if t.Failed() {
		t.FailNow()
	}

	pingPairs := make([][2]*TestNode, 0)
	for _, a := range allNodes {
		for _, z := range allNodes {
			if a == z {
				continue
			}
			pingPairs = append(pingPairs, [2]*TestNode{a, z})
		}
	}
	errCh = make(chan error, len(pingPairs))
	for _, pair := range pingPairs {
		a, z := pair[0], pair[1]
		aID := a.MustStatus().Self.ID
		zSelf := z.MustStatus().Self
		zIP := z.AwaitIP4().String()
		go func() {
			// Allow another discovery round after the 30-second rate limit.
			err := tstest.WaitFor(60*time.Second, func() error {
				out, err := a.Tailscale("ping", "--until-direct=false", "--c=1", "--timeout=1s", zIP).CombinedOutput()
				if err != nil {
					return fmt.Errorf("%v->%v ping: %w\n%s", aID, zSelf.ID, err, out)
				}
				st, err := a.Status()
				if err != nil {
					return fmt.Errorf("%v->%v status: %w", aID, zSelf.ID, err)
				}
				remotePeer, ok := st.Peer[zSelf.PublicKey]
				if !ok {
					return fmt.Errorf("%v->%v remote peer not found", aID, zSelf.ID)
				}
				if len(remotePeer.PeerRelay) == 0 {
					return fmt.Errorf("%v->%v not using peer relay, curAddr=%v relay=%v", aID, zSelf.ID, remotePeer.CurAddr, remotePeer.Relay)
				}
				t.Logf("%v->%v using peer relay addr: %v", aID, zSelf.ID, remotePeer.PeerRelay)
				return nil
			})
			errCh <- err
		}()
	}
	for range pingPairs {
		if err := <-errCh; err != nil {
			t.Error(err)
		}
	}
	if t.Failed() {
		t.FailNow()
	}

	allControlNodes := env.Control.AllNodes()
	wantSessionsForDiscoShorts := make(set.Set[[2]string])
	for i, a := range allControlNodes {
		if i == len(allControlNodes)-1 {
			break
		}
		for _, z := range allControlNodes[i+1:] {
			wantSessionsForDiscoShorts.Add([2]string{a.DiscoKey.ShortString(), z.DiscoKey.ShortString()})
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	debugSessions, err := peerRelay.LocalClient().DebugPeerRelaySessions(ctx)
	cancel()
	if err != nil {
		t.Fatalf("debug peer-relay-sessions failed: %v", err)
	}
	if len(debugSessions.Sessions) != len(wantSessionsForDiscoShorts) {
		t.Errorf("got %d peer relay sessions, want %d", len(debugSessions.Sessions), len(wantSessionsForDiscoShorts))
	}
	for _, session := range debugSessions.Sessions {
		if !wantSessionsForDiscoShorts.Contains([2]string{session.Client1.ShortDisco, session.Client2.ShortDisco}) &&
			!wantSessionsForDiscoShorts.Contains([2]string{session.Client2.ShortDisco, session.Client1.ShortDisco}) {
			t.Errorf("peer relay session for disco keys %s<->%s not found in debug peer-relay-sessions: %+v", session.Client1.ShortDisco, session.Client2.ShortDisco, debugSessions.Sessions)
		}
		for _, client := range []status.ClientInfo{session.Client1, session.Client2} {
			if client.BytesTx == 0 {
				t.Errorf("unexpected 0 bytes TX counter in peer relay session: %+v", session)
			}
			if client.PacketsTx == 0 {
				t.Errorf("unexpected 0 packets TX counter in peer relay session: %+v", session)
			}
			if !client.Endpoint.IsValid() {
				t.Errorf("unexpected endpoint zero value in peer relay session: %+v", session)
			}
			if len(client.ShortDisco) == 0 {
				t.Errorf("unexpected zero len short disco in peer relay session: %+v", session)
			}
		}
	}
}

func TestC2NDebugNetmap(t *testing.T) {
	tstest.Parallel(t)
	env := NewTestEnv(t, ConfigureControl(func(s *testcontrol.Server) {
		s.CollectServices = opt.False
	}))

	var testNodes []*TestNode
	var nodes []*tailcfg.Node
	for i := range 2 {
		n := NewTestNode(t, env)
		d := n.StartDaemon()
		defer d.MustCleanShutdown(t)

		n.AwaitResponding()
		n.MustUp()
		n.AwaitRunning()
		testNodes = append(testNodes, n)

		controlNodes := env.Control.AllNodes()
		if len(controlNodes) != i+1 {
			t.Fatalf("expected %d nodes, got %d nodes", i+1, len(controlNodes))
		}
		for _, cn := range controlNodes {
			if n.MustStatus().Self.PublicKey == cn.Key {
				nodes = append(nodes, cn)
				break
			}
		}
	}

	// getC2NNetmap fetches the current netmap. If a candidate map response is provided,
	// a candidate netmap is also fetched and compared to the current netmap.
	getC2NNetmap := func(node key.NodePublic, cand *tailcfg.MapResponse) *netmap.NetworkMap {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		var req *http.Request
		if cand != nil {
			body := must.Get(json.Marshal(&tailcfg.C2NDebugNetmapRequest{Candidate: cand}))
			req = must.Get(http.NewRequestWithContext(ctx, "POST", "/debug/netmap", bytes.NewReader(body)))
		} else {
			req = must.Get(http.NewRequestWithContext(ctx, "GET", "/debug/netmap", nil))
		}
		httpResp := must.Get(env.Control.NodeRoundTripper(node).RoundTrip(req))
		defer httpResp.Body.Close()

		if httpResp.StatusCode != 200 {
			t.Errorf("unexpected status code: %d", httpResp.StatusCode)
			return nil
		}

		respBody := must.Get(io.ReadAll(httpResp.Body))
		var resp tailcfg.C2NDebugNetmapResponse
		must.Do(json.Unmarshal(respBody, &resp))

		var current netmap.NetworkMap
		must.Do(json.Unmarshal(resp.Current, &current))

		// Check candidate netmap if we sent a map response.
		if cand != nil {
			var candidate netmap.NetworkMap
			must.Do(json.Unmarshal(resp.Candidate, &candidate))
			if diff := cmp.Diff(current.SelfNode, candidate.SelfNode); diff != "" {
				t.Errorf("SelfNode differs (-current +candidate):\n%s", diff)
			}
			if diff := cmp.Diff(current.Peers, candidate.Peers); diff != "" {
				t.Errorf("Peers differ (-current +candidate):\n%s", diff)
			}
		}
		return &current
	}

	for _, n := range nodes {
		mr := must.Get(env.Control.MapResponse(&tailcfg.MapRequest{NodeKey: n.Key}))
		nm := getC2NNetmap(n.Key, mr)

		// Make sure peers do not have "testcap" initially (we'll change this later).
		if len(nm.Peers) != 1 || nm.Peers[0].CapMap().Contains("testcap") {
			t.Fatalf("expected 1 peer without testcap, got: %v", nm.Peers)
		}

		// Make sure nodes think each other are offline initially.
		if nm.Peers[0].Online().Get() {
			t.Fatalf("expected 1 peer to be offline, got: %v", nm.Peers)
		}
	}

	// Send a delta update to n0, setting "testcap" on node 1.
	env.Control.AddRawMapResponse(nodes[0].Key, &tailcfg.MapResponse{
		PeersChangedPatch: []*tailcfg.PeerChange{{
			NodeID: nodes[1].ID, CapMap: tailcfg.NodeCapMap{"testcap": []tailcfg.RawMessage{}},
		}},
	})

	// node 0 should see node 1 with "testcap".
	must.Do(tstest.WaitFor(5*time.Second, func() error {
		st := testNodes[0].MustStatus()
		p, ok := st.Peer[nodes[1].Key]
		if !ok {
			return fmt.Errorf("node 0 (%s) doesn't see node 1 (%s) as peer\n%v", nodes[0].Key, nodes[1].Key, st)
		}
		if _, ok := p.CapMap["testcap"]; !ok {
			return fmt.Errorf("node 0 (%s) sees node 1 (%s) as peer but without testcap\n%v", nodes[0].Key, nodes[1].Key, p)
		}
		return nil
	}))

	// Check that node 0's current netmap has "testcap" for node 1.
	nm := getC2NNetmap(nodes[0].Key, nil)
	if len(nm.Peers) != 1 || !nm.Peers[0].CapMap().Contains("testcap") {
		t.Errorf("current netmap missing testcap: %v", nm.Peers[0].CapMap())
	}

	// Send a delta update to n1, marking node 0 as online.
	env.Control.AddRawMapResponse(nodes[1].Key, &tailcfg.MapResponse{
		PeersChangedPatch: []*tailcfg.PeerChange{{
			NodeID: nodes[0].ID, Online: new(true),
		}},
	})

	// node 1 should see node 0 as online.
	must.Do(tstest.WaitFor(5*time.Second, func() error {
		st := testNodes[1].MustStatus()
		p, ok := st.Peer[nodes[0].Key]
		if !ok || !p.Online {
			return fmt.Errorf("node 0 (%s) doesn't see node 1 (%s) as an online peer\n%v", nodes[0].Key, nodes[1].Key, st)
		}
		return nil
	}))

	// The netmap from node 1 should show node 0 as online.
	nm = getC2NNetmap(nodes[1].Key, nil)
	if len(nm.Peers) != 1 || !nm.Peers[0].Online().Get() {
		t.Errorf("expected peer to be online; got %+v", nm.Peers[0].AsStruct())
	}
}

func TestTailnetLock(t *testing.T) {
	// If you run `tailscale lock log` on a node where Tailnet Lock isn't
	// enabled, you get an error explaining that.
	t.Run("log-when-not-enabled", func(t *testing.T) {
		tstest.Parallel(t)

		env := NewTestEnv(t)
		n1 := NewTestNode(t, env)
		d1 := n1.StartDaemon()
		defer d1.MustCleanShutdown(t)

		n1.MustUp()
		n1.AwaitRunning()

		cmdArgs := []string{"lock", "log"}
		t.Logf("Running command: %s", strings.Join(cmdArgs, " "))

		var outBuf, errBuf bytes.Buffer

		cmd := n1.Tailscale(cmdArgs...)
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf

		if err := cmd.Run(); !isNonZeroExitCode(err) {
			t.Fatalf("command did not fail with non-zero exit code: %q", err)
		}

		if outBuf.String() != "" {
			t.Fatalf("stdout: want '', got %q", outBuf.String())
		}

		wantErr := "Tailnet Lock is not enabled\n"
		if errBuf.String() != wantErr {
			t.Fatalf("stderr: want %q, got %q", wantErr, errBuf.String())
		}
	})

	// If you create a tailnet with two signed nodes and one unsigned,
	// the signed nodes can talk to each other but the unsigned node cannot
	// talk to anybody.
	t.Run("node-connectivity", func(t *testing.T) {
		tstest.Parallel(t)

		env := NewTestEnv(t)
		env.Control.DefaultNodeCapabilities = &tailcfg.NodeCapMap{
			nodecap.TailnetLock: []tailcfg.RawMessage{},
		}

		// Start two nodes which will be our signing nodes.
		signing1 := NewTestNode(t, env)
		signing2 := NewTestNode(t, env)

		nodes := []*TestNode{signing1, signing2}
		for _, n := range nodes {
			d := n.StartDaemon()
			defer d.MustCleanShutdown(t)

			n.MustUp()
			n.AwaitRunning()
		}

		// Initiate Tailnet Lock with the two signing nodes.
		initCmd := signing1.Tailscale("lock", "init",
			"--gen-disablements", "10",
			"--confirm",
			signing1.TLPublicKey(), signing2.TLPublicKey(),
		)
		out, err := initCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("init command failed: %q\noutput=%v", err, string(out))
		}

		// Check that the two signing nodes can ping each other
		if err := signing1.Ping(signing2); err != nil {
			t.Fatalf("ping signing1 -> signing2: %v", err)
		}
		if err := signing2.Ping(signing1); err != nil {
			t.Fatalf("ping signing2 -> signing1: %v", err)
		}

		// Create and start a third node
		node3 := NewTestNode(t, env)
		d3 := node3.StartDaemon()
		defer d3.MustCleanShutdown(t)
		node3.MustUp()
		node3.AwaitRunning()

		if err := signing1.Ping(node3); err == nil {
			t.Fatal("ping signing1 -> node3: expected err, but succeeded")
		}
		if err := node3.Ping(signing1); err == nil {
			t.Fatal("ping node3 -> signing1: expected err, but succeeded")
		}

		// Sign node3, and check the nodes can now talk to each other
		signCmd := signing1.Tailscale("lock", "sign", node3.PublicKey())
		out, err = signCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("sign command failed: %q\noutput = %v", err, string(out))
		}

		if err := signing1.Ping(node3); err != nil {
			t.Fatalf("ping signing1 -> node3: expected success, got err: %v", err)
		}
		if err := node3.Ping(signing1); err != nil {
			t.Fatalf("ping node3 -> signing1: expected success, got err: %v", err)
		}
	})

	// If you run `tailscale lock (add|remove|revoke-keys)` but don't pass any keys,
	// we print a helpful error message.
	//
	// Regression test for tailscale/tailscale#19130
	t.Run("no-keys-is-error", func(t *testing.T) {
		for _, verb := range []string{"add", "remove", "revoke-keys"} {
			t.Run(verb, func(t *testing.T) {
				tstest.Parallel(t)

				env := NewTestEnv(t)
				n1 := NewTestNode(t, env)
				d1 := n1.StartDaemon()
				defer d1.MustCleanShutdown(t)

				n1.MustUp()
				n1.AwaitRunning()

				revokeCmd := n1.Tailscale("lock", verb)
				out, err := revokeCmd.CombinedOutput()
				if err == nil {
					t.Fatal("expected command to fail, but succeeded")
				}
				want := "missing argument"
				got := string(out)
				if !strings.Contains(string(out), want) {
					t.Fatalf("expected output to contain %q, got %q", want, got)
				}
			})
		}
	})
}

func TestNodeWithBadStateFile(t *testing.T) {
	tstest.Parallel(t)
	env := NewTestEnv(t)
	// A userspace node keeps its state in the test's temp dir, where the corrupt file can be seeded.
	n1 := NewTestNode(t, env, TUNMode(false))
	if err := os.WriteFile(n1.stateFile, []byte("bad json"), 0644); err != nil {
		t.Fatal(err)
	}

	d1 := n1.StartDaemon()
	n1.AwaitResponding()

	// Make sure the health message shows up in status output.
	n1.AwaitBackendState("NoState")
	st := n1.MustStatus()
	wantHealth := ipn.StateStoreHealth.Text(health.Args{health.ArgError: ""})
	if !slices.ContainsFunc(st.Health, func(m string) bool { return strings.HasPrefix(m, wantHealth) }) {
		t.Errorf("Status does not contain expected health message %q\ngot health messages: %q", wantHealth, st.Health)
	}

	// Make sure login attempts are rejected.
	cmd := n1.Tailscale("up", "--login-server="+n1.env.ControlURL())
	t.Logf("Running %v ...", cmd)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("up succeeded with output %q", out)
	}
	wantOut := "cannot start backend when state store is unhealthy"
	if !strings.Contains(string(out), wantOut) {
		t.Fatalf("got up output:\n%s\nwant:\n%s", string(out), wantOut)
	}

	d1.MustCleanShutdown(t)
}
