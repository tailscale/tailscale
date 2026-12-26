// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main // import "tailscale.com/cmd/tailscaled"

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"tailscale.com/envknob"
	"tailscale.com/health"
	"tailscale.com/ipn"
	"tailscale.com/net/netmon"
	"tailscale.com/tsd"
	"tailscale.com/tstest"
	"tailscale.com/tstest/deptest"
	"tailscale.com/types/logger"
	"tailscale.com/types/logid"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/must"
	"tailscale.com/wgengine/router"
)

func TestNothing(t *testing.T) {
	// This test does nothing on purpose, so we can run
	// GODEBUG=memprofilerate=1 go test -v -run=Nothing -memprofile=prof.mem
	// without any errors about no matching tests.
}

func TestCleanUpHostState(t *testing.T) {
	tests := []struct {
		name     string
		tunname  string
		synology bool
		inUse    bool // what router.InterfaceInUse reports
		cleanUp  bool // --cleanup
		want     []string
		wantErr  bool
		wantLog  string
	}{
		{name: "netstack-start", tunname: "userspace-networking"},
		{name: "netstack-cleanup", tunname: "userspace-networking", cleanUp: true},
		{name: "netstack-synology", tunname: "userspace-networking", synology: true,
			want: []string{"dns:userspace-networking", "router:userspace-networking"}},
		{name: "tun-free-start", tunname: "tailscale0",
			want: []string{"dns:tailscale0", "router:tailscale0"}},
		{name: "tun-free-cleanup", tunname: "tailscale0", cleanUp: true,
			want: []string{"dns:tailscale0", "router:tailscale0"}},
		{name: "tun-in-use-start", tunname: "tailscale0", inUse: true, wantErr: true},
		{name: "tun-in-use-cleanup", tunname: "tailscale0", inUse: true, cleanUp: true,
			wantLog: "tailscale0 is in use by another process; skipping DNS and router cleanup"},
		// May end up with a TUN, and is never reported in use.
		{name: "fallback-list", tunname: "tailscale0,userspace-networking",
			want: []string{"dns:tailscale0,userspace-networking", "router:tailscale0,userspace-networking"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tstest.Replace(t, &netstackUsesOSDNS, func() bool { return tt.synology })
			tstest.Replace(t, &tunReleaseWait, 0)
			t.Cleanup(router.HookInterfaceInUse.SetForTest(func(string) bool { return tt.inUse }))
			var cleaned []string
			tstest.Replace(t, &dnsCleanUp, func(_ logger.Logf, _ *netmon.Monitor, _ *eventbus.Bus, _ *health.Tracker, name string) {
				cleaned = append(cleaned, "dns:"+name)
			})
			tstest.Replace(t, &routerCleanUp, func(_ logger.Logf, _ *netmon.Monitor, name string) {
				cleaned = append(cleaned, "router:"+name)
			})
			var logs []string
			logf := func(format string, a ...any) { logs = append(logs, fmt.Sprintf(format, a...)) }

			err := cleanUpHostState(logf, nil, tsd.NewSystem(), tt.tunname, tt.cleanUp)

			if (err != nil) != tt.wantErr {
				t.Errorf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if !slices.Equal(cleaned, tt.want) {
				t.Errorf("cleaned up %q, want %q", cleaned, tt.want)
			}
			if tt.wantLog != "" && !slices.Contains(logs, tt.wantLog) {
				t.Errorf("logs %q do not contain %q", logs, tt.wantLog)
			}
		})
	}
}

func TestDeps(t *testing.T) {
	deptest.DepChecker{
		GOOS:   "darwin",
		GOARCH: "arm64",
		BadDeps: map[string]string{
			"testing":                        "do not use testing package in production code",
			"gvisor.dev/gvisor/pkg/hostarch": "will crash on non-4K page sizes; see https://github.com/tailscale/tailscale/issues/8658",
			"net/http/httptest":              "do not use httptest in production code",
			"net/http/internal/testcert":     "do not use httptest in production code",
		},
	}.Check(t)

	deptest.DepChecker{
		GOOS:   "linux",
		GOARCH: "arm64",
		BadDeps: map[string]string{
			"testing":                                        "do not use testing package in production code",
			"gvisor.dev/gvisor/pkg/hostarch":                 "will crash on non-4K page sizes; see https://github.com/tailscale/tailscale/issues/8658",
			"google.golang.org/protobuf/proto":               "unexpected",
			"github.com/prometheus/client_golang/prometheus": "use tailscale.com/metrics in tailscaled",
		},
	}.Check(t)
}

func TestStateStoreError(t *testing.T) {
	logID, err := logid.NewPrivateID()
	if err != nil {
		t.Fatal(err)
	}
	// Don't upload any logs from tests.
	envknob.SetNoLogsNoSupport()

	args.statedir = t.TempDir()
	args.tunname = "userspace-networking"

	t.Run("new-state", func(t *testing.T) {
		sys := tsd.NewSystem()
		sys.NetMon.Set(must.Get(netmon.New(sys.Bus.Get(), t.Logf)))
		lb, err := getLocalBackend(t.Context(), t.Logf, logID.Public(), sys)
		if err != nil {
			t.Fatal(err)
		}
		defer lb.Shutdown()
		if lb.HealthTracker().IsUnhealthy(ipn.StateStoreHealth) {
			t.Errorf("StateStoreHealth is unhealthy on fresh LocalBackend:\n%s", strings.Join(lb.HealthTracker().Strings(), "\n"))
		}
	})
	t.Run("corrupt-state", func(t *testing.T) {
		sys := tsd.NewSystem()
		sys.NetMon.Set(must.Get(netmon.New(sys.Bus.Get(), t.Logf)))
		// Populate the state file with something that will fail to parse to
		// trigger an error from store.New.
		if err := os.WriteFile(statePathOrDefault(), []byte("bad json"), 0644); err != nil {
			t.Fatal(err)
		}
		lb, err := getLocalBackend(t.Context(), t.Logf, logID.Public(), sys)
		if err != nil {
			t.Fatal(err)
		}
		defer lb.Shutdown()
		if !lb.HealthTracker().IsUnhealthy(ipn.StateStoreHealth) {
			t.Errorf("StateStoreHealth is healthy when state file is corrupt")
		}
	})
}

func TestIsPortableStore(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{
			name: "kube_store",
			path: "kube:my-secret",
			want: true,
		},
		{
			name: "aws_arn_store",
			path: "arn:aws:ssm:us-east-1:123456789012:parameter/tailscale/state",
			want: true,
		},
		{
			name: "tpm_store",
			path: "tpmseal:/var/lib/tailscale/tailscaled.state",
			want: false,
		},
		{
			name: "local_file_store",
			path: "/var/lib/tailscale/tailscaled.state",
			want: false,
		},
		{
			name: "empty_path",
			path: "",
			want: false,
		},
		{
			name: "mem_store",
			path: "mem:",
			want: true,
		},
		{
			name: "windows_file_store",
			path: `C:\ProgramData\Tailscale\server-state.conf`,
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isPortableStore(tt.path)
			if got != tt.want {
				t.Errorf("isPortableStore(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}
