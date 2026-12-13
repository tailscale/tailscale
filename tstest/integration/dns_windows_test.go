// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package integration

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"tailscale.com/atomicfile"
	tsdns "tailscale.com/net/dns"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/dnstype"
	"tailscale.com/util/winutil/gp"
)

const (
	winTCPIPParamsKey = `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`
	winDNSClientGPKey = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`
)

func requireWindowsServiceTests(t *testing.T) {
	t.Helper()
	if !*runWindowsServiceTests {
		t.Skip("Windows DNS integration tests require running as a Windows service (re-run with --run-windows-service-tests)")
	}
}

func windowsHostsPath(t *testing.T) string {
	t.Helper()
	sysDir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatalf("GetSystemDirectory: %v", err)
	}
	return filepath.Join(sysDir, "drivers", "etc", "hosts")
}

func writeWindowsHostsAtomic(hostsPath string, data []byte) error {
	driversDir := filepath.Dir(filepath.Dir(hostsPath))
	tmpFile := filepath.Join(driversDir, "tailscale-test-hosts.tmp")
	return tstest.WaitFor(60*time.Second, func() error {
		defer os.Remove(tmpFile)
		if err := os.WriteFile(tmpFile, data, 0o644); err != nil {
			return err
		}
		return atomicfile.Rename(tmpFile, hostsPath)
	})
}

func backupWindowsHosts(t *testing.T) (path string, orig []byte) {
	t.Helper()
	path = windowsHostsPath(t)
	orig, err := os.ReadFile(path)
	existed := true
	if errors.Is(err, fs.ErrNotExist) {
		existed = false
	} else if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	t.Cleanup(func() {
		if existed {
			if err := writeWindowsHostsAtomic(path, orig); err != nil {
				t.Errorf("restoring %s: %v", path, err)
			}
		} else {
			_ = os.Remove(path)
		}
		tsdns.Flush()
		// Wait for Dnscache to finish reloading the restored hosts file so
		// subsequent tests do not contend with a large hosts file reload.
		// Note: t.Context() is already canceled during t.Cleanup, so use a
		// fresh background context.
		_ = tstest.WaitFor(60*time.Second, func() error {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err := net.DefaultResolver.LookupHost(ctx, "localhost")
			return err
		})
	})
	return path, orig
}

func assertNoTailscaleHostsEntries(t *testing.T, hostsPath string) {
	t.Helper()
	b, err := os.ReadFile(hostsPath)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		t.Fatalf("reading %s: %v", hostsPath, err)
	}
	if bytes.Contains(b, []byte("# TailscaleHostsSectionStart")) || bytes.Contains(b, []byte("# TailscaleHostsSectionEnd")) {
		t.Fatalf("%s still contains legacy Tailscale hosts section markers", hostsPath)
	}
	if bytes.Contains(b, []byte(magicDNSDomain)) {
		t.Fatalf("%s unexpectedly contains MagicDNS domain %q", hostsPath, magicDNSDomain)
	}
}

func readRegStringVal(t *testing.T, subKey, name string) (val string, exists bool) {
	t.Helper()
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, subKey, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return "", false
	}
	if err != nil {
		t.Fatalf("OpenKey(%s): %v", subKey, err)
	}
	defer k.Close()
	v, _, err := k.GetStringValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return "", false
	}
	if err != nil {
		t.Fatalf("GetStringValue(%s\\%s): %v", subKey, name, err)
	}
	return v, true
}

func backupRegStringValue(t *testing.T, subKey, name string) (orig string, existed bool) {
	t.Helper()
	orig, existed = readRegStringVal(t, subKey, name)
	t.Cleanup(func() {
		if existed {
			k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, subKey, registry.SET_VALUE)
			if err != nil {
				t.Errorf("restore CreateKey(%s): %v", subKey, err)
				return
			}
			defer k.Close()
			if err := k.SetStringValue(name, orig); err != nil {
				t.Errorf("restore SetStringValue(%s\\%s): %v", subKey, name, err)
			}
		} else {
			k, err := registry.OpenKey(registry.LOCAL_MACHINE, subKey, registry.SET_VALUE)
			if err == nil {
				_ = k.DeleteValue(name)
				k.Close()
			}
		}
		tsdns.Flush()
	})
	return orig, existed
}

func backupRegDWORDValue(t *testing.T, subKey, name string) {
	t.Helper()
	var orig uint32
	var existed bool
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, subKey, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetIntegerValue(name); err == nil {
			orig = uint32(v)
			existed = true
		}
		k.Close()
	}
	t.Cleanup(func() {
		if existed {
			k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, subKey, registry.SET_VALUE)
			if err != nil {
				t.Errorf("restore CreateKey(%s): %v", subKey, err)
				return
			}
			defer k.Close()
			if err := k.SetDWordValue(name, orig); err != nil {
				t.Errorf("restore SetDWordValue(%s\\%s): %v", subKey, name, err)
			}
		} else {
			k, err := registry.OpenKey(registry.LOCAL_MACHINE, subKey, registry.SET_VALUE)
			if err == nil {
				_ = k.DeleteValue(name)
				k.Close()
			}
		}
		tsdns.Flush()
	})
}

func setRegStringVal(t *testing.T, subKey, name, val string) {
	t.Helper()
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, subKey, registry.SET_VALUE)
	if err != nil {
		t.Fatalf("CreateKey(%s): %v", subKey, err)
	}
	defer k.Close()
	if err := k.SetStringValue(name, val); err != nil {
		t.Fatalf("SetStringValue(%s\\%s): %v", subKey, name, err)
	}
}

func setRegDWORDVal(t *testing.T, subKey, name string, val uint32) {
	t.Helper()
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, subKey, registry.SET_VALUE)
	if err != nil {
		t.Fatalf("CreateKey(%s): %v", subKey, err)
	}
	defer k.Close()
	if err := k.SetDWordValue(name, val); err != nil {
		t.Fatalf("SetDWordValue(%s\\%s): %v", subKey, name, err)
	}
}

func parseCSV(s string) []string {
	var out []string
	for p := range strings.SplitSeq(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, strings.ToLower(p))
		}
	}
	return out
}

// TestWindowsDNSNoHostsAndFastShortNames validates that MagicDNS short names
// and FQDNs resolve cleanly in both Split DNS and Override (globalResolver)
// modes with zero Tailscale entries in etc\hosts, one-time cleanup of any
// legacy hosts section, and fast short-name resolution without the 2.3s NetBT
// timeout race.
func TestWindowsDNSNoHostsAndFastShortNames(t *testing.T) {
	requireWindowsServiceTests(t)

	for _, globalResolver := range []bool{false, true} {
		t.Run(fmt.Sprintf("globalResolver=%v", globalResolver), func(t *testing.T) {
			origSearchList, _ := backupRegStringValue(t, winTCPIPParamsKey, "SearchList")
			hostsPath, origHosts := backupWindowsHosts(t)

			// Seed a legacy Tailscale hosts section to verify startup one-time cleanup.
			legacy := append(slices.Clone(origHosts), []byte("\r\n# TailscaleHostsSectionStart\r\n100.64.0.99 stale.test.ts.net. stale\r\n# TailscaleHostsSectionEnd\r\n")...)
			if err := os.WriteFile(hostsPath, legacy, 0o644); err != nil {
				t.Fatalf("seeding legacy hosts section: %v", err)
			}

			var globalSrv netip.AddrPort
			if globalResolver {
				globalSrv = serveGlobalDNSA(t, map[string]string{
					globalDNSName: globalARecord,
				})
			}

			env := NewTestEnv(t, ConfigureControl(func(control *testcontrol.Server) {
				control.MagicDNSDomain = magicDNSDomain
				dnsCfg := &tailcfg.DNSConfig{
					Proxied: true,
					Domains: []string{magicDNSDomain},
				}
				if globalResolver {
					dnsCfg.Resolvers = []*dnstype.Resolver{{Addr: globalSrv.String()}}
				}
				control.DNSConfig = dnsCfg
			}))

			const peerHostname = "peernode"
			peerIP := startPeer(t, env, "--hostname="+peerHostname).AwaitIP4().String()
			n := startTUNNode(t, env)
			peerFQDN := peerHostname + "." + magicDNSDomain

			// Wait for one-time legacy hosts section cleanup.
			if err := tstest.WaitFor(15*time.Second, func() error {
				b, err := os.ReadFile(hostsPath)
				if err != nil {
					return err
				}
				if bytes.Contains(b, []byte("# TailscaleHostsSectionStart")) {
					return errors.New("legacy Tailscale hosts section still present")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}

			awaitDNSNameResolves(t, peerFQDN, peerIP)
			awaitDNSNameResolves(t, peerHostname, peerIP)
			if globalResolver {
				awaitDNSNameResolves(t, globalDNSName, globalARecord)
			}

			// Verify multiple cold uncached short-name lookups complete fast
			// (well below the 2.3s NetBIOS timeout).
			const coldIters = 5
			var maxDur time.Duration
			for i := range coldIters {
				tsdns.Flush()
				time.Sleep(50 * time.Millisecond)
				t0 := time.Now()
				got, err := net.DefaultResolver.LookupHost(t.Context(), peerHostname)
				dur := time.Since(t0)
				if err != nil {
					t.Fatalf("cold short-name lookup %d/%d %q failed: %v", i+1, coldIters, peerHostname, err)
				}
				if !slices.Contains(got, peerIP) {
					t.Fatalf("cold short-name lookup %d/%d %q = %v, want %s", i+1, coldIters, peerHostname, got, peerIP)
				}
				maxDur = max(maxDur, dur)
				t.Logf("cold short-name lookup %d/%d %q -> %v in %v", i+1, coldIters, peerHostname, got, dur)
				if dur > 1500*time.Millisecond {
					t.Errorf("cold short-name lookup %d/%d took %v (expected < 1.5s; possible NetBT timeout race)", i+1, coldIters, dur)
				}
			}
			t.Logf("cold short-name max latency over %d iterations: %v", coldIters, maxDur)

			// Must have zero Tailscale entries in etc\hosts.
			assertNoTailscaleHostsEntries(t, hostsPath)

			// Verify clean teardown restores original SearchList.
			if err := n.Tailscale("set", "--accept-dns=false").Run(); err != nil {
				t.Fatalf("set --accept-dns=false: %v", err)
			}
			if err := tstest.WaitFor(15*time.Second, func() error {
				cur, _ := readRegStringVal(t, winTCPIPParamsKey, "SearchList")
				if cur != origSearchList {
					return fmt.Errorf("SearchList after teardown = %q, want %q", cur, origSearchList)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestWindowsDNSFastNICMetricTie validates #23160: when a second connected
// adapter has a low/equal metric and a LAN DNS suffix alongside Tailscale
// Override DNS, BOTH MagicDNS short names AND LAN short names resolve cleanly
// without metric-0 hacks or etc\hosts entries.
func TestWindowsDNSFastNICMetricTie(t *testing.T) {
	requireWindowsServiceTests(t)

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	stageWintun(t, filepath.Dir(exe))

	backupRegStringValue(t, winTCPIPParamsKey, "SearchList")
	setRegStringVal(t, winTCPIPParamsKey, "SearchList", "")
	hostsPath, _ := backupWindowsHosts(t)

	const (
		lanSuffix   = "fastlan.example"
		lanHost     = "lanhost"
		lanFQDN     = lanHost + "." + lanSuffix
		lanARecord  = "192.0.2.55"
		lanMetric   = 5
		lanIfIP     = "192.0.2.2/24"
		lanDummyDNS = "192.0.2.1"
	)

	lanDev := newTestTUN(t, "tstest-fastlan")
	configureTestLANAdapter(t, lanDev, netip.MustParsePrefix(lanIfIP), netip.MustParseAddr(lanDummyDNS), lanMetric, lanSuffix)

	globalSrv := serveGlobalDNSA(t, map[string]string{
		globalDNSName: globalARecord,
		lanFQDN:       lanARecord,
	})

	env := NewTestEnv(t, ConfigureControl(func(control *testcontrol.Server) {
		control.MagicDNSDomain = magicDNSDomain
		control.DNSConfig = &tailcfg.DNSConfig{
			Proxied:   true,
			Domains:   []string{magicDNSDomain},
			Resolvers: []*dnstype.Resolver{{Addr: globalSrv.String()}},
		}
	}))

	const peerHostname = "peernode"
	peerIP := startPeer(t, env, "--hostname="+peerHostname).AwaitIP4().String()
	startTUNNode(t, env)

	// Both MagicDNS short names and fast-NIC LAN short names must resolve.
	awaitDNSNameResolves(t, peerHostname, peerIP)
	awaitDNSNameResolves(t, lanHost, lanARecord)
	awaitDNSNameResolves(t, globalDNSName, globalARecord)
	assertNoTailscaleHostsEntries(t, hostsPath)
}

func configureTestLANAdapter(t *testing.T, dev *tun.NativeTun, ipPrefix netip.Prefix, dnsServer netip.Addr, metric uint32, suffix string) {
	t.Helper()
	luid := winipcfg.LUID(dev.LUID())
	guid, err := luid.GUID()
	if err != nil {
		t.Fatalf("LUID.GUID: %v", err)
	}
	if err := luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{ipPrefix}); err != nil {
		t.Fatalf("SetIPAddressesForFamily: %v", err)
	}
	ipif, err := luid.IPInterface(windows.AF_INET)
	if err != nil {
		t.Fatalf("IPInterface(AF_INET): %v", err)
	}
	ipif.UseAutomaticMetric = false
	ipif.Metric = metric
	if err := ipif.Set(); err != nil {
		t.Fatalf("IPInterface.Set(metric=%d): %v", metric, err)
	}
	if err := luid.SetDNS(windows.AF_INET, []netip.Addr{dnsServer}, []string{suffix}); err != nil {
		t.Fatalf("LUID.SetDNS: %v", err)
	}
	setRegStringVal(t, winTCPIPParamsKey+`\Interfaces\`+guid.String(), "Domain", suffix)

	// Wait until GetAdaptersAddresses reports the adapter as Up with DNS server and suffix.
	if err := tstest.WaitFor(15*time.Second, func() error {
		aas, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagDefault)
		if err != nil {
			return err
		}
		for _, aa := range aas {
			if aa.LUID != luid {
				continue
			}
			if aa.OperStatus != winipcfg.IfOperStatusUp {
				return fmt.Errorf("adapter OperStatus = %v, want Up", aa.OperStatus)
			}
			hasDNS := false
			for s := aa.FirstDNSServerAddress; s != nil; s = s.Next {
				if ip, ok := netip.AddrFromSlice(s.Address.IP()); ok && ip.Unmap() == dnsServer {
					hasDNS = true
					break
				}
			}
			if !hasDNS {
				return fmt.Errorf("adapter missing DNS server %v", dnsServer)
			}
			if !strings.EqualFold(aa.DNSSuffix(), suffix) {
				return fmt.Errorf("adapter DNSSuffix = %q, want %q", aa.DNSSuffix(), suffix)
			}
			return nil
		}
		return errors.New("test LAN adapter not found in GetAdaptersAddresses")
	}); err != nil {
		t.Fatal(err)
	}
}

// TestWindowsDNSDomainJoinedSimulation simulates a domain-joined Windows host
// with PrimaryDnsSuffix + suffix devolution and validates that MagicDNS short
// names, PrimaryDnsSuffix short names, and devolved parent short names ALL
// resolve in both Split DNS and Override modes without modifying Domain or
// writing etc\hosts.
func TestWindowsDNSDomainJoinedSimulation(t *testing.T) {
	requireWindowsServiceTests(t)

	for _, globalResolver := range []bool{false, true} {
		t.Run(fmt.Sprintf("globalResolver=%v", globalResolver), func(t *testing.T) {
			backupRegStringValue(t, winTCPIPParamsKey, "SearchList")
			backupRegStringValue(t, winTCPIPParamsKey, "Domain")
			backupRegDWORDValue(t, winTCPIPParamsKey, "UseDomainNameDevolution")
			backupRegDWORDValue(t, winTCPIPParamsKey, "DomainNameDevolutionLevel")
			hostsPath, _ := backupWindowsHosts(t)

			const (
				primarySuffix = "west.corp.example"
				parentSuffix  = "corp.example"
				appHost       = "app"
				appFQDN       = appHost + "." + primarySuffix
				appIP         = "198.51.100.10"
				rootHost      = "rootapp"
				rootFQDN      = rootHost + "." + parentSuffix
				rootIP        = "198.51.100.20"
			)

			setRegStringVal(t, winTCPIPParamsKey, "SearchList", "")
			setRegStringVal(t, winTCPIPParamsKey, "Domain", primarySuffix)
			setRegDWORDVal(t, winTCPIPParamsKey, "UseDomainNameDevolution", 1)
			setRegDWORDVal(t, winTCPIPParamsKey, "DomainNameDevolutionLevel", 2)

			corpSrv := serveGlobalDNSA(t, map[string]string{
				appFQDN:  appIP,
				rootFQDN: rootIP,
			})

			env := NewTestEnv(t, ConfigureControl(func(control *testcontrol.Server) {
				control.MagicDNSDomain = magicDNSDomain
				dnsCfg := &tailcfg.DNSConfig{
					Proxied: true,
					Domains: []string{magicDNSDomain},
				}
				if globalResolver {
					dnsCfg.Resolvers = []*dnstype.Resolver{{Addr: corpSrv.String()}}
				} else {
					dnsCfg.Routes = map[string][]*dnstype.Resolver{
						parentSuffix: {{Addr: corpSrv.String()}},
					}
				}
				control.DNSConfig = dnsCfg
			}))

			const peerHostname = "peernode"
			peerIP := startPeer(t, env, "--hostname="+peerHostname).AwaitIP4().String()
			n := startTUNNode(t, env)

			// MagicDNS short name, primary suffix short name, and devolved parent short name must all work.
			awaitDNSNameResolves(t, peerHostname, peerIP)
			awaitDNSNameResolves(t, appHost, appIP)
			awaitDNSNameResolves(t, rootHost, rootIP)

			// Tcpip\Parameters\Domain must never be deleted or modified.
			if dom, ok := readRegStringVal(t, winTCPIPParamsKey, "Domain"); !ok || dom != primarySuffix {
				t.Fatalf("Tcpip\\Parameters\\Domain = (%q, %v), want (%q, true)", dom, ok, primarySuffix)
			}
			assertNoTailscaleHostsEntries(t, hostsPath)

			// Clean teardown restores implicit SearchList ("") while keeping Domain untouched.
			if err := n.Tailscale("set", "--accept-dns=false").Run(); err != nil {
				t.Fatalf("set --accept-dns=false: %v", err)
			}
			if err := tstest.WaitFor(15*time.Second, func() error {
				cur, _ := readRegStringVal(t, winTCPIPParamsKey, "SearchList")
				if cur != "" {
					return fmt.Errorf("SearchList after teardown = %q, want empty", cur)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if dom, ok := readRegStringVal(t, winTCPIPParamsKey, "Domain"); !ok || dom != primarySuffix {
				t.Fatalf("after teardown Tcpip\\Parameters\\Domain = (%q, %v), want (%q, true)", dom, ok, primarySuffix)
			}
		})
	}
}

// TestWindowsDNSGPOSearchList validates merging Tailscale's search domains into
// a pre-existing Group Policy DNS SearchList, re-merging on GP refresh, and
// cleanly restoring the GPO SearchList on teardown.
func TestWindowsDNSGPOSearchList(t *testing.T) {
	requireWindowsServiceTests(t)

	origLocalSearchList, _ := backupRegStringValue(t, winTCPIPParamsKey, "SearchList")
	backupRegStringValue(t, winDNSClientGPKey, "SearchList")
	hostsPath, _ := backupWindowsHosts(t)

	const (
		gpoDomain  = "gpo.example"
		gpoDomain2 = "gpo2.example"
		gpoHost    = "gpohost"
		gpoFQDN    = gpoHost + "." + gpoDomain
		gpoIP      = "198.51.100.30"
	)

	setRegStringVal(t, winDNSClientGPKey, "SearchList", gpoDomain)
	gpoSrv := serveGlobalDNSA(t, map[string]string{
		gpoFQDN: gpoIP,
	})

	env := NewTestEnv(t, ConfigureControl(func(control *testcontrol.Server) {
		control.MagicDNSDomain = magicDNSDomain
		control.DNSConfig = &tailcfg.DNSConfig{
			Proxied: true,
			Domains: []string{magicDNSDomain},
			Routes: map[string][]*dnstype.Resolver{
				gpoDomain: {{Addr: gpoSrv.String()}},
			},
		}
	}))

	const peerHostname = "peernode"
	peerIP := startPeer(t, env, "--hostname="+peerHostname).AwaitIP4().String()
	n := startTUNNode(t, env)

	// GPO SearchList should contain both MagicDNS domain and gpoDomain.
	if err := tstest.WaitFor(15*time.Second, func() error {
		val, ok := readRegStringVal(t, winDNSClientGPKey, "SearchList")
		if !ok {
			return errors.New("GPO SearchList missing")
		}
		parts := parseCSV(val)
		if !slices.Contains(parts, magicDNSDomain) || !slices.Contains(parts, gpoDomain) {
			return fmt.Errorf("GPO SearchList = %q, want both %q and %q", val, magicDNSDomain, gpoDomain)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	awaitDNSNameResolves(t, peerHostname, peerIP)
	awaitDNSNameResolves(t, gpoHost, gpoIP)
	assertNoTailscaleHostsEntries(t, hostsPath)

	wantRestored := gpoDomain
	// Probe whether RefreshMachinePolicy delivers RegisterGPNotification events
	// on this host (standalone non-AD VMs and CI runners typically do not).
	gpNotified := make(chan struct{}, 1)
	if w, err := gp.NewChangeWatcher(gp.MachinePolicy, func() {
		select {
		case gpNotified <- struct{}{}:
		default:
		}
	}); err == nil {
		defer w.Close()
		_ = gp.RefreshMachinePolicy(true)
		select {
		case <-gpNotified:
			// Simulate gpupdate overwriting GPO SearchList and triggering a machine policy refresh.
			wantRestored = gpoDomain + "," + gpoDomain2
			setRegStringVal(t, winDNSClientGPKey, "SearchList", wantRestored)
			if err := gp.RefreshMachinePolicy(true); err != nil {
				t.Fatalf("RefreshMachinePolicy: %v", err)
			}
			if err := tstest.WaitFor(20*time.Second, func() error {
				val, _ := readRegStringVal(t, winDNSClientGPKey, "SearchList")
				parts := parseCSV(val)
				if !slices.Contains(parts, magicDNSDomain) || !slices.Contains(parts, gpoDomain) || !slices.Contains(parts, gpoDomain2) {
					return fmt.Errorf("after gpupdate GPO SearchList = %q, want %s + %s + %s", val, magicDNSDomain, gpoDomain, gpoDomain2)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Logf("RefreshMachinePolicy does not emit GP notifications on this standalone host; skipping live gpupdate re-merge check")
		}
	}

	// Teardown must strip Tailscale's domain, restore the GPO SearchList,
	// and leave local Tcpip\Parameters\SearchList restored to its original value
	// (no GPO domains leaked into local SearchList).
	if err := n.Tailscale("set", "--accept-dns=false").Run(); err != nil {
		t.Fatalf("set --accept-dns=false: %v", err)
	}
	if err := tstest.WaitFor(15*time.Second, func() error {
		val, _ := readRegStringVal(t, winDNSClientGPKey, "SearchList")
		if val != wantRestored {
			return fmt.Errorf("GPO SearchList after teardown = %q, want %q", val, wantRestored)
		}
		localVal, _ := readRegStringVal(t, winTCPIPParamsKey, "SearchList")
		if localVal != origLocalSearchList {
			return fmt.Errorf("local SearchList after teardown = %q, want %q", localVal, origLocalSearchList)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestWindowsDNSLargeAdblockHosts verifies that a 50,000-line adblock hosts
// file is never rewritten by Tailscale and does not stall SetDNS transitions.
func TestWindowsDNSLargeAdblockHosts(t *testing.T) {
	requireWindowsServiceTests(t)

	backupRegStringValue(t, winTCPIPParamsKey, "SearchList")
	hostsPath, origHosts := backupWindowsHosts(t)

	var big bytes.Buffer
	big.Write(origHosts)
	if len(origHosts) > 0 && origHosts[len(origHosts)-1] != '\n' {
		big.WriteString("\r\n")
	}
	for i := range 50000 {
		fmt.Fprintf(&big, "0.0.0.0 ad%05d.blocked.example\r\n", i)
	}
	// Append a non-0.0.0.0 sentinel at EOF because Windows getaddrinfow returns
	// WSANO_DATA for 0.0.0.0 entries; resolving this sentinel confirms Dnscache
	// has finished parsing all 50,000 lines.
	const sentinelHost = "hosts-sentinel.blocked.example"
	const sentinelIP = "127.0.0.2"
	fmt.Fprintf(&big, "%s %s\r\n", sentinelIP, sentinelHost)
	if err := writeWindowsHostsAtomic(hostsPath, big.Bytes()); err != nil {
		t.Fatalf("writing 50k-line hosts file: %v", err)
	}
	// Wait for Dnscache to finish its initial load of the 50k-line hosts file
	// before starting tailscaled (modeling a system that already has a large
	// adblock hosts file in place).
	awaitDNSNameResolves(t, sentinelHost, sentinelIP)
	stBefore, err := os.Stat(hostsPath)
	if err != nil {
		t.Fatalf("stat hosts before: %v", err)
	}

	env := NewTestEnv(t, ConfigureControl(func(control *testcontrol.Server) {
		control.MagicDNSDomain = magicDNSDomain
		control.DNSConfig = &tailcfg.DNSConfig{
			Proxied: true,
			Domains: []string{magicDNSDomain},
		}
	}))

	const peerHostname = "peernode"
	peerIP := startPeer(t, env, "--hostname="+peerHostname).AwaitIP4().String()
	n := startTUNNode(t, env)

	awaitDNSNameResolves(t, peerHostname, peerIP)

	// Rapid --accept-dns toggles must complete promptly without stalling on the 50k-line hosts file.
	for _, arg := range []string{"--accept-dns=false", "--accept-dns=true"} {
		t0 := time.Now()
		if err := n.Tailscale("set", arg).Run(); err != nil {
			t.Fatalf("set %s: %v", arg, err)
		}
		dur := time.Since(t0)
		t.Logf("tailscale set %s with 50k-line hosts file completed in %v", arg, dur)
		if dur > 15*time.Second {
			t.Errorf("tailscale set %s took %v with 50k-line hosts file (expected < 15s)", arg, dur)
		}
	}
	awaitDNSNameResolves(t, peerHostname, peerIP)

	// Verify etc\hosts was never rewritten (size and modtime unchanged, no Tailscale markers).
	stAfter, err := os.Stat(hostsPath)
	if err != nil {
		t.Fatalf("stat hosts after: %v", err)
	}
	if stAfter.Size() != stBefore.Size() {
		t.Errorf("hosts file size changed: got %d, want %d", stAfter.Size(), stBefore.Size())
	}
	if !stAfter.ModTime().Equal(stBefore.ModTime()) {
		t.Errorf("hosts file ModTime changed: got %v, want %v", stAfter.ModTime(), stBefore.ModTime())
	}
	assertNoTailscaleHostsEntries(t, hostsPath)
}
