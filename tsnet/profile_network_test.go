// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsnet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/store"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/util/dnsname"
)

type networkCountingStore struct {
	ipn.StateStore
	reads, writes atomic.Int64
}

func (s *networkCountingStore) ReadState(k ipn.StateKey) ([]byte, error) {
	if strings.HasPrefix(string(k), "_profile-network") {
		s.reads.Add(1)
	}
	return s.StateStore.ReadState(k)
}

func (s *networkCountingStore) WriteState(k ipn.StateKey, value []byte) error {
	if strings.HasPrefix(string(k), "_profile-network") {
		s.writes.Add(1)
	}
	return s.StateStore.WriteState(k, value)
}

func TestProfileNetworkUnchangedClaimsDoNotRewriteState(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	homeURL, home := startControl(t)
	workURL, _ := startControl(t)
	home.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true, Routes: map[string][]*dnstype.Resolver{
		"a.private.example": nil, "b.private.example": nil, "c.private.example": nil, "d.private.example": nil,
		"e.private.example": nil, "f.private.example": nil, "g.private.example": nil, "h.private.example": nil,
	}})
	var counted *networkCountingStore
	primary, _, _, _, _, path := savedNetworkFixtureWithOptions(t, ctx, homeURL, workURL, savedNetworkFixtureOptions{wrapStore: func(s ipn.StateStore) ipn.StateStore {
		counted = &networkCountingStore{StateStore: s}
		return counted
	}})
	// Freeze the synthetic control stream so this checks steady-state writes,
	// independently of legitimate asynchronous netmap changes.
	primary.lb.DisconnectControl()
	p, err := primary.NewProfileNetwork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.persistClaims(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	reads, writes := counted.reads.Load(), counted.writes.Load()
	for range 20 {
		if err := p.persistClaims(); err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal("unchanged ownership rewrote saved state", err)
		}
	}
	// Count reads too: ipn.WriteState suppresses equal writes, so counting only
	// FileStore writes cannot detect unnecessary persistence attempts.
	if counted.reads.Load() != reads || counted.writes.Load() != writes {
		t.Fatal("unchanged claims reached the state store")
	}
	if _, err := primary.lb.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{CorpDNS: false}, CorpDNSSet: true}); err != nil {
		t.Fatal(err)
	}
	if err := p.persistClaims(); err != nil {
		t.Fatal(err)
	}
	if counted.writes.Load() != writes+1 || counted.reads.Load() <= reads {
		t.Fatal("changed ownership did not persist")
	}
}

func TestProfileNetworkRejectsSupersededDNSMembership(t *testing.T) {
	for _, method := range []string{"QueryDNS", "LookupIP", "Dial"} {
		t.Run(method, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			homeURL, home := startControl(t)
			workURL, work := startControl(t)
			work.MagicDNSDomain = "work.ts.net"
			upstream, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer upstream.Close()
			home.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true, Resolvers: []*dnstype.Resolver{{Addr: upstream.LocalAddr().String()}}})
			primary, _, workID, _, _, _ := savedNetworkFixture(t, ctx, homeURL, workURL)
			ip, _ := primary.TailscaleIPs()
			listener, err := primary.Listen("tcp4", net.JoinHostPort(ip.String(), "0"))
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			_, port, err := net.SplitHostPort(listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			entered, release := make(chan struct{}), make(chan struct{})
			defer close(release)
			go func() {
				buf := make([]byte, 4096)
				size, from, err := upstream.ReadFrom(buf)
				if err != nil {
					return
				}
				var q dnsmessage.Message
				if q.Unpack(buf[:size]) != nil || len(q.Questions) != 1 {
					return
				}
				close(entered)
				<-release
				q.Response, q.RecursionAvailable = true, true
				q.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: ip.As4()}}}
				wire, err := q.Pack()
				if err == nil {
					_, _ = upstream.WriteTo(wire, from)
				}
			}()
			p, err := primary.NewProfileNetwork(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			done := make(chan error, 1)
			go func() {
				var err error
				switch method {
				case "QueryDNS":
					_, err = p.QueryDNS(ctx, "peer.work.ts.net.", dnsmessage.TypeA)
				case "LookupIP":
					_, err = p.LookupIP(ctx, "ip4", "peer.work.ts.net.")
				case "Dial":
					var conn net.Conn
					conn, err = p.Dial(ctx, "tcp4", net.JoinHostPort("peer.work.ts.net.", port))
					if conn != nil {
						conn.Close()
					}
				}
				done <- err
			}()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("primary DNS did not receive the query")
			}
			if err := p.Connect(ctx, workID); err != nil {
				t.Fatal(err)
			}
			release <- struct{}{}
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("superseded primary DNS selection succeeded after work became owner")
				}
			case <-ctx.Done():
				t.Fatal("query did not finish")
			}
		})
	}
}

func TestProfileNetworkDisconnectCancelsPendingAttach(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	homeURL, _ := startControl(t)
	workURL, control := startControl(t)
	var offline atomic.Bool
	entered := make(chan struct{}, 1)
	control.MaybeRejectRequest = func(*http.Request) (int, string, string) {
		if !offline.Load() {
			return 0, "", ""
		}
		select {
		case entered <- struct{}{}:
		default:
		}
		return http.StatusServiceUnavailable, "1", "offline fixture"
	}
	primary, _, workID, _, _, _ := savedNetworkFixture(t, ctx, homeURL, workURL)
	p, err := primary.NewProfileNetwork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	offline.Store(true)
	connected := make(chan error, 1)
	go func() { connected <- p.Connect(context.Background(), workID) }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("secondary did not attempt connection")
	}
	if err := p.Disconnect(workID); err != nil {
		t.Fatal(err)
	}
	// Successful detach must release the original saved-state lease before
	// reporting completion, not merely prevent future membership publication.
	lease, err := primary.lb.AcquireProfile(workID)
	if err != nil {
		t.Fatalf("disconnected attachment still owns the saved profile: %v", err)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-connected:
		if err == nil {
			t.Fatal("canceled attachment succeeded")
		}
	case <-ctx.Done():
		t.Fatal("detach did not cancel attachment")
	}
	offline.Store(false)
	if err := p.Connect(ctx, workID); err != nil {
		t.Fatalf("reconnect after canceled attachment: %v", err)
	}
}

// The fixture uses synthetic identities enrolled with two local controls. It
// creates a saved multi-profile catalog before starting the backend under test;
// no production profile data or credentials are read or copied.
func savedNetworkFixture(t *testing.T, ctx context.Context, homeURL, workURL string) (*Server, ipn.ProfileID, ipn.ProfileID, key.NodePublic, key.NodePublic, string) {
	t.Helper()
	return savedNetworkFixtureWithOptions(t, ctx, homeURL, workURL, savedNetworkFixtureOptions{})
}

type savedNetworkFixtureOptions struct {
	machineKey []byte // reuse a fixture's daemon key when enrolling another profile
	wrapStore  func(ipn.StateStore) ipn.StateStore
}

func savedNetworkFixtureWithOptions(t *testing.T, ctx context.Context, homeURL, workURL string, opts savedNetworkFixtureOptions) (*Server, ipn.ProfileID, ipn.ProfileID, key.NodePublic, key.NodePublic, string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("Linux saved-profile runtimes")
	}
	path := filepath.Join(t.TempDir(), "state.json")
	homeStore, err := store.NewFileStore(logger.Discard, path)
	if err != nil {
		t.Fatal(err)
	}
	if len(opts.machineKey) != 0 {
		if err := homeStore.WriteState(ipn.MachineKeyStateKey, opts.machineKey); err != nil {
			t.Fatal(err)
		}
	}
	homeDir := t.TempDir()
	home := &Server{Dir: homeDir, Store: homeStore, Hostname: "client-home", ControlURL: homeURL}
	if _, err := home.Up(ctx); err != nil {
		t.Fatal(err)
	}
	waitForHomeDERPConnected(t, ctx, home)
	homeProfile := home.lb.CurrentProfile()
	homeKey := home.lb.NodeKey()
	if err := home.Close(); err != nil {
		t.Fatal(err)
	}
	workStore, err := store.NewFileStore(logger.Discard, filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	machine, err := homeStore.ReadState(ipn.MachineKeyStateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := workStore.WriteState(ipn.MachineKeyStateKey, machine); err != nil {
		t.Fatal(err)
	}
	work := &Server{Dir: t.TempDir(), Store: workStore, Hostname: "client-work", ControlURL: workURL}
	if _, err := work.Up(ctx); err != nil {
		t.Fatal(err)
	}
	waitForHomeDERPConnected(t, ctx, work)
	if _, err := work.lb.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{RouteAll: true, ProfileName: "work"}, RouteAllSet: true, ProfileNameSet: true}); err != nil {
		t.Fatal(err)
	}
	wp := work.lb.CurrentProfile().AsStruct()
	workKey := work.lb.NodeKey()
	if err := work.Close(); err != nil {
		t.Fatal(err)
	}
	prefs, err := workStore.ReadState(wp.Key)
	if err != nil {
		t.Fatal(err)
	}
	// Fixed fixture ID avoids random ID collisions between independent stores.
	wp.ID = "work"
	wp.Key = "profile-work"
	catalog := map[ipn.ProfileID]*ipn.LoginProfile{homeProfile.ID(): homeProfile.AsStruct(), wp.ID: wp}
	bs, err := json.Marshal(catalog)
	if err != nil {
		t.Fatal(err)
	}
	if err := homeStore.WriteState(wp.Key, prefs); err != nil {
		t.Fatal(err)
	}
	if err := homeStore.WriteState(ipn.KnownProfilesStateKey, bs); err != nil {
		t.Fatal(err)
	}
	var primaryStore ipn.StateStore = homeStore
	if opts.wrapStore != nil {
		primaryStore = opts.wrapStore(homeStore)
	}
	primary := &Server{Dir: homeDir, Store: primaryStore, Hostname: "client-home", ControlURL: homeURL}
	t.Cleanup(func() { _ = primary.Close() })
	if _, err := primary.Up(ctx); err != nil {
		t.Fatal(err)
	}
	waitForHomeDERPConnected(t, ctx, primary)
	if primary.lb.NodeKey() != homeKey {
		t.Fatal("primary fixture lost saved node identity")
	}
	return primary, homeProfile.ID(), wp.ID, homeKey, workKey, path
}

func assertNetworkControlIdentity(t *testing.T, ctx context.Context, s *Server, node key.NodePublic) {
	t.Helper()
	// testcontrol.serveMap rejects a machine key different from the one used
	// at enrollment. A fresh backend must receive a map and reach Running;
	// Node(...).Machine alone only reports the initial enrollment value.
	if err := tstest.WaitFor(5*time.Second, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		nm := s.lb.NetMapNoPeers()
		if s.lb.State() != ipn.Running || nm == nil || !nm.SelfNode.Valid() || nm.SelfNode.Key() != node {
			return errors.New("original identity has not received a control map")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestProfileNetworkSavedProfilesLifecycle(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux profile runtimes")
	}
	tstest.ResourceCheck(t)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	homeURL, homeControl := startControl(t)
	homeControl.MagicDNSDomain = "home.ts.net"
	workURL, workControl := startControl(t)
	workControl.MagicDNSDomain = "work.ts.net"
	homePeer, homeIP, _ := startServer(t, ctx, homeURL, "peer")
	workPeer, workIP, _ := startServer(t, ctx, workURL, "peer")
	if homeIP != workIP {
		t.Fatal("fixture does not overlap")
	}
	serveNetworkIdentity(t, homePeer, "home")
	serveNetworkIdentity(t, workPeer, "work")
	primary, homeID, workID, homeKey, workKey, statePath := savedNetworkFixture(t, ctx, homeURL, workURL)

	// Runtime startup must use saved prefs, not process-wide auth/URL overrides.
	t.Setenv("TS_CONTROL_URL", "http://127.0.0.1:1")
	t.Setenv("TS_AUTHKEY", "not-a-real-auth-key")
	t.Setenv("TSNET_FORCE_LOGIN", "1")
	p, err := primary.NewProfileNetwork(ctx, workID)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if primary.lb.NodeKey() != homeKey || p.children[workID].server.lb.NodeKey() != workKey {
		t.Fatal("attachment replaced saved node keys")
	}
	assertNetworkControlIdentity(t, ctx, primary, homeKey)
	assertNetworkControlIdentity(t, ctx, p.children[workID].server, workKey)

	workClient, err := p.ProfileClient(workID)
	if err != nil {
		t.Fatal(err)
	}
	prefs, err := workClient.GetPrefs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if prefs.ControlURL != workURL || prefs.Hostname != "client-work" || !prefs.RouteAll || prefs.ProfileName != "work" {
		t.Fatal("saved prefs were overridden")
	}
	for address, want := range map[string]string{"peer.home.ts.net:8080": "home", "peer.work.ts.net:8080": "work"} {
		if err := tstest.WaitFor(5*time.Second, func() error { return readNetworkIdentity(ctx, p, "tcp4", address, want) }); err != nil {
			t.Fatal(err)
		}
	}
	status, err := p.Status()
	if err != nil || len(status.Profiles) != 2 || len(status.Overlaps) == 0 || status.Preferred != homeID {
		t.Fatal("missing profile/overlap status", status, err)
	}
	if err := primary.lb.SwitchProfile(workID); !errors.Is(err, ipnlocal.ErrProfileInUse) {
		t.Fatal("switched attached profile", err)
	}
	if err := primary.lb.DeleteProfile(workID); !errors.Is(err, ipnlocal.ErrProfileInUse) {
		t.Fatal("deleted attached profile", err)
	}
	if err := workClient.SwitchToEmptyProfile(ctx); err == nil {
		t.Fatal("child replaced its pinned profile")
	}
	if err := workClient.DeleteProfile(ctx, workID); err == nil {
		t.Fatal("child deleted its pinned profile")
	}
	literal := net.JoinHostPort(homeIP.String(), "8080")
	if err := readNetworkIdentity(ctx, p, "tcp4", literal, "home"); err != nil {
		t.Fatal(err)
	}
	if err := p.SetPreferred(workID); err != nil {
		t.Fatal(err)
	}
	if err := readNetworkIdentity(ctx, p, "tcp4", literal, "work"); err != nil {
		t.Fatal(err)
	}
	if err := readNetworkIdentity(ctx, p, "tcp4", "peer.home.ts.net:8080", "home"); err != nil {
		t.Fatal("preference changed DNS identity", err)
	}
	if err := p.Connect(ctx, "missing"); err == nil {
		t.Fatal("unknown profile attached")
	}
	if primary.lb.NodeKey() != homeKey || primary.lb.CurrentProfile().ID() != homeID {
		t.Fatal("primary changed during failed attach")
	}
	if err := p.Disconnect(workID); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ProfileClient(workID); err == nil {
		t.Fatal("disconnected profile still attached")
	}
	if err := readNetworkIdentity(ctx, p, "tcp4", "peer.home.ts.net:8080", "home"); err != nil {
		t.Fatal("detach interrupted primary", err)
	}
	if err := p.Connect(ctx, workID); err != nil {
		t.Fatal(err)
	}
	if p.children[workID].server.lb.NodeKey() != workKey {
		t.Fatal("reattach created a new node identity")
	}
	if err := p.SetPreferred(workID); err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Status(); !errors.Is(err, net.ErrClosed) {
		t.Fatal("closed manager still usable", err)
	}
	// Reopen the persisted catalog in a fresh server, without copying keys.
	if err := primary.Close(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TSNET_FORCE_LOGIN", "0")
	t.Setenv("TS_AUTHKEY", "")
	t.Setenv("TS_CONTROL_URL", "")
	reopened, err := store.NewFileStore(logger.Discard, statePath)
	if err != nil {
		t.Fatal(err)
	}
	primary = &Server{Dir: primary.Dir, Store: reopened, Hostname: "client-home", ControlURL: homeURL}
	t.Cleanup(func() { _ = primary.Close() })
	if _, err := primary.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if primary.lb.NodeKey() != homeKey || primary.lb.CurrentProfile().ID() != homeID {
		t.Fatal("primary identity changed on restart")
	}
	restored, err := primary.NewProfileNetwork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if restored.config.Preferred != workID {
		t.Fatal("preferred profile did not persist")
	}
	if restored.children[workID] == nil || restored.children[workID].server.lb.NodeKey() != workKey {
		t.Fatal("saved selection did not restore")
	}
	assertNetworkControlIdentity(t, ctx, primary, homeKey)
	assertNetworkControlIdentity(t, ctx, restored.children[workID].server, workKey)
	if err := readNetworkIdentity(ctx, restored, "tcp4", "peer.work.ts.net:8080", "work"); err != nil {
		t.Fatal(err)
	}
	child := restored.children[workID].server
	if err := primary.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-child.sys.Engine.Get().Done():
	default:
		t.Fatal("parent close left secondary engine running")
	}
}

func TestProfileNetworkCloseCancelsPendingAttach(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux profile runtimes")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	homeURL, _ := startControl(t)
	workURL, workControl := startControl(t)
	primary, homeID, workID, homeKey, _, _ := savedNetworkFixture(t, ctx, homeURL, workURL)
	p, err := primary.NewProfileNetwork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	attempted := make(chan struct{}, 1)
	workControl.MaybeRejectRequest = func(*http.Request) (int, string, string) {
		select {
		case attempted <- struct{}{}:
		default:
		}
		return http.StatusServiceUnavailable, "1", "offline fixture"
	}
	connected := make(chan error, 1)
	go func() { connected <- p.Connect(context.Background(), workID) }()
	select {
	case <-attempted:
	case <-ctx.Done():
		t.Fatal("secondary did not attempt connection")
	}
	lookedUp := make(chan error, 1)
	go func() { _, err := p.LookupIP(ctx, "ip4", "client-home.tail-scale.ts.net."); lookedUp <- err }()
	select {
	case err := <-lookedUp:
		if err != nil {
			t.Fatal("pending work attach affected primary DNS", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pending work attach blocked primary DNS")
	}
	closed := make(chan error, 1)
	go func() { closed <- p.Close() }()
	select {
	case err := <-connected:
		if err == nil {
			t.Fatal("offline profile connected")
		}
	case <-ctx.Done():
		t.Fatal("close did not cancel pending attach")
	}
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("close blocked on pending attach")
	}
	if primary.lb.CurrentProfile().ID() != homeID || primary.lb.NodeKey() != homeKey || primary.lb.State() != ipn.Running {
		t.Fatal("canceling attach interrupted primary")
	}
}

// Membership changes must preserve the ownership of members that remain
// attached, even when their backend has stopped and no longer has a netmap.
func TestProfileNetworkRebuildRetainsOfflineOwnership(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux profile runtimes")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	homeURL, homeControl := startControl(t)
	homeControl.MagicDNSDomain = "home.ts.net"
	workURL, workControl := startControl(t)
	workControl.MagicDNSDomain = "work.ts.net"
	_, homeIP, _ := startServer(t, ctx, homeURL, "peer")
	_, workIP, _ := startServer(t, ctx, workURL, "peer")
	if homeIP != workIP {
		t.Fatal("fixture must overlap")
	}
	primary, _, workID, _, _, _ := savedNetworkFixture(t, ctx, homeURL, workURL)
	p, err := primary.NewProfileNetwork(ctx, workID)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.SetPreferred(workID); err != nil {
		t.Fatal(err)
	}
	n := p.network.Load()
	if err := tstest.WaitFor(5*time.Second, func() error {
		n.policies()
		if len(n.Overlaps()) == 0 {
			return errors.New("routes not ready")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	work := p.children[workID].server
	if _, err := work.lb.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{WantRunning: false}, WantRunningSet: true}); err != nil {
		t.Fatal(err)
	}
	if err := tstest.WaitFor(5*time.Second, func() error {
		if work.lb.State() != ipn.Stopped {
			return errors.New("profile not stopped")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Exercise the snapshot replacement used by Connect and Disconnect. Old
	// snapshots may still be serving concurrent queries when this runs.
	p.mu.Lock()
	err = p.rebuild()
	p.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	rebuilt := p.network.Load()
	if route := rebuilt.IPRoute(workIP); route.Selected.Member != 1 || route.Selected.Running {
		t.Fatalf("offline preferred ownership lost: %+v", route)
	}
	if owner, err := networkDNSOwner(dnsname.FQDN("peer.work.ts.net."), rebuilt.policies()); err != nil || owner != 1 {
		t.Fatalf("offline DNS ownership lost: owner=%d, err=%v", owner, err)
	}
	if _, err := p.LookupIP(ctx, "ip4", "peer.work.ts.net."); err == nil {
		t.Fatal("stopped profile resolved through another identity")
	}
	// A real membership change must also retain an offline primary's policy.
	if _, err := primary.lb.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{WantRunning: false}, WantRunningSet: true}); err != nil {
		t.Fatal(err)
	}
	if err := tstest.WaitFor(5*time.Second, func() error {
		if primary.lb.State() != ipn.Stopped {
			return errors.New("primary not stopped")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Explicit detach must still release retained ownership.
	if err := p.Disconnect(workID); err != nil {
		t.Fatal(err)
	}
	if route := p.network.Load().IPRoute(homeIP); route.Selected.Member != 0 || len(route.Candidates) != 1 || route.Selected.Running {
		t.Fatalf("wrong ownership after detach: %+v", route)
	}
	if policy := p.network.Load().policies()[0]; policy.magic != "home.ts.net." {
		t.Fatalf("offline primary policy lost on detach: %+v", policy)
	}
}

func TestProfileNetworkRejectsIdentityChangesBeforeStart(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux profile runtimes")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	homeURL, homeControl := startControl(t)
	workURL, workControl := startControl(t)
	workControl.MagicDNSDomain = "work.ts.net"
	otherURL, _ := startControl(t)
	peer, _, _ := startServer(t, ctx, workURL, "peer")
	serveNetworkIdentity(t, peer, "work")
	primary, homeID, workID, homeKey, workKey, _ := savedNetworkFixture(t, ctx, homeURL, workURL)
	p, err := primary.NewProfileNetwork(ctx, workID)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for id, want := range map[ipn.ProfileID]key.NodePublic{homeID: homeKey, workID: workKey} {
		client, err := p.ProfileClient(id)
		if err != nil {
			t.Fatal(err)
		}
		before, err := client.GetPrefs(ctx)
		if err != nil {
			t.Fatal(err)
		}
		bad := before.Clone()
		bad.ControlURL = otherURL
		server, control := primary, homeControl
		if id == workID {
			server, control = p.children[id].server, workControl
		}
		for i, opts := range []ipn.Options{{UpdatePrefs: bad}, {AuthKey: "new-auth-key"}} {
			if err := client.Start(ctx, opts); err == nil {
				t.Fatal("changed pinned identity", id, i)
			}
			// Cached state and existing traffic cannot prove control survived.
			// Deliver a fresh DNS policy over the existing control stream.
			zone := fmt.Sprintf("update%d.example", i)
			control.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true, Routes: map[string][]*dnstype.Resolver{zone: {{Addr: "192.0.2.53"}}}})
			if err := tstest.WaitFor(3*time.Second, func() error {
				snapshot := server.lb.NetworkSnapshotReader()()
				if snapshot == nil || snapshot.NetMap == nil || snapshot.NetMap.DNS.Routes[zone] == nil {
					return errors.New("control update not received after rejected Start")
				}
				return nil
			}); err != nil {
				t.Fatal(id, i, err)
			}
		}
		after, err := client.GetPrefs(ctx)
		if err != nil || after.ControlURL != before.ControlURL {
			t.Fatal("rejected Start changed prefs", id, err)
		}
		if server.lb.NodeKey() != want || server.lb.State() != ipn.Running {
			t.Fatal("rejected Start interrupted existing identity", id)
		}
	}
	if err := tstest.WaitFor(5*time.Second, func() error { return readNetworkIdentity(ctx, p, "tcp4", "peer.work.ts.net:8080", "work") }); err != nil {
		t.Fatal(err)
	}
}

func TestProfileNetworkRestoresSelectionAfterOrdinarySwitch(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	homeURL, _ := startControl(t)
	workURL, _ := startControl(t)
	primary, homeID, workID, _, _, _ := savedNetworkFixture(t, ctx, homeURL, workURL)
	p, err := primary.NewProfileNetwork(ctx, workID)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if err := primary.lb.SwitchProfile(workID); err != nil {
		t.Fatal(err)
	}
	alone, err := primary.newProfileNetwork(ctx, true)
	if err != nil {
		t.Fatal("saved selection from another primary prevented startup", err)
	}
	if alone.config.Primary != workID || len(alone.pending) != 0 {
		t.Fatal("switch attached accounts that were not selected")
	}
	if err := alone.Close(); err != nil {
		t.Fatal(err)
	}
	if err := primary.lb.SwitchProfile(homeID); err != nil {
		t.Fatal(err)
	}
	restored, err := primary.newProfileNetwork(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if restored.config.Primary != homeID || !restored.pending[workID] {
		t.Fatal("original primary lost its explicit saved group")
	}
}

func TestProfileNetworkRejectsReusedSelectedID(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	homeURL, _ := startControl(t)
	workURL, _ := startControl(t)
	primary, _, workID, _, _, state := savedNetworkFixture(t, ctx, homeURL, workURL)
	p, err := primary.NewProfileNetwork(ctx, workID)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.persistClaims(); err != nil {
		t.Fatal(err)
	}
	original := p.config.Claims[workID].Created
	if original.IsZero() {
		t.Fatal("saved ownership omitted catalog creation identity")
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	dir := primary.Dir
	if err := primary.Close(); err != nil {
		t.Fatal(err)
	}
	stateStore, err := store.NewFileStore(logger.Discard, state)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := stateStore.ReadState(ipn.KnownProfilesStateKey)
	if err != nil {
		t.Fatal(err)
	}
	var catalog map[ipn.ProfileID]*ipn.LoginProfile
	if err := json.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	// Simulate an unavailable catalog entry replaced by a new login with the
	// same short ID. Metadata is enough to detect this before starting an engine.
	catalog[workID].Created = original.Add(time.Hour)
	catalog[workID].Name = "replacement-login"
	raw, err = json.Marshal(catalog)
	if err != nil {
		t.Fatal(err)
	}
	if err := stateStore.WriteState(ipn.KnownProfilesStateKey, raw); err != nil {
		t.Fatal(err)
	}
	primary = &Server{Dir: dir, Store: stateStore, Hostname: "client-home", ControlURL: homeURL, Logf: logger.Discard}
	defer primary.Close()
	if _, err := primary.Up(ctx); err != nil {
		t.Fatal(err)
	}
	pending, err := primary.newProfileNetwork(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	defer pending.Close()
	if err := pending.Connect(ctx, workID); !errors.Is(err, errProfileIdentityChanged) {
		t.Fatal("reused selected ID attached a different catalog identity", err)
	}
	if pending.children[workID] != nil || !pending.pending[workID] || !pending.config.Claims[workID].Created.Equal(original) {
		t.Fatal("rejected identity replaced retained ownership")
	}
	status, err := pending.Status()
	if err != nil || len(status.Profiles) != 2 || status.Profiles[1].Profile.Name != "" {
		t.Fatal("pending owner was relabeled as the replacement account", status, err)
	}
	lease, err := primary.lb.AcquireProfile(workID)
	if err != nil {
		t.Fatal("rejected attachment leaked its reservation", err)
	}
	lease.Close()
	if err := pending.Disconnect(workID); err != nil {
		t.Fatal(err)
	}
	if err := pending.Connect(ctx, workID); err != nil {
		t.Fatal("explicit detach did not permit selecting the replacement", err)
	}
	if err := pending.persistClaims(); err != nil {
		t.Fatal(err)
	}
	if pending.config.Claims[workID].Created.Equal(original) {
		t.Fatal("explicit replacement retained old ownership generation")
	}
}
