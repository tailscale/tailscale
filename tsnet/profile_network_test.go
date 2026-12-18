// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsnet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/store"
	"tailscale.com/tstest"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// The fixture uses synthetic identities enrolled with two local controls. It
// creates a saved multi-profile catalog before starting the backend under test;
// no production profile data or credentials are read or copied.
func savedNetworkFixture(t *testing.T, ctx context.Context, homeURL, workURL string) (*Server, ipn.ProfileID, ipn.ProfileID, key.NodePublic, key.NodePublic, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	homeStore, err := store.NewFileStore(logger.Discard, path)
	if err != nil {
		t.Fatal(err)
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
	bs, _ := json.Marshal(catalog)
	if err := homeStore.WriteState(wp.Key, prefs); err != nil {
		t.Fatal(err)
	}
	if err := homeStore.WriteState(ipn.KnownProfilesStateKey, bs); err != nil {
		t.Fatal(err)
	}
	primary := &Server{Dir: homeDir, Store: homeStore, Hostname: "client-home", ControlURL: homeURL}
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
	if status.Overlaps[0].Selected != homeID || len(status.Profiles[1].Addresses) == 0 || status.Profiles[1].MagicDNSSuffix != "work.ts.net" {
		t.Fatalf("overlap selection or member details: %+v", status)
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
	if status, _ := p.Status(); status.Overlaps[0].Selected != workID {
		t.Fatalf("overlap selection after preference: %+v", status.Overlaps)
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
	statusAndRebind := make(chan error, 1)
	go func() {
		_, err := p.Status()
		p.Rebind()
		statusAndRebind <- err
	}()
	select {
	case err := <-statusAndRebind:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pending attach blocked status or rebind")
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

// A new account logs in through its own runtime while the primary keeps its
// node, profile and DNS. Duplicates and abandoned logins leave no profile.
func TestProfileNetworkInteractiveLogin(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux profile runtimes")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	homeURL, _ := startControl(t)
	workURL, _ := startControl(t)
	newURL, newControl := startControl(t)
	newControl.RequireAuth = true
	newControl.AllNodesSameUser = true // a second login is the same account
	var holdRegister atomic.Bool
	newControl.MaybeRejectRequest = func(r *http.Request) (int, string, string) {
		if r.URL.Path == "/machine/register" && holdRegister.Load() {
			<-r.Context().Done()
			return http.StatusServiceUnavailable, "", ""
		}
		return 0, "", ""
	}
	approvalURL, approvalControl := startControl(t)
	approvalControl.RequireMachineAuth = true
	envknob.SetenvForTest(t, "TS_DEBUG_REGISTER", "true")
	primary, homeID, _, homeKey, _, _ := savedNetworkFixture(t, ctx, homeURL, workURL)
	var configured sync.Map
	var logs sync.Mutex
	var runtimeLog, console bytes.Buffer
	oldLog := log.Writer()
	log.SetOutput(logWriterFunc(func(b []byte) (int, error) {
		logs.Lock()
		defer logs.Unlock()
		return console.Write(b)
	}))
	defer log.SetOutput(oldLog)
	p, err := NewAppProfileNetwork(ctx, ctx, primary.lb, primary.sys, AppProfileOptions{Logf: func(format string, args ...any) {
		logs.Lock()
		defer logs.Unlock()
		fmt.Fprintf(&runtimeLog, format+"\n", args...)
	}, ConfigureBackend: func(v ipn.LoginProfileView, lb *ipnlocal.LocalBackend) error {
		if lb.State() != ipn.NoState {
			return errors.New("configured after start")
		}
		configured.Store(v.ID(), true)
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	login := func() (*ProfileOnboarding, string) {
		t.Helper()
		o, err := p.BeginLogin(newURL)
		if err != nil {
			t.Fatal(err)
		}
		id := o.State().Profile
		if _, ok := configured.Load(id); !ok {
			t.Fatal("login runtime was not configured before start")
		}
		var url string
		if err := tstest.WaitFor(20*time.Second, func() error {
			s := o.State()
			if s.Phase != OnboardingNeedsLogin || s.AuthURL == "" {
				return fmt.Errorf("phase %v", s.Phase)
			}
			url = s.AuthURL
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if primary.lb.CurrentProfile().ID() != homeID {
			t.Fatal("login switched the primary profile")
		}
		return o, url
	}
	wait := func(o *ProfileOnboarding) ProfileOnboardingState {
		t.Helper()
		select {
		case <-o.Done():
		case <-ctx.Done():
			t.Fatal("login did not finish")
		}
		return o.State()
	}
	saved := func(id ipn.ProfileID) bool {
		for _, v := range primary.lb.ListProfiles() {
			if v.ID() == id {
				return true
			}
		}
		return false
	}

	o, url := login()
	// Keep the browser login pending through the old five-second console
	// print interval. TS_DEBUG_REGISTER exercises both debug message paths.
	timer := time.NewTimer(5500 * time.Millisecond)
	select {
	case <-timer.C:
	case <-ctx.Done():
		timer.Stop()
		t.Fatal(ctx.Err())
	}
	logs.Lock()
	sawURL := strings.Contains(runtimeLog.String(), url) || strings.Contains(console.String(), url)
	sawDebug := strings.Contains(runtimeLog.String(), "RegisterResponse")
	sawProfile := strings.Contains(runtimeLog.String(), "[profile "+string(o.State().Profile)+"] ")
	logs.Unlock()
	if sawURL || !sawDebug {
		t.Fatalf("login URL in a log sink=%t, registration diagnostics exercised=%t", sawURL, sawDebug)
	}
	if !sawProfile {
		t.Fatal("secondary diagnostics did not identify their local profile")
	}
	if !newControl.CompleteAuth(url) {
		t.Fatal("auth URL unknown to control")
	}
	if s := wait(o); s.Phase != OnboardingAttached || s.AuthURL != "" {
		t.Fatalf("login: %+v", s)
	}
	id := o.State().Profile
	st, err := p.Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Profiles) != 2 || st.Profiles[1].Profile.ID != id || st.Profiles[1].State != ipn.Running || st.Profiles[1].Profile.UserProfile.LoginName == "" {
		t.Fatalf("status after login: %+v", st)
	}
	if primary.lb.CurrentProfile().ID() != homeID || primary.lb.NodeKey() != homeKey || st.Primary != homeID {
		t.Fatal("login changed the primary identity")
	}
	if c, _ := primary.lb.ProfileNetworkConfig(); len(c.Secondary) != 1 || c.Secondary[0] != id {
		t.Fatalf("selection not saved: %+v", c)
	}

	assertExpired := func(control *testcontrol.Server, want int) {
		t.Helper()
		count := 0
		for _, node := range control.AllNodes() {
			if !node.KeyExpiry.IsZero() && node.KeyExpiry.Before(time.Now()) {
				count++
			}
		}
		if count != want {
			t.Fatalf("control retained temporary registrations: expired=%d, want %d", count, want)
		}
	}

	// The same account again is reported and removed, keeping the original.
	o, url = login()
	newControl.CompleteAuth(url)
	if s := wait(o); s.Phase != OnboardingFailed || !strings.Contains(s.Error, "already saved") || saved(s.Profile) || !saved(id) {
		t.Fatalf("duplicate login: %+v", s)
	}

	assertExpired(newControl, 1)

	o, _ = login()
	o.Cancel()
	if s := o.State(); s.Phase != OnboardingCanceled || saved(s.Profile) {
		t.Fatalf("canceled login: %+v", s)
	}
	assertExpired(newControl, 2)
	p.DismissOnboarding(o.State().Profile)
	if len(p.Onboarding()) != 2 {
		t.Fatalf("onboarding states: %+v", p.Onboarding())
	}

	approval, err := p.BeginLogin(approvalURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := tstest.WaitFor(6*time.Second, func() error {
		if s := approval.State(); s.Phase != OnboardingNeedsApproval {
			return fmt.Errorf("approval phase: %s", s.Phase)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	approval.Cancel()
	assertExpired(approvalControl, 1)
	if saved(approval.State().Profile) {
		t.Fatal("canceled approval left its local profile")
	}

	o, _ = login()
	holdRegister.Store(true)
	o.Cancel()
	holdRegister.Store(false)
	if s := o.State(); s.Phase != OnboardingCanceled || !strings.Contains(s.Error, "retained for cleanup") || !saved(s.Profile) {
		t.Fatalf("failed cleanup lost retained credentials: %+v", s)
	}
	assertExpired(newControl, 2)
	if _, err := primary.lb.DeleteUnauthenticatedProfiles(); err != nil {
		t.Fatal(err)
	}
	if !saved(o.State().Profile) {
		t.Fatal("startup cleanup removed retained temporary-node credentials")
	}
}

type logWriterFunc func([]byte) (int, error)

func (f logWriterFunc) Write(b []byte) (int, error) { return f(b) }

func TestProfileNetworkUnavailableClaims(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	homeURL, homeControl := startControl(t)
	homeControl.MagicDNSDomain = "home.ts.net"
	workURL, workControl := startControl(t)
	workControl.MagicDNSDomain = "work.ts.net"
	thirdURL, _ := startControl(t)
	home, ip, _ := startServer(t, ctx, homeURL, "peer")
	_, _, _ = startServer(t, ctx, workURL, "peer")
	serveNetworkIdentity(t, home, "home")
	primary, _, workID, _, _, _ := savedNetworkFixture(t, ctx, homeURL, workURL)
	p, err := NewAppProfileNetwork(ctx, ctx, primary.lb, primary.sys, AppProfileOptions{}, workID)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.SetPreferred(workID); err != nil {
		t.Fatal(err)
	}
	child := p.children[workID].server
	if _, err := child.lb.EditPrefs(&ipn.MaskedPrefs{WantRunningSet: true, Prefs: ipn.Prefs{WantRunning: false}}); err != nil {
		t.Fatal(err)
	}
	if err := tstest.WaitFor(5*time.Second, func() error {
		if child.lb.State() == ipn.Running {
			return errors.New("secondary still running")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	third, err := p.BeginLogin(thirdURL)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-third.Done():
	case <-ctx.Done():
		t.Fatal("third identity did not attach")
	}
	if s := third.State(); s.Phase != OnboardingAttached {
		t.Fatalf("third identity failed to attach: %s %s", s.Phase, s.Error)
	}
	checkClaims := func(p *ProfileNetwork) {
		t.Helper()
		n, err := p.source()
		if err != nil {
			t.Fatal(err)
		}
		claim := n.IPRoute(ip)
		if claim.Selected.ProfileID != workID || claim.Selected.Running {
			t.Fatalf("offline literal IP ownership changed: %+v", claim)
		}
		if _, err := p.QueryDNS(ctx, "peer.work.ts.net.", dnsmessage.TypeA); err == nil {
			t.Fatal("offline DNS claim accepted by another resolver")
		}
		if err := readNetworkIdentity(ctx, p, "tcp4", "peer.home.ts.net:8080", "home"); err != nil {
			t.Fatal("offline secondary blocked primary name-bound connection", err)
		}
	}
	checkClaims(p)
	if err := p.Disconnect(third.State().Profile); err != nil {
		t.Fatal(err)
	}
	checkClaims(p)
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}

	// Restore a saved profile in the state produced when sign-in is required.
	// Its synthetic state is edited only while the lease is released.
	workView, err := p.profileView(workID)
	if err != nil {
		t.Fatal(err)
	}
	bs, err := primary.Store.ReadState(workView.Key())
	if err != nil {
		t.Fatal(err)
	}
	prefs := ipn.NewPrefs()
	if err := ipn.PrefsFromBytes(bs, prefs); err != nil {
		t.Fatal(err)
	}
	prefs.LoggedOut = true
	if err := primary.Store.WriteState(workView.Key(), prefs.ToBytes()); err != nil {
		t.Fatal(err)
	}
	needsLogin, err := NewAppProfileNetwork(ctx, ctx, primary.lb, primary.sys, AppProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer needsLogin.Close()
	if err := tstest.WaitFor(5*time.Second, func() error {
		st, err := needsLogin.Status()
		if err != nil {
			return err
		}
		if st.Profiles[1].State != ipn.NeedsLogin || st.Profiles[1].Error == "" {
			return fmt.Errorf("waiting for sign-in status: %+v", st.Profiles[1])
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	checkClaims(needsLogin)
	if err := needsLogin.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate a previously saved profile disappearing while the app was down.
	if err := primary.lb.DeleteProfile(workID); err != nil {
		t.Fatal(err)
	}
	restored, err := NewAppProfileNetwork(ctx, ctx, primary.lb, primary.sys, AppProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	checkClaims(restored)
	st, err := restored.Status()
	if err != nil || len(st.Profiles) != 2 || st.Profiles[1].Profile.ID != workID || st.Profiles[1].Error == "" {
		t.Fatalf("unavailable profile status: %+v %v", st, err)
	}
	if err := restored.Disconnect(workID); err != nil {
		t.Fatal(err)
	}
	if err := readNetworkIdentity(ctx, restored, "tcp4", netip.AddrPortFrom(ip, 8080).String(), "home"); err != nil {
		t.Fatal("explicit removal did not release claims", err)
	}
	if err := restored.Close(); err != nil {
		t.Fatal(err)
	}
	if err := primary.lb.SwitchProfile(third.State().Profile); err != nil {
		t.Fatal(err)
	}
	if c, err := primary.lb.ProfileNetworkConfig(); err != nil || c.Primary != "" {
		t.Fatalf("new primary inherited another profile's selection: %+v %v", c, err)
	}
}

// Real encrypted engines keep their saved identities and IP preference when
// another selected account becomes the app's primary backend. Neither the
// control connection nor the DNS/route composition is borrowed across accounts.
func TestProfileNetworkPrimaryReconnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	homeURL, _ := startControl(t)
	workURL, _ := startControl(t)
	home, homeIP, _ := startServer(t, ctx, homeURL, "peer-home")
	work, workIP, _ := startServer(t, ctx, workURL, "peer-work")
	if homeIP != workIP {
		t.Fatal("fixture requires overlapping addresses")
	}
	serveNetworkIdentity(t, home, "home")
	serveNetworkIdentity(t, work, "work")
	primary, homeID, workID, homeKey, workKey, _ := savedNetworkFixture(t, ctx, homeURL, workURL)
	p, err := NewAppProfileNetwork(ctx, ctx, primary.lb, primary.sys, AppProfileOptions{}, workID)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.SetPreferred(homeID); err != nil {
		t.Fatal(err)
	}
	literal := net.JoinHostPort(homeIP.String(), "8080")
	if err := tstest.WaitFor(8*time.Second, func() error { return readNetworkIdentity(ctx, p, "tcp", literal, "home") }); err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if err := primary.lb.SwitchProfileNetworkPrimary(workID); err != nil {
		t.Fatal(err)
	}
	restored, err := NewAppProfileNetwork(ctx, ctx, primary.lb, primary.sys, AppProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if primary.lb.NodeKey() != workKey || restored.children[homeID].server.lb.NodeKey() != homeKey {
		t.Fatal("saved identities changed")
	}
	st, err := restored.Status()
	if err != nil || st.Primary != workID || st.Preferred != homeID || len(st.Profiles) != 2 {
		t.Fatalf("status: %+v %v", st, err)
	}
	for _, proto := range []string{"tcp", "udp"} {
		if err := tstest.WaitFor(8*time.Second, func() error { return readNetworkIdentity(ctx, restored, proto, literal, "home") }); err != nil {
			t.Fatal(err)
		}
	}
	if err := restored.SetPreferred(workID); err != nil {
		t.Fatal(err)
	}
	for _, proto := range []string{"tcp", "udp"} {
		if err := tstest.WaitFor(8*time.Second, func() error { return readNetworkIdentity(ctx, restored, proto, literal, "work") }); err != nil {
			t.Fatal(err)
		}
	}
}

// A saved-account switch restores that account's own network instead of
// inheriting the old group's DNS and route members. Returning restores the
// original explicit group with the same saved encrypted identities.
func TestProfileNetworkSavedSelectionDNSAndRouteRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	homeURL, hc := startControl(t)
	hc.MagicDNSDomain = "home.ts.net"
	workURL, wc := startControl(t)
	wc.MagicDNSDomain = "work.ts.net"
	home, homeIP, _ := startServer(t, ctx, homeURL, "peer")
	work, workIP, _ := startServer(t, ctx, workURL, "peer")
	if homeIP != workIP {
		t.Fatal("fixture requires overlapping route claims")
	}
	serveNetworkIdentity(t, home, "home")
	serveNetworkIdentity(t, work, "work")
	primary, homeID, workID, homeKey, workKey, _ := savedNetworkFixture(t, ctx, homeURL, workURL)
	pair, err := NewAppProfileNetwork(ctx, ctx, primary.lb, primary.sys, AppProfileOptions{}, workID)
	if err != nil {
		t.Fatal(err)
	}
	if err := pair.SetPreferred(homeID); err != nil {
		t.Fatal(err)
	}
	if err := readNetworkIdentity(ctx, pair, "tcp", "peer.home.ts.net:8080", "home"); err != nil {
		t.Fatal(err)
	}
	if err := pair.Close(); err != nil {
		t.Fatal(err)
	}
	if err := primary.lb.SwitchProfileNetworkAccount(workID); err != nil {
		t.Fatal(err)
	}
	lone, err := NewAppProfileNetwork(ctx, ctx, primary.lb, primary.sys, AppProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(lone.network.Load().members) != 1 || lone.config.Primary != workID || len(lone.config.Secondary) != 0 {
		t.Fatal("new selection inherited old group")
	}
	if _, exists := lone.config.Claims[homeID]; exists {
		t.Fatal("old selection DNS/route ownership crossed selections")
	}
	route := lone.network.Load().IPRoute(workIP)
	if len(route.Candidates) != 1 || route.Selected.Member != 0 || primary.lb.NodeKey() != workKey {
		t.Fatalf("wrong selected route/identity: %+v", route)
	}
	for _, proto := range []string{"tcp", "udp"} {
		if err := tstest.WaitFor(8*time.Second, func() error { return readNetworkIdentity(ctx, lone, proto, "peer.work.ts.net:8080", "work") }); err != nil {
			t.Fatal(err)
		}
	}
	if err := lone.Close(); err != nil {
		t.Fatal(err)
	}
	if err := primary.lb.SwitchProfileNetworkAccount(homeID); err != nil {
		t.Fatal(err)
	}
	restored, err := NewAppProfileNetwork(ctx, ctx, primary.lb, primary.sys, AppProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if restored.config.Primary != homeID || len(restored.config.Secondary) != 1 || restored.config.Secondary[0] != workID || restored.config.Preferred != homeID {
		t.Fatalf("old selection was not restored: %+v", restored.config)
	}
	if primary.lb.NodeKey() != homeKey || restored.children[workID].server.lb.NodeKey() != workKey {
		t.Fatal("saved identities changed")
	}
	for name, want := range map[string]string{"peer.home.ts.net:8080": "home", "peer.work.ts.net:8080": "work"} {
		if err := tstest.WaitFor(8*time.Second, func() error { return readNetworkIdentity(ctx, restored, "tcp", name, want) }); err != nil {
			t.Fatal(err)
		}
	}
	if route := restored.network.Load().IPRoute(homeIP); len(route.Candidates) != 2 {
		t.Fatalf("original route claims missing: %+v", route)
	}
}
