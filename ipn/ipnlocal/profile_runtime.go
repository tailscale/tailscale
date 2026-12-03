// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go4.org/netipx"
	"tailscale.com/control/controlclient"
	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/util/dnsname"
	"tailscale.com/wgengine/filter"
)

// ErrProfileInUse means an independent runtime owns the profile. Stop that
// runtime before switching into, deleting, logging out, or resetting it.
var ErrProfileInUse = errors.New("profile is in use by a network runtime")

// ProfileRuntime is a lease on a saved, non-current profile and a restricted
// StateStore for its backend. It uses the original preferences and node keys;
// it does not export or duplicate credentials. All catalog updates go through
// the owning LocalBackend. A runtime cannot access another profile's state or
// change the device's selected profile or machine key.
//
// This experimental interface supports Linux and Android. The caller must
// register the runtime's shutdown function before starting its backend, and
// close the lease when finished. Parent backend shutdown also closes leases.
type ProfileRuntime struct {
	parent *LocalBackend
	id     ipn.ProfileID
	key    ipn.StateKey
	closed atomic.Bool
	mu     sync.Mutex
	stop   func() error
	once   sync.Once
	err    error
}

// AcquireProfile reserves a saved profile without switching the current node.
// Only one independent runtime may own a profile at a time.
func (b *LocalBackend) AcquireProfile(id ipn.ProfileID) (*ProfileRuntime, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.shutdownCalled || b.profileRuntimesClosing {
		return nil, errors.New("backend is shutting down")
	}
	if envknob.GOOS() != "linux" && envknob.GOOS() != "android" {
		return nil, errors.New("profile runtimes currently require Linux or Android")
	}
	p, err := b.pm.ProfileByID(id)
	if err != nil {
		return nil, err
	}
	if id == "" || p.Key() == "" || id == b.pm.CurrentProfile().ID() || b.pm.profileHasWriter(id) {
		return nil, ErrProfileInUse
	}
	if b.pm.runtimes == nil {
		b.pm.runtimes = make(map[ipn.ProfileID]*ProfileRuntime)
	}
	r := &ProfileRuntime{parent: b, id: id, key: p.Key()}
	b.pm.runtimes[id] = r
	return r, nil
}

// HoldCurrentProfile prevents identity changes while a composed network uses
// the current backend. Preferences may still change. The release is idempotent.
func (b *LocalBackend) HoldCurrentProfile() (release func(), err error) {
	b.startMu.Lock()
	defer b.startMu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	id := b.pm.CurrentProfile().ID()
	if b.shutdownCalled || b.profileRuntimesClosing || id == "" || b.pm.profileInUse(id) {
		return nil, ErrProfileInUse
	}
	selection, err := b.profileNetworkConfigLocked()
	if err != nil {
		return nil, err
	}
	if b.pm.heldSelections == nil {
		b.pm.heldSelections = make(map[ipn.ProfileID][]ipn.ProfileID)
	}
	b.pm.heldSelections[id] = slices.Clone(selection.Secondary)
	if b.pm.heldProfiles == nil {
		b.pm.heldProfiles = make(map[ipn.ProfileID]int)
	}
	b.pm.heldControlRealm = profileControlRealm(b.pm.CurrentPrefs().ControlURL())
	if b.cc != nil && b.controlClientRealm != "" {
		b.pm.heldControlRealm = b.controlClientRealm
	}
	b.pm.heldProfiles[id]++
	return sync.OnceFunc(func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.pm.heldProfiles[id]--
		if b.pm.heldProfiles[id] == 0 {
			delete(b.pm.heldProfiles, id)
			delete(b.pm.heldSelections, id)
			b.pm.heldControlRealm = ""
		}
	}), nil
}

func (pm *profileManager) profileHasWriter(id ipn.ProfileID) bool {
	return id != "" && (pm.runtimes[id] != nil || pm.heldProfiles[id] > 0 || pm.pinnedProfile == id)
}

func (pm *profileManager) profileInUse(id ipn.ProfileID) bool {
	if pm.profileHasWriter(id) {
		return true
	}
	for _, selected := range pm.heldSelections {
		if slices.Contains(selected, id) {
			return true
		}
	}
	return false
}
func (pm *profileManager) checkProfilesUnused() error {
	for id, p := range pm.knownProfiles {
		if pm.checkProfileAccess(p) == nil && pm.profileInUse(id) {
			return ErrProfileInUse
		}
	}
	return nil
}

// PinnedProfileID identifies the only profile this store permits.
func (r *ProfileRuntime) PinnedProfileID() ipn.ProfileID { return r.id }

// SetCloseFunc registers the independent runtime's shutdown function. Shutdown
// is invoked without the parent's backend mutex held, avoiding lock inversion.
func (r *ProfileRuntime) SetCloseFunc(stop func() error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed.Load() {
		return errors.New("profile runtime is closed")
	}
	if stop == nil || r.stop != nil {
		return errors.New("profile shutdown function must be set once")
	}
	r.stop = stop
	return nil
}

// Close stops the runtime before releasing its profile reservation.
func (r *ProfileRuntime) Close() error {
	r.once.Do(func() {
		r.mu.Lock()
		r.closed.Store(true)
		stop := r.stop
		r.mu.Unlock()
		if stop != nil {
			r.err = stop()
		}
		r.parent.mu.Lock()
		delete(r.parent.pm.runtimes, r.id)
		r.parent.mu.Unlock()
	})
	return r.err
}

func (b *LocalBackend) closeProfileRuntimes() {
	b.mu.Lock()
	b.profileRuntimesClosing = true
	var runtimes []*ProfileRuntime
	for _, r := range b.pm.runtimes {
		runtimes = append(runtimes, r)
	}
	b.mu.Unlock()
	for _, r := range runtimes {
		if err := r.Close(); err != nil {
			b.logf("profile runtime shutdown: %v", err)
		}
	}
}

func (r *ProfileRuntime) profileLocked() (ipn.LoginProfileView, error) {
	if r.closed.Load() || r.parent.pm.runtimes[r.id] != r {
		return ipn.LoginProfileView{}, errors.New("profile runtime is closed")
	}
	p, ok := r.parent.pm.knownProfiles[r.id]
	if !ok {
		return ipn.LoginProfileView{}, errProfileNotFound
	}
	return p, nil
}

// ReadState implements ipn.StateStore with a single-profile catalog view.
func (r *ProfileRuntime) ReadState(k ipn.StateKey) ([]byte, error) {
	r.parent.mu.Lock()
	defer r.parent.mu.Unlock()
	p, err := r.profileLocked()
	if err != nil {
		return nil, err
	}
	read := func(key ipn.StateKey) ([]byte, error) {
		bs, err := r.parent.pm.store.ReadState(key)
		return bytes.Clone(bs), err
	}
	switch {
	case k == ipn.KnownProfilesStateKey:
		return json.Marshal(map[ipn.ProfileID]ipn.LoginProfileView{r.id: p})
	case k == ipn.CurrentProfileStateKey || k == ipn.ServerModeStartKey:
		return []byte(r.key), nil
	case k == ipn.MachineKeyStateKey || k == r.key || strings.HasPrefix(string(k), string(r.key)+"||"):
		return read(k)
	case strings.HasPrefix(string(k), "profile-") || strings.HasPrefix(string(k), "_current/") || k == ipn.LegacyGlobalDaemonStateKey:
		return nil, ipn.ErrStateNotExist
	default:
		return read(r.key + "||" + k)
	}
}

// WriteState persists only this profile's state. Updating its catalog record is
// serialized with all mutations to the parent's profile manager.
func (r *ProfileRuntime) WriteState(k ipn.StateKey, v []byte) error {
	r.parent.mu.Lock()
	defer r.parent.mu.Unlock()
	p, err := r.profileLocked()
	if err != nil {
		return err
	}
	switch {
	case k == ipn.KnownProfilesStateKey:
		var profiles map[ipn.ProfileID]ipn.LoginProfile
		if err := json.Unmarshal(v, &profiles); err != nil {
			return err
		}
		next, ok := profiles[r.id]
		if !ok || len(profiles) != 1 || next.ID != r.id || next.Key != r.key || next.LocalUserID != p.LocalUserID() || next.ControlURL != p.ControlURL() {
			return ErrProfileInUse
		}
		r.parent.pm.knownProfiles[r.id] = next.View()
		if err := r.parent.pm.writeKnownProfiles(); err != nil {
			r.parent.pm.knownProfiles[r.id] = p
			return err
		}
		return nil
	case k == ipn.CurrentProfileStateKey || k == ipn.ServerModeStartKey:
		if len(v) == 0 || bytes.Equal(v, []byte(r.key)) {
			return nil
		}
		return ErrProfileInUse
	case k == ipn.MachineKeyStateKey:
		old, err := r.parent.pm.store.ReadState(k)
		if err == nil && bytes.Equal(old, v) {
			return nil
		}
		return ErrProfileInUse
	case k == r.key:
		if v == nil {
			return ErrProfileInUse
		}
		return r.parent.pm.store.WriteState(k, v)
	case strings.HasPrefix(string(k), string(r.key)+"||"):
		return r.parent.pm.store.WriteState(k, v)
	case strings.HasPrefix(string(k), "profile-") || strings.HasPrefix(string(k), "_current/") || k == ipn.LegacyGlobalDaemonStateKey:
		return fmt.Errorf("profile state %q: %w", k, ErrProfileInUse)
	default:
		return r.parent.pm.store.WriteState(r.key+"||"+k, v)
	}
}

// ProfileNetworkConfig records the explicit set of attached profile IDs and the
// preferred identity for conflicting literal IPs. It contains no credentials.
type ProfileNetworkConfig struct {
	Primary   ipn.ProfileID                          `json:"primary"`
	Secondary []ipn.ProfileID                        `json:"secondary"`
	Preferred ipn.ProfileID                          `json:"preferred"`
	Claims    map[ipn.ProfileID]ProfileNetworkClaims `json:"claims,omitempty"`
}

// ProfileNetworkClaims contains DNS and IP ownership retained for a selected
// app profile that becomes unavailable. It contains no authentication data.
type ProfileNetworkClaims struct {
	Created   time.Time      `json:"created,omitzero"`
	Routes    []netip.Prefix `json:"routes,omitempty"`
	Magic     dnsname.FQDN   `json:"magic,omitempty"`
	DNSRoutes []dnsname.FQDN `json:"dnsRoutes,omitempty"`
	DNSHosts  []dnsname.FQDN `json:"dnsHosts,omitempty"`
	Search    []dnsname.FQDN `json:"search,omitempty"`
	RoutedDNS []netip.Addr   `json:"routedDNS,omitempty"`
}

const profileNetworkStateKey ipn.StateKey = "_profile-network"

// ProfileNetworkConfig reads saved network selection for the current profile.
func (b *LocalBackend) ProfileNetworkConfig() (ProfileNetworkConfig, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.profileNetworkConfigLocked()
}

func (b *LocalBackend) profileNetworkConfigLocked() (ProfileNetworkConfig, error) {
	var c ProfileNetworkConfig
	profile := b.pm.CurrentProfile()
	id := profile.ID()
	bs, err := b.pm.store.ReadState(profileNetworkKey(profile))
	if errors.Is(err, ipn.ErrStateNotExist) {
		// Migrate the old selection when its original primary next opens it.
		bs, err = b.pm.store.ReadState(profileNetworkStateKey)
	}
	if errors.Is(err, ipn.ErrStateNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(bs, &c)
	if c.Primary != id {
		return ProfileNetworkConfig{}, err
	}
	return c, err
}

// SaveProfileNetworkConfig validates profile access before persisting selection.
func (b *LocalBackend) SaveProfileNetworkConfig(c ProfileNetworkConfig) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.shutdownCalled || b.profileRuntimesClosing {
		return errors.New("backend is shutting down")
	}
	if c.Primary == "" || c.Primary != b.pm.CurrentProfile().ID() {
		return errProfileNotFound
	}
	ids := append([]ipn.ProfileID{c.Primary}, c.Secondary...)
	seen := map[ipn.ProfileID]bool{}
	for _, id := range ids {
		if seen[id] {
			return errors.New("duplicate network profile")
		}
		if _, err := b.pm.ProfileByID(id); err != nil {
			// A previously selected profile can disappear while the app is
			// stopped. Preserve its cached ownership until explicit removal.
			_, retained := c.Claims[id]
			if !errors.Is(err, errProfileNotFound) || !retained || id == c.Primary {
				return err
			}
			old, readErr := b.profileNetworkConfigLocked()
			if readErr != nil {
				return readErr
			}
			if !slices.Contains(old.Secondary, id) {
				return err
			}
		}
		seen[id] = true
	}
	if !seen[c.Preferred] {
		return errors.New("preferred profile must be attached")
	}
	bs, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := ipn.WriteState(b.pm.store, profileNetworkKey(b.pm.CurrentProfile()), bs); err != nil {
		return err
	}
	if b.pm.heldProfiles[c.Primary] > 0 {
		b.pm.heldSelections[c.Primary] = slices.Clone(c.Secondary)
	}
	return nil
}

func profileNetworkKey(primary ipn.LoginProfileView) ipn.StateKey {
	// Profile IDs are short and can be reused after deleting a login.
	var ts int64
	if created := primary.Created(); !created.IsZero() {
		ts = created.UnixNano()
	}
	return ipn.StateKey(fmt.Sprintf("%s-%s-%x", profileNetworkStateKey, primary.ID(), ts))
}

// SwitchProfileNetworkPrimary promotes a selected secondary after the caller
// has closed its composition and blocked forwarding. It preserves membership,
// cached ownership and the overlap preference. Selection is written under the
// new primary before switching the backend, so a process restart cannot restore
// that identity without its selected tailnets. Errors can occur after identity
// selection (as with SwitchProfile); callers must remain blocked until a fresh
// composition succeeds. Credentials are neither moved nor copied.
func (b *LocalBackend) SwitchProfileNetworkPrimary(id ipn.ProfileID) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.shutdownCalled || b.profileRuntimesClosing {
		return errors.New("backend is shutting down")
	}
	if err := b.pm.checkProfilesUnused(); err != nil {
		return err
	}
	c, err := b.profileNetworkConfigLocked()
	if err != nil {
		return err
	}
	if c.Primary == "" || !slices.Contains(c.Secondary, id) {
		return errors.New("new primary must be a selected secondary")
	}
	p, err := b.pm.ProfileByID(id)
	if err != nil {
		return err
	}
	if claims, ok := c.Claims[id]; ok && !claims.Created.Equal(p.Created()) {
		return errors.New("selected profile identity changed")
	}
	prefs, err := b.pm.ProfilePrefs(id)
	if err != nil {
		return err
	}
	if !prefs.Valid() || prefs.LoggedOut() || p.NodeID() == "" {
		return errors.New("sign in to the new primary first")
	}
	old := c.Primary
	c.Primary = id
	c.Secondary = slices.Clone(c.Secondary)
	for i, secondary := range c.Secondary {
		if secondary == id {
			c.Secondary[i] = old
		}
	}
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := ipn.WriteState(b.pm.store, profileNetworkKey(p), data); err != nil {
		return err
	}
	return b.switchProfileNetworkAccountLocked(p, prefs)
}

// SwitchProfileNetworkAccount switches to another saved account and its own
// explicit network selection. Unlike promotion, it does not copy membership or
// preference from the current selection. Close all profile runtimes first.
func (b *LocalBackend) SwitchProfileNetworkAccount(id ipn.ProfileID) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.shutdownCalled || b.profileRuntimesClosing {
		return errors.New("backend is shutting down")
	}
	if err := b.pm.checkProfilesUnused(); err != nil {
		return err
	}
	p, err := b.pm.ProfileByID(id)
	if err != nil {
		return err
	}
	prefs, err := b.pm.ProfilePrefs(id)
	if err != nil {
		return err
	}
	if !prefs.Valid() || prefs.LoggedOut() || p.NodeID() == "" {
		return errors.New("sign in to this account first")
	}
	return b.switchProfileNetworkAccountLocked(p, prefs)
}

// CheckProfileNetworkAccount validates a saved account without selecting it or
// opening an engine. The optional check runs under the backend lock and must
// only inspect the preferences, without I/O or calls back into the backend.
func (b *LocalBackend) CheckProfileNetworkAccount(id ipn.ProfileID, check func(ipn.PrefsView) error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, err := b.pm.ProfileByID(id)
	if err != nil {
		return err
	}
	prefs, err := b.pm.ProfilePrefs(id)
	if err != nil {
		return err
	}
	if !prefs.Valid() || prefs.LoggedOut() || p.NodeID() == "" {
		return errors.New("sign in to this account first")
	}
	if check != nil {
		return check(prefs)
	}
	return nil
}

func (b *LocalBackend) switchProfileNetworkAccountLocked(p ipn.LoginProfileView, prefs ipn.PrefsView) error {
	// The VPN's running intent follows the operation, not the account's last
	// single-profile session. All runtime writers were released above.
	if prefs.WantRunning() != b.pm.CurrentPrefs().WantRunning() {
		next := prefs.AsStruct()
		next.WantRunning = b.pm.CurrentPrefs().WantRunning()
		if err := b.pm.writePrefsToStore(p.Key(), next.View()); err != nil {
			return err
		}
	}
	return b.switchProfileLocked(p.ID())
}

// SetProfileNetworkHandler installs an experimental profile coordinator. LocalAPI
// enforces profile permissions before dispatching requests to this handler.
func (b *LocalBackend) SetProfileNetworkHandler(h http.Handler) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.profileNetworkHandler = h
}
func (b *LocalBackend) ProfileNetworkHandler() http.Handler {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.profileNetworkHandler
}

// CreateRuntimeProfile saves a new, logged-out profile for interactive login in
// an independent runtime, without switching the current profile or its node.
// The profile has an ID and state key immediately, so a [ProfileRuntime] can
// own it before authentication. It has no NodeID until login completes; see
// [LocalBackend.DeleteUnauthenticatedProfiles] for abandoned logins.
func (b *LocalBackend) CreateRuntimeProfile(controlURL string) (ipn.ProfileID, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.shutdownCalled || b.profileRuntimesClosing {
		return "", errors.New("backend is shutting down")
	}
	if envknob.GOOS() != "linux" && envknob.GOOS() != "android" {
		return "", errors.New("profile runtimes currently require Linux or Android")
	}
	if controlURL == "" {
		controlURL = b.pm.CurrentPrefs().ControlURL()
	}
	if controlURL == "" {
		controlURL = ipn.DefaultControlURL
	}
	prefs := ipn.NewPrefs()
	// The runtime store rejects ControlURL changes, so set it explicitly
	// instead of relying on the first-up default.
	prefs.ControlURL = controlURL
	prefs.WantRunning = false
	prefs.LoggedOut = true
	id, key := newUnusedID(b.pm.knownProfiles)
	lp := &ipn.LoginProfile{ID: id, Key: key, ControlURL: controlURL, LocalUserID: b.pm.currentUserID, Created: b.clock.Now()}
	if err := b.pm.writePrefsToStore(key, prefs.View()); err != nil {
		return "", err
	}
	b.pm.knownProfiles[id] = lp.View()
	if err := b.pm.writeKnownProfiles(); err != nil {
		delete(b.pm.knownProfiles, id)
		b.pm.store.WriteState(key, nil)
		return "", err
	}
	return id, nil
}

// DiscardTemporaryProfile expires the node registered during an unfinished
// interactive login. The pinned runtime must still be alive. On failure it
// preserves the candidate credentials for cleanup.
func (b *LocalBackend) DiscardTemporaryProfile(ctx context.Context) error {
	b.mu.Lock()
	cc, ok := b.cc.(*controlclient.Auto)
	pinned := b.pm.pinnedProfile != ""
	b.mu.Unlock()
	if !pinned || !ok {
		return errors.New("temporary profile control client is unavailable")
	}
	creds, err := cc.DiscardTemporaryLogin(ctx)
	if err == nil || !creds.Valid() || creds.PrivateNodeKey().IsZero() {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	prefs := b.pm.CurrentPrefs().AsStruct()
	prefs.WantRunning = false
	if prefs.Persist == nil || prefs.Persist.PrivateNodeKey.IsZero() {
		prefs.Persist = creds.AsStruct()
	}
	return errors.Join(err, b.pm.setProfilePrefsNoPermCheck(b.pm.CurrentProfile(), prefs.View()))
}

// DeleteUnauthenticatedProfiles removes unused saved profiles that never
// completed login, such as an interactive runtime login abandoned by an app
// restart. Normal profiles are only saved once they have a node, so this
// never removes a profile that has been authenticated.
func (b *LocalBackend) DeleteUnauthenticatedProfiles() (deleted []ipn.ProfileID, _ error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.shutdownCalled || b.profileRuntimesClosing {
		return nil, errors.New("backend is shutting down")
	}
	var errs []error
	for id, p := range b.pm.knownProfiles {
		if p.NodeID() != "" || p.UserProfile().LoginName() != "" || id == b.pm.CurrentProfile().ID() || b.pm.profileInUse(id) {
			continue
		}
		prefs, err := b.pm.profilePrefs(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if creds := prefs.Persist(); creds.Valid() && !creds.PrivateNodeKey().IsZero() {
			continue
		}
		if err := b.pm.deleteProfileNoPermCheck(p); err != nil {
			errs = append(errs, err)
			continue
		}
		deleted = append(deleted, id)
	}
	return deleted, errors.Join(errs...)
}

func (b *LocalBackend) checkHeldControlRealmLocked() error {
	if !b.pm.profileInUse(b.pm.CurrentProfile().ID()) {
		return nil
	}
	if b.heldControlRealmError != nil {
		return b.heldControlRealmError
	}
	prefs := b.pm.CurrentPrefs()
	realm := b.pm.heldControlRealm
	if realm == "" && prefs.Valid() {
		realm = profileControlRealm(prefs.ControlURL())
	}
	if !prefs.Valid() || realm == prefs.ControlURLOrDefault(b.polc) {
		return nil
	}
	b.heldControlRealmError = fmt.Errorf("held profile control server changed; stop the composed network before repairing this profile: %w", ErrProfileInUse)
	b.blockEngineUpdatesLocked(true)
	b.enterStateLocked(ipn.Stopped)
	none := filter.NewAllowNone(b.logf, &netipx.IPSet{})
	b.setFilter(none)
	b.e.SetJailedFilter(none)
	message := b.heldControlRealmError.Error()
	b.sendLocked(ipn.Notify{ErrMessage: &message})
	return b.heldControlRealmError
}
