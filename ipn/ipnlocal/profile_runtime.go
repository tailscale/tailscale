// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"bytes"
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
	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/types/appctype"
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
// This experimental interface currently supports Linux only. The caller must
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
	if envknob.GOOS() != "linux" {
		return nil, errors.New("profile runtimes currently require Linux")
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
// the current backend. It also protects its selected accounts, including those
// awaiting restoration. Preferences may still change. The release is idempotent.
func (b *LocalBackend) HoldCurrentProfile() (release func(), err error) {
	b.startMu.Lock()
	defer b.startMu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	id := b.pm.CurrentProfile().ID()
	if b.shutdownCalled || b.profileRuntimesClosing || id == "" || b.pm.profileInUse(id) {
		return nil, ErrProfileInUse
	}
	selection, err := b.pm.profileNetworkConfig(b.pm.CurrentProfile())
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

// profileHasWriter excludes selection holds: an explicitly selected, pending
// account may still acquire its one runtime writer during restoration.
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
		if !ok || len(profiles) != 1 || next.ID != r.id || next.Key != r.key ||
			next.LocalUserID != p.LocalUserID() || !next.Created.Equal(p.Created()) ||
			profileControlRealm(next.ControlURL) != profileControlRealm(p.ControlURL()) {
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
	Primary   ipn.ProfileID                         `json:"primary"`
	Secondary []ipn.ProfileID                       `json:"secondary"`
	Preferred ipn.ProfileID                         `json:"preferred"`
	Claims    map[ipn.ProfileID]ProfileNetworkClaim `json:"claims,omitempty"`
}

// ProfileNetworkClaim persists only public route/DNS ownership for fail-closed
// restart restoration; it contains no authentication material.
type ProfileNetworkClaim struct {
	Created    time.Time      `json:"created,omitzero"`
	Routes     []netip.Prefix `json:"routes"`
	Domains    []string       `json:"domains"`
	Hosts      []string       `json:"hosts"`
	Magic      string         `json:"magic,omitempty"`
	Search     []string       `json:"search,omitempty"`
	DefaultDNS bool           `json:"defaultDNS,omitempty"`
	DNSKnown   bool           `json:"dnsKnown,omitempty"`
}

const profileNetworkStateKey ipn.StateKey = "_profile-network"

// ProfileNetworkConfig reads saved network selection for the current profile.
func (b *LocalBackend) ProfileNetworkConfig() (ProfileNetworkConfig, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pm.profileNetworkConfig(b.pm.CurrentProfile())
}

// profileNetworkKey agrees with the app-owned coordinator: account selections
// belong to one catalog identity, not to whichever account happens to run next.
func profileNetworkKey(primary ipn.LoginProfileView) ipn.StateKey {
	var created int64
	if t := primary.Created(); !t.IsZero() {
		created = t.UnixNano()
	}
	return ipn.StateKey(fmt.Sprintf("%s-%s-%x", profileNetworkStateKey, primary.ID(), created))
}

func (pm *profileManager) profileNetworkConfig(profile ipn.LoginProfileView) (ProfileNetworkConfig, error) {
	var c ProfileNetworkConfig
	bs, err := pm.store.ReadState(profileNetworkKey(profile))
	legacy := errors.Is(err, ipn.ErrStateNotExist)
	if legacy {
		bs, err = pm.store.ReadState(profileNetworkStateKey)
	}
	if errors.Is(err, ipn.ErrStateNotExist) || err == nil && len(bs) == 0 {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(bs, &c); err != nil {
		return c, err
	}
	if c.Primary != profile.ID() {
		if legacy {
			return ProfileNetworkConfig{}, nil
		}
		return ProfileNetworkConfig{}, errors.New("saved network primary does not match its catalog key")
	}
	return c, nil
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
			// An already selected account can disappear while the coordinator is
			// stopped. Keep its ownership (or an unknown-inventory guard) until
			// explicitly detached; this is not permission to add a missing account.
			if !errors.Is(err, errProfileNotFound) || id == c.Primary {
				return err
			}
			old, readErr := b.pm.profileNetworkConfig(b.pm.CurrentProfile())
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

// SetProfileNetworkHandler installs an experimental host coordinator. LocalAPI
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

// SetExperimentalHostMode enables validation of the restricted host feature set.
// Call before starting the backend; ordinary daemons retain their normal prefs.
func (b *LocalBackend) SetExperimentalHostMode() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.experimentalHost = true
}

// ExperimentalHostNetworkError rejects extension routing that the experimental
// host coordinator cannot faithfully install. Healthy identities can keep running.
func (b *LocalBackend) ExperimentalHostNetworkError() error {
	b.mu.Lock()
	if err := b.checkHeldControlRealmLocked(); err != nil {
		b.mu.Unlock()
		return err
	}
	prefs := b.pm.CurrentPrefs().AsStruct()
	b.reconcilePrefsLocked(prefs, new(ipn.Notify))
	prefsErr := b.experimentalHostPrefsError
	b.mu.Unlock()
	if prefsErr != nil {
		return prefsErr
	}
	if err := experimentalHostPrefsError(prefs); err != nil {
		return err
	}
	nm := b.NetMapNoPeers()
	if nm == nil || !nm.SelfNode.Valid() {
		return nil
	}
	apps, err := tailcfg.UnmarshalNodeCapViewJSON[appctype.AppConnectorAttr](nm.SelfNode.CapMap(), "tailscale.com/app-connectors")
	if err != nil {
		return err
	}
	for _, app := range apps {
		if app.Mode == appctype.MagicIP {
			return errors.New("conn25 MagicIP routing is unsupported in experimental host mode")
		}
	}
	return nil
}

// removeSavedNetworkProfile prevents a deleted catalog ID's future reuse from
// silently attaching a different identity on restart.
func (pm *profileManager) removeSavedNetworkProfile(id ipn.ProfileID) error {
	// Every remaining account may have selected this profile in its own group.
	// Clear those references before the short catalog ID can be reused.
	keys := []ipn.StateKey{profileNetworkStateKey}
	for _, profile := range pm.knownProfiles {
		keys = append(keys, profileNetworkKey(profile))
	}
	for _, key := range keys {
		bs, err := pm.store.ReadState(key)
		if errors.Is(err, ipn.ErrStateNotExist) || err == nil && len(bs) == 0 {
			continue
		}
		if err != nil {
			return err
		}
		var config ProfileNetworkConfig
		if err := json.Unmarshal(bs, &config); err != nil {
			return err
		}
		if config.Primary == id {
			if err := ipn.WriteState(pm.store, key, nil); err != nil {
				return err
			}
			continue
		}
		if !slices.Contains(config.Secondary, id) {
			continue
		}
		config.Secondary = slices.DeleteFunc(config.Secondary, func(profile ipn.ProfileID) bool { return profile == id })
		delete(config.Claims, id)
		if config.Preferred == id {
			config.Preferred = config.Primary
		}
		bs, err = json.Marshal(config)
		if err != nil {
			return err
		}
		if err := ipn.WriteState(pm.store, key, bs); err != nil {
			return err
		}
	}
	return nil
}

func experimentalHostPrefsError(p *ipn.Prefs) error {
	if p.AutoExitNode.IsSet() || !p.ExitNodeID.IsZero() || p.ExitNodeIP.IsValid() || len(p.AdvertiseRoutes) != 0 || p.AppConnector.Advertise {
		return errors.New("experimental host mode does not support exit nodes or route advertisements")
	}
	return nil
}

// checkHeldControlRealmLocked quarantines a held identity whose managed realm
// changed. Retaining a Running backend with a stale map would hide revoked ACLs
// or routes. Repair requires releasing the hold and starting the profile again.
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
