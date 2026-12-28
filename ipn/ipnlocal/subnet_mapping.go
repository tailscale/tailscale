// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"errors"
	"fmt"
	"net/netip"

	"tailscale.com/health"
	"tailscale.com/ipn"
	"tailscale.com/tsd"
	"tailscale.com/types/views"
)

// startPrefsLocked preserves an omitted mapping across "tailscale up"
// when the control server stays the same.
func (b *LocalBackend) startPrefsLocked(update *ipn.Prefs) ipn.PrefsView {
	cur := b.pm.CurrentPrefs()
	if update.SubnetMappings == nil && cur.SubnetMappings().Len() != 0 &&
		cur.ControlURLOrDefault(b.polc) == update.ControlURLOrDefault(b.polc) {
		p := *update
		p.SubnetMappings = cur.SubnetMappings().AsSlice()
		return p.View()
	}
	return update.View()
}

func (b *LocalBackend) supportsSubnetMapping() bool {
	_, ok := b.sys.Netstack.GetOK()
	return ipn.HasSubnetMapping && ok
}

// checkSubnetMappings validates a preference change with b.mu held.
func (b *LocalBackend) checkSubnetMappings(p ipn.PrefsView) error {
	if !p.Valid() || p.SubnetMappings().Len() == 0 {
		return nil
	}
	if err := p.ValidateSubnetMappings(); err != nil {
		return err
	}
	if !b.supportsSubnetMapping() {
		// A reduced build can retain a saved mapping across unrelated
		// edits, including "tailscale down", but cannot configure one.
		cur := b.pm.CurrentPrefs()
		if !views.SliceEqual(cur.SubnetMappings(), p.SubnetMappings()) ||
			cur.ControlURLOrDefault(b.polc) != p.ControlURLOrDefault(b.polc) {
			return errors.New("subnet mapping is not supported by this daemon")
		}
	}
	return nil
}

func (b *LocalBackend) configuredSubnetMapping(p ipn.PrefsView) ipn.SubnetMapping {
	if b.supportsSubnetMapping() && p.Valid() && p.SubnetMappings().Len() == 1 && p.ValidateSubnetMappings() == nil {
		return p.SubnetMappings().At(0)
	}
	return ipn.SubnetMapping{}
}

// subnetMappingConfig returns the mapping and its approval for the current node.
// b.mu must be held.
func (b *LocalBackend) subnetMappingConfig(p ipn.PrefsView) tsd.SubnetMappingConfig {
	m := b.configuredSubnetMapping(p)
	if !m.Virtual.IsValid() {
		return tsd.SubnetMappingConfig{}
	}
	profile := b.pm.CurrentProfile()
	cfg := tsd.SubnetMappingConfig{Mapping: m, ProfileID: profile.ID()}
	nm := b.currentNode().NetMap()
	if nm == nil || !nm.SelfNode.Valid() {
		return cfg
	}
	self := nm.SelfNode
	cfg.NodeID = self.ID()
	// A profile change can be implicit during reauthentication. A live map
	// for the preceding profile cannot authorize the new profile.
	cfg.Active = b.subnetMappingLiveMap && !nm.Cached && cfg.NodeID != 0 &&
		(profile.NodeID() == "" || profile.NodeID() == self.StableID()) &&
		!b.shutdownCalled && b.state == ipn.Running && p.WantRunning() && !p.LoggedOut() &&
		views.SliceContains(self.AllowedIPs(), m.Virtual)
	return cfg
}

func (b *LocalBackend) hasConfiguredOrInstalledMapping(p ipn.PrefsView) bool {
	return b.subnetMapping.Mapping.Virtual.IsValid() || (p.Valid() && p.SubnetMappings().Len() != 0)
}

var warnSubnetMappingLAN = health.Register(&health.Warnable{
	Code:     "subnet-mapping-lan-unavailable",
	Title:    "Mapped LAN unavailable",
	Severity: health.SeverityMedium,
	Text: func(args health.Args) string {
		return fmt.Sprintf("Subnet mapping %s is unavailable. Check that exactly one LAN interface has prefix %s and that no interface overlaps the virtual prefix.", args["virtual"], args["real"])
	},
})

func (b *LocalBackend) publishSubnetMappingLocked(cfg tsd.SubnetMappingConfig) {
	lanAvailable := b.sys.Netstack.Get().UpdateSubnetMapping(cfg, b.interfaceState)
	if cfg.Active && !lanAvailable {
		b.health.SetUnhealthy(warnSubnetMappingLAN, health.Args{"virtual": cfg.Mapping.Virtual.String(), "real": cfg.Mapping.Real.String()})
	} else {
		b.health.SetHealthy(warnSubnetMappingLAN)
	}
	b.subnetMapping = cfg
}

func (b *LocalBackend) deactivateSubnetMappingLocked() {
	cfg := b.subnetMapping
	if cfg.Active {
		cfg.Active = false
		b.publishSubnetMappingLocked(cfg)
	}
}

func (b *LocalBackend) subnetMappingProfileChangedLocked(_ ipn.LoginProfileView, p ipn.PrefsView, sameNode bool) {
	if !sameNode {
		b.subnetMappingLiveMap = false
	}
	// The new filter and the new control session may not be installed yet.
	// Stop old work now; the normal filter update enables the new mapping.
	if b.subnetMapping.Active && b.subnetMapping != b.subnetMappingConfig(p) {
		b.deactivateSubnetMappingLocked()
	}
}

// refreshSubnetMappingLocked updates the state or interface of an already
// installed alias. Only updateFilterLocked may introduce a different alias.
func (b *LocalBackend) refreshSubnetMappingLocked() {
	if !b.subnetMapping.Mapping.Virtual.IsValid() {
		return
	}
	cfg := b.subnetMappingConfig(b.pm.CurrentPrefs())
	if cfg.Mapping != b.subnetMapping.Mapping {
		b.deactivateSubnetMappingLocked()
		return
	}
	b.publishSubnetMappingLocked(cfg)
}

func (b *LocalBackend) updateFilterLocked(p ipn.PrefsView) {
	if !b.hasConfiguredOrInstalledMapping(p) {
		b.updatePacketFilterLocked(p, netip.Prefix{})
		return
	}
	cfg := b.subnetMappingConfig(p)
	if cfg != b.subnetMapping {
		b.deactivateSubnetMappingLocked()
	}
	// Reserve each alias for as long as the filter admits its packets,
	// including during a switch between aliases.
	if prev := b.subnetMapping.Mapping.Virtual; prev.IsValid() && prev != cfg.Mapping.Virtual {
		b.updatePacketFilterLocked(p, netip.Prefix{})
		if !cfg.Mapping.Virtual.IsValid() {
			b.publishSubnetMappingLocked(cfg)
			return
		}
	}
	pending := cfg
	pending.Active = false
	if cfg != b.subnetMapping && pending != b.subnetMapping {
		b.publishSubnetMappingLocked(pending)
	}
	b.updatePacketFilterLocked(p, cfg.Mapping.Virtual)
	if cfg != b.subnetMapping {
		b.publishSubnetMappingLocked(cfg)
	}
}
