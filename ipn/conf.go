// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipn

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/opt"
	"tailscale.com/types/preftype"
	"tailscale.com/util/dnsname"
)

// ConfigVAlpha is the config file format for the "alpha0" version.
type ConfigVAlpha struct {
	Version string   // "alpha0" for now
	Locked  opt.Bool `json:",omitempty"` // whether the config is locked from being changed by 'tailscale set'; it defaults to true

	ServerURL *string  `json:",omitempty"` // defaults to https://controlplane.tailscale.com
	AuthKey   *string  `json:",omitempty"` // as needed if NeedsLogin. either key or path to a file (if prefixed with "file:")
	Enabled   opt.Bool `json:",omitempty"` // wantRunning; empty string defaults to true

	OperatorUser *string `json:",omitempty"` // local user name who is allowed to operate tailscaled without being root or using sudo
	Hostname     *string `json:",omitempty"`

	AcceptDNS    opt.Bool `json:"acceptDNS,omitempty"`    // --accept-dns
	AcceptRoutes opt.Bool `json:"acceptRoutes,omitempty"` // --accept-routes defaults to true

	ExitNode                   *string  `json:"exitNode,omitempty"` // IP, StableID, or MagicDNS base name
	AllowLANWhileUsingExitNode opt.Bool `json:"allowLANWhileUsingExitNode,omitempty"`

	AdvertiseRoutes   []netip.Prefix `json:",omitempty"`
	AdvertiseExitNode opt.Bool       `json:",omitzero"`
	DisableSNAT       opt.Bool       `json:",omitzero"`

	AdvertiseServices []string `json:",omitempty"`

	AppConnector *AppConnectorPrefs `json:",omitempty"` // advertise app connector; defaults to false (if nil or explicitly set to false)

	NetfilterMode       *string  `json:",omitempty"` // "on", "off", "nodivert"
	NoStatefulFiltering opt.Bool `json:",omitempty"`

	PostureChecking opt.Bool         `json:",omitempty"`
	RunSSHServer    opt.Bool         `json:",omitempty"` // Tailscale SSH
	RunWebClient    opt.Bool         `json:",omitempty"`
	ShieldsUp       opt.Bool         `json:",omitempty"`
	RemoteConfig    opt.Bool         `json:",omitzero"` // delegate full remote control to the tailnet admin; see Prefs.RemoteConfig
	AutoUpdate      *AutoUpdatePrefs `json:",omitempty"`
	ServeConfigTemp *ServeConfig     `json:",omitempty"` // TODO(bradfitz,maisem): make separate stable type for this

	// StaticEndpoints are additional, user-defined endpoints that this node
	// should advertise amongst its wireguard endpoints.
	//
	// Each entry is either IP:port or host:port. Host names are looked up
	// again from time to time, so a changed address is advertised without a
	// restart. If a lookup fails, the last known address stays in use.
	StaticEndpoints []StaticEndpoint `json:",omitempty"`

	// RelayServerPort is the UDP port for the relay server to bind to.
	// A value of 0 will pick a random unused port. Nil disables relay server.
	RelayServerPort *uint16 `json:",omitzero"`

	// RelayServerStaticEndpoints are static IP:port endpoints to advertise
	// as candidates for relay connections. Only relevant when RelayServerPort
	// is non-nil.
	RelayServerStaticEndpoints []netip.AddrPort `json:",omitempty"`

	// TODO(bradfitz,maisem): future something like:
	// Profile map[string]*Config // keyed by alice@gmail.com, corp.com (TailnetSID)
}

// StaticEndpoint is an entry of [ConfigVAlpha.StaticEndpoints] or of the
// TS_DEBUG_PRETENDPOINT environment variable: an IP:port, or a DNS host name
// and port. It is written as a string in JSON.
type StaticEndpoint struct {
	AddrPort netip.AddrPort // set for an IP:port entry
	Host     string         // DNS host name; empty for an IP:port entry
	Port     uint16         // set only if Host is non-empty
}

// StaticEndpointsFromAddrPorts returns addrs as IP:port static endpoints.
// It returns nil if addrs is nil.
func StaticEndpointsFromAddrPorts(addrs []netip.AddrPort) []StaticEndpoint {
	if addrs == nil {
		return nil
	}
	eps := make([]StaticEndpoint, len(addrs))
	for i, a := range addrs {
		eps[i].AddrPort = a
	}
	return eps
}

// String returns e in the form it has in a config file.
func (e StaticEndpoint) String() string {
	b, _ := e.MarshalText()
	return string(b)
}

// MarshalText implements [encoding.TextMarshaler].
func (e StaticEndpoint) MarshalText() ([]byte, error) {
	if e.Host == "" {
		return e.AddrPort.MarshalText()
	}
	return []byte(net.JoinHostPort(e.Host, strconv.Itoa(int(e.Port)))), nil
}

// UnmarshalText implements [encoding.TextUnmarshaler].
// Like [netip.AddrPort], it accepts an empty string as the zero value.
func (e *StaticEndpoint) UnmarshalText(text []byte) error {
	s := string(text)
	if s == "" {
		*e = StaticEndpoint{}
		return nil
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		*e = StaticEndpoint{AddrPort: ap}
		return nil
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return fmt.Errorf("invalid static endpoint %q: %w", s, err)
	}
	// Brackets are only for IPv6 addresses, and ValidHostname ignores a
	// leading dot. A numeric last label means a mistyped IPv4 address.
	lastLabel := strings.TrimSuffix(host, ".")
	lastLabel = lastLabel[strings.LastIndexByte(lastLabel, '.')+1:]
	_, numErr := strconv.ParseUint(lastLabel, 10, 64)
	if strings.HasPrefix(s, "[") || strings.HasPrefix(host, ".") || numErr == nil || dnsname.ValidHostname(host) != nil {
		return fmt.Errorf("invalid static endpoint %q: not an IP:port or host:port", s)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return fmt.Errorf("invalid static endpoint %q: port must be a number from 1 to 65535", s)
	}
	*e = StaticEndpoint{Host: host, Port: uint16(port)}
	return nil
}

func (c *ConfigVAlpha) ToPrefs() (MaskedPrefs, error) {
	var mp MaskedPrefs
	if c == nil {
		return mp, nil
	}

	mp.WantRunning = !c.Enabled.EqualBool(false)
	mp.WantRunningSet = mp.WantRunning || c.Enabled != ""
	if c.ServerURL != nil {
		mp.ControlURL = *c.ServerURL
		mp.ControlURLSet = true
	}
	if c.AuthKey != nil && *c.AuthKey != "" {
		mp.LoggedOut = false
		mp.LoggedOutSet = true
	}
	if c.OperatorUser != nil {
		mp.OperatorUser = *c.OperatorUser
		mp.OperatorUserSet = true
	}
	if c.Hostname != nil {
		mp.Hostname = *c.Hostname
		mp.HostnameSet = true
	}
	if c.AcceptDNS != "" {
		mp.CorpDNS = c.AcceptDNS.EqualBool(true)
		mp.CorpDNSSet = true
	}
	if c.AcceptRoutes != "" {
		mp.RouteAll = c.AcceptRoutes.EqualBool(true)
		mp.RouteAllSet = true
	}
	if c.ExitNode != nil {
		ip, err := netip.ParseAddr(*c.ExitNode)
		if err == nil {
			mp.ExitNodeIP = ip
			mp.ExitNodeIPSet = true
		} else {
			mp.ExitNodeID = tailcfg.StableNodeID(*c.ExitNode)
			mp.ExitNodeIDSet = true
		}
	}
	if c.AllowLANWhileUsingExitNode != "" {
		mp.ExitNodeAllowLANAccess = c.AllowLANWhileUsingExitNode.EqualBool(true)
		mp.ExitNodeAllowLANAccessSet = true
	}
	if c.AdvertiseRoutes != nil {
		var routeErrs []error
		for _, route := range c.AdvertiseRoutes {
			if route != route.Masked() {
				routeErrs = append(routeErrs, fmt.Errorf("route %s has non-address bits set; expected %s", route, route.Masked()))
			}
		}
		if err := errors.Join(routeErrs...); err != nil {
			return mp, err
		}
		mp.AdvertiseRoutes = c.AdvertiseRoutes
		mp.AdvertiseRoutesSet = true
	}
	if c.AdvertiseExitNode.EqualBool(true) {
		if mp.AdvertiseRoutesSet {
			mp.AdvertiseRoutes = append(mp.AdvertiseRoutes, tsaddr.AllIPv4(), tsaddr.AllIPv6())
		} else {
			mp.AdvertiseRoutes = tsaddr.ExitRoutes()
			mp.AdvertiseRoutesSet = true
		}
	}
	if c.DisableSNAT != "" {
		mp.NoSNAT = c.DisableSNAT.EqualBool(true)
		mp.NoSNATSet = true
	}
	if c.NoStatefulFiltering != "" {
		mp.NoStatefulFiltering = c.NoStatefulFiltering
		mp.NoStatefulFilteringSet = true
	}

	if c.NetfilterMode != nil {
		m, err := preftype.ParseNetfilterMode(*c.NetfilterMode)
		if err != nil {
			return mp, err
		}
		mp.NetfilterMode = m
		mp.NetfilterModeSet = true
	}
	if c.PostureChecking != "" {
		mp.PostureChecking = c.PostureChecking.EqualBool(true)
		mp.PostureCheckingSet = true
	}
	if c.RunSSHServer != "" {
		mp.RunSSH = c.RunSSHServer.EqualBool(true)
		mp.RunSSHSet = true
	}
	if c.RunWebClient != "" {
		mp.RunWebClient = c.RunWebClient.EqualBool(true)
		mp.RunWebClientSet = true
	}
	if c.ShieldsUp != "" {
		mp.ShieldsUp = c.ShieldsUp.EqualBool(true)
		mp.ShieldsUpSet = true
	}
	if c.RemoteConfig != "" {
		mp.RemoteConfig = c.RemoteConfig.EqualBool(true)
		mp.RemoteConfigSet = true
	}
	if c.AutoUpdate != nil {
		mp.AutoUpdate = *c.AutoUpdate
		mp.AutoUpdateSet = AutoUpdatePrefsMask{ApplySet: true, CheckSet: true}
	}
	if c.AppConnector != nil {
		mp.AppConnector = *c.AppConnector
		mp.AppConnectorSet = true
	}
	// Configfile should be the source of truth for whether this node
	// advertises any services.  We need to ensure that each reload updates
	// currently advertised services as else the transition from 'some
	// services are advertised' to 'advertised services are empty/unset in
	// conffile' would have no effect (especially given that an empty
	// service slice would be omitted from the JSON config).
	mp.AdvertiseServicesSet = true
	if c.AdvertiseServices != nil {
		mp.AdvertiseServices = c.AdvertiseServices
	}
	mp.RelayServerPortSet = true
	mp.RelayServerStaticEndpointsSet = true
	if c.RelayServerPort != nil {
		mp.RelayServerPort = c.RelayServerPort
	}
	if c.RelayServerStaticEndpoints != nil {
		mp.RelayServerStaticEndpoints = c.RelayServerStaticEndpoints
	}
	return mp, nil
}
