// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipn

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"strings"

	"go4.org/netipx"
	"tailscale.com/feature/buildfeatures"
)

// HasSubnetMapping reports whether this build supports IPv4 subnet mapping.
const HasSubnetMapping = runtime.GOOS == "linux" && buildfeatures.HasNetstack && buildfeatures.HasAdvertiseRoutes

// SubnetMapping maps an advertised IPv4 prefix to an equally sized LAN.
// The host portion of the address is preserved in both directions.
type SubnetMapping struct {
	Virtual netip.Prefix `json:"virtual"`
	Real    netip.Prefix `json:"real"`
}

// ParseSubnetMapping parses a virtual-prefix=real-prefix pair.
func ParseSubnetMapping(s string) (SubnetMapping, error) {
	v, r, ok := strings.Cut(s, "=")
	if !ok {
		return SubnetMapping{}, errors.New("subnet mapping requires virtual-prefix=real-prefix")
	}
	virtual, err := netip.ParsePrefix(v)
	if err != nil {
		return SubnetMapping{}, fmt.Errorf("invalid virtual prefix: %w", err)
	}
	real, err := netip.ParsePrefix(r)
	if err != nil {
		return SubnetMapping{}, fmt.Errorf("invalid real prefix: %w", err)
	}
	m := SubnetMapping{Virtual: virtual, Real: real}
	if err := m.validate(); err != nil {
		return SubnetMapping{}, err
	}
	return m, nil
}

func (m SubnetMapping) String() string { return m.Virtual.String() + "=" + m.Real.String() }

func (m SubnetMapping) validate() error {
	for _, p := range []netip.Prefix{m.Virtual, m.Real} {
		if !p.Addr().Is4() || p != p.Masked() || !p.Addr().IsPrivate() ||
			!netipx.PrefixLastIP(p).IsPrivate() || p.Bits() > 30 {
			return fmt.Errorf("subnet mapping requires canonical RFC 1918 IPv4 prefixes with usable hosts, got %v", p)
		}
	}
	if m.Virtual.Bits() != m.Real.Bits() || m.Virtual == m.Real {
		return errors.New("subnet mapping requires distinct prefixes of equal length")
	}
	return nil
}

// ValidateSubnetMappings checks that the mappings can be used with this
// profile's manually advertised routes and forwarding options.
func (p PrefsView) ValidateSubnetMappings() error {
	if !p.Valid() || p.SubnetMappings().Len() == 0 {
		return nil
	}
	if p.SubnetMappings().Len() != 1 {
		return errors.New("only one subnet mapping per profile is supported")
	}
	m := p.SubnetMappings().At(0)
	if err := m.validate(); err != nil {
		return err
	}
	if p.NoSNAT() {
		return errors.New("subnet mapping requires source NAT")
	}
	for _, route := range p.AdvertiseRoutes().All() {
		if route.Bits() != 0 && route.Overlaps(m.Virtual) {
			return fmt.Errorf("advertised route %v overlaps the mapped virtual prefix %v", route, m.Virtual)
		}
	}
	return nil
}
