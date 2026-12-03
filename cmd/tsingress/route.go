// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"fmt"
	"strings"
)

// routeMap maps an incoming TLS SNI to the tailnet node (hostname or Tailscale
// IP) that hosts the corresponding Funnel service. It implements [flag.Value]
// so it can be supplied with repeated --route flags.
type routeMap []route

type route struct {
	sni  string // the TLS SNI to match (lowercased)
	node string // the serving node's hostname or Tailscale IP
}

func (m *routeMap) String() string {
	var sb strings.Builder
	for i, r := range *m {
		if i > 0 {
			sb.WriteString(", ")
		}
		fmt.Fprintf(&sb, "%s=%s", r.sni, r.node)
	}
	return sb.String()
}

func (m *routeMap) Set(v string) error {
	sni, node, ok := strings.Cut(v, "=")
	if !ok {
		return fmt.Errorf("invalid route %q; want SNI=node", v)
	}
	sni = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(sni, ".")))
	node = strings.TrimSpace(node)
	if sni == "" || node == "" {
		return fmt.Errorf("invalid route %q; want SNI=node", v)
	}
	*m = append(*m, route{sni: sni, node: node})
	return nil
}

// lookup returns the serving node for the given SNI.
func (m routeMap) lookup(sni string) (node string, ok bool) {
	sni = strings.ToLower(strings.TrimSuffix(sni, "."))
	for _, r := range m {
		if r.sni == sni {
			return r.node, true
		}
	}
	return "", false
}
