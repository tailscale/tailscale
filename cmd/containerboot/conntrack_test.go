// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// With no /proc/net/nf_conntrack (kernels built without it), the counter reads
// conntrack over netlink instead.
func TestConntrackNetlinkFallback(t *testing.T) {
	a := netip.MustParseAddr
	defer func(f func() ([]ctEntry, error)) { conntrackDump = f }(conntrackDump)
	conntrackDump = func() ([]ctEntry, error) {
		return []ctEntry{
			// a client to this Pod, rewritten to a tailnet target
			{origSrc: a("10.4.0.7"), origDst: a("10.4.1.20"), replySrc: a("100.64.0.5"), replyDst: a("10.4.1.20")},
			// the Pod's own connection, not rewritten
			{origSrc: a("10.4.0.1"), origDst: a("10.4.1.20"), replySrc: a("10.4.1.20"), replyDst: a("10.4.0.1")},
		}, nil
	}
	missing := filepath.Join(t.TempDir(), "nf_conntrack")

	n, err := countDNATedConnections(missing)
	if err != nil || n != 1 {
		t.Errorf("countDNATedConnections with no conntrack file = %d, %v; want 1 rewritten connection", n, err)
	}

}

func TestCountDNATedConnections(t *testing.T) {
	table := `ipv4     2 tcp      6 431999 ESTABLISHED src=10.4.0.7 dst=10.4.1.20 sport=51234 dport=8080 src=100.64.0.5 dst=10.4.1.20 sport=80 dport=51234 [ASSURED] mark=0 zone=0 use=2
ipv4     2 tcp      6 431999 ESTABLISHED src=10.4.0.1 dst=10.4.1.20 sport=40000 dport=9002 src=10.4.1.20 dst=10.4.0.1 sport=9002 dport=40000 [ASSURED] mark=0 zone=0 use=2
ipv4     2 tcp      6 117 TIME_WAIT src=10.4.0.8 dst=10.4.1.20 sport=51235 dport=8080 src=100.64.0.5 dst=10.4.1.20 sport=80 dport=51235 [ASSURED] mark=0 zone=0 use=2
`
	path := filepath.Join(t.TempDir(), "nf_conntrack")
	if err := os.WriteFile(path, []byte(table), 0o644); err != nil {
		t.Fatal(err)
	}
	n, err := countDNATedConnections(path)
	if err != nil || n != 1 {
		t.Errorf("countDNATedConnections = %d, %v; want 1 (the rewritten ESTABLISHED entry)", n, err)
	}
}
