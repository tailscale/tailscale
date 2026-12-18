// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package main

import (
	"bufio"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
)

// ctEntry is one established TCP connection in the Pod's conntrack table:
// the addresses of its original and reply directions. A connection whose
// destination was rewritten (DNAT) has origDst != replySrc.
type ctEntry struct {
	origSrc, origDst, replySrc, replyDst netip.Addr
}

// establishedTCP returns the established TCP connections in this network
// namespace's conntrack table. It reads path, the
// /proc/net/nf_conntrack text table, and falls back to a netlink dump when
// that file does not exist: some kernels are built without it, which
// would leave the drain with nothing to count.
func establishedTCP(path string) ([]ctEntry, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return conntrackDump()
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []ctEntry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// ipv4 2 tcp 6 431999 ESTABLISHED src=A dst=B sport=.. dport=.. src=C dst=D sport=.. dport=.. [ASSURED] ...
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 || fields[2] != "tcp" || fields[5] != "ESTABLISHED" {
			continue
		}
		var e ctEntry
		srcs, dsts := 0, 0
		for _, field := range fields[6:] {
			k, v, ok := strings.Cut(field, "=")
			if !ok || (k != "src" && k != "dst") {
				continue
			}
			// The kernel prints IPv6 addresses uncompressed, which
			// ParseAddr accepts.
			a, err := netip.ParseAddr(v)
			if err != nil {
				continue
			}
			a = a.Unmap()
			switch {
			case k == "src" && srcs == 0:
				e.origSrc, srcs = a, 1
			case k == "dst" && dsts == 0:
				e.origDst, dsts = a, 1
			case k == "src" && srcs == 1:
				e.replySrc, srcs = a, 2
			case k == "dst" && dsts == 1:
				e.replyDst, dsts = a, 2
			}
		}
		out = append(out, e)
	}
	return out, sc.Err()
}

// conntrackDump lists the established TCP connections over netlink. A
// variable so tests can replace it; the real one needs CAP_NET_ADMIN, which
// the proxy container has.
var conntrackDump = func() ([]ctEntry, error) {
	var out []ctEntry
	for _, fam := range []netlink.InetFamily{nl.FAMILY_V4, nl.FAMILY_V6} {
		flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, fam)
		if err != nil {
			return nil, err
		}
		for _, fl := range flows {
			if fl.Forward.Protocol != 6 { // TCP
				continue
			}
			tcp, ok := fl.ProtoInfo.(*netlink.ProtoInfoTCP)
			if !ok || tcp.State != nl.TCP_CONNTRACK_ESTABLISHED {
				continue
			}
			out = append(out, ctEntry{
				origSrc:  addrOf(fl.Forward.SrcIP),
				origDst:  addrOf(fl.Forward.DstIP),
				replySrc: addrOf(fl.Reverse.SrcIP),
				replyDst: addrOf(fl.Reverse.DstIP),
			})
		}
	}
	return out, nil
}

func addrOf(ip net.IP) netip.Addr {
	a, _ := netip.AddrFromSlice(ip)
	return a.Unmap()
}

// countDNATedConnections counts the ESTABLISHED TCP entries in a conntrack
// table whose original destination differs from the reply source, i.e. the
// connections this network namespace forwards after rewriting the
// destination. An egress proxy rewrites its own Pod IP to the tailnet target;
// the Pod's own connections (health checks, tailscaled to control) are not
// rewritten and are not counted.
func countDNATedConnections(path string) (int, error) {
	entries, err := establishedTCP(path)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range entries {
		if e.origDst.IsValid() && e.replySrc.IsValid() && e.origDst != e.replySrc {
			n++
		}
	}
	return n, nil
}
