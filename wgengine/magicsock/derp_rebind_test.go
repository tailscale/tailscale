// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/derp/derphttp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/health"
	"tailscale.com/net/memnet"
	"tailscale.com/net/netmon"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/tlstest"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/util/usermetric"
)

// TestRebindReconnectsDERPs checks that when a rebind closes our DERP
// connections, we reconnect to every region we were connected to, not just
// our home.
//
// Peers that heard from us over a non-home region reply to us there (see
// [Conn.addDerpPeerRoute]). After a rebind, the old connection usually can't
// tell the DERP server it's gone, so unless we reconnect, the server keeps
// our stale registration and drops what those peers send us there.
func TestRebindReconnectsDERPs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nw := new(memnet.Network)
		derpMap := runMemnetDERPs(t, nw, 2)

		bus := eventbustest.NewBus(t)
		c, err := NewConn(Options{
			Logf:                   t.Logf,
			NetMon:                 netmon.NewStatic(),
			EventBus:               bus,
			HealthTracker:          health.NewTracker(bus),
			Metrics:                new(usermetric.Registry),
			DisablePortMapper:      true,
			TestOnlyPacketListener: nw,
			TestOnlyDERPDialer:     nw.Dial,
			EndpointsFunc:          func([]tailcfg.Endpoint) {},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetNetworkUp(true)
		if err := c.SetPrivateKey(key.NewNode()); err != nil {
			t.Fatal(err)
		}
		c.SetDERPMap(derpMap)

		var home tailcfg.DERPRegionID
		for range 100 {
			c.mu.Lock()
			home = c.myDerp
			c.mu.Unlock()
			if home != 0 {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if home == 0 {
			t.Fatal("no home DERP")
		}
		other := tailcfg.DERPRegionID(3) - home // the region that isn't home

		// Connect to the other region too, as when we send to a peer homed
		// there.
		if c.derpWriteChanForRegion(other, key.NewNode().Public()) == nil {
			t.Fatalf("no DERP connection to region %d", other)
		}
		synctest.Wait()
		before := activeDERPClients(c)
		if len(before) != 2 {
			t.Fatalf("before rebind: connected to regions %v; want %d and %d", before, home, other)
		}

		// Rebind onto an interface that the DERP connections (on memnet's
		// 127.0.0.1) aren't using, so all of them get closed.
		c.maybeCloseDERPsOnRebind([]netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")})
		synctest.Wait()

		after := activeDERPClients(c)
		for _, rid := range []tailcfg.DERPRegionID{home, other} {
			dc, ok := after[rid]
			if !ok {
				t.Errorf("after rebind: not connected to region %d (home=%d)", rid, home)
				continue
			}
			if dc == before[rid] {
				t.Errorf("after rebind: region %d still uses the old connection", rid)
			}
		}
	})
}

// activeDERPClients returns c's current DERP client for each region it's
// connected to.
func activeDERPClients(c *Conn) map[tailcfg.DERPRegionID]*derphttp.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := make(map[tailcfg.DERPRegionID]*derphttp.Client)
	for rid, ad := range c.activeDerp {
		m[rid] = ad.c
	}
	return m
}

// runMemnetDERPs runs n DERP servers (over TLS), one per region, and a STUN
// server they share, all on nw. It returns a DERP map for them. They stop
// when t's test ends.
func runMemnetDERPs(t *testing.T, nw *memnet.Network, n int) *tailcfg.DERPMap {
	stunAddr, stunCleanup := stuntest.ServeWithPacketListener(t, nw)
	t.Cleanup(stunCleanup)

	dm := &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{}}
	for i := 1; i <= n; i++ {
		logf := logger.WithPrefix(t.Logf, fmt.Sprintf("derp%d: ", i))
		d := derpserver.New(key.NewNode(), logf)
		ln, err := nw.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		hostname := fmt.Sprintf("derp%d.test", i)
		hs := &http.Server{
			Handler:      derpserver.Handler(d),
			ErrorLog:     logger.StdLogger(logf),
			TLSNextProto: make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
		}
		serveDone := make(chan struct{})
		go func() {
			defer close(serveDone)
			err := hs.Serve(tls.NewListener(ln, tlstest.Domain(hostname).ServerTLSConfig()))
			if !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("DERP server %d: %v", i, err)
			}
		}()
		t.Cleanup(func() {
			hs.Close()
			<-serveDone
			d.Close()
		})

		rid := tailcfg.DERPRegionID(i)
		dm.Regions[rid] = &tailcfg.DERPRegion{
			RegionID:   rid,
			RegionCode: fmt.Sprintf("r%d", i),
			Nodes: []*tailcfg.DERPNode{{
				Name:             fmt.Sprintf("%da", i),
				RegionID:         rid,
				HostName:         hostname,
				IPv4:             "127.0.0.1",
				IPv6:             "none",
				STUNPort:         stunAddr.Port,
				DERPPort:         int(netip.MustParseAddrPort(ln.Addr().String()).Port()),
				InsecureForTests: true,
			}},
		}
	}
	return dm
}
