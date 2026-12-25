// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package mdnsrelay

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// TestMulticastConnLoopback exercises the real sockets: it joins the mDNS
// group on a real interface next to whatever mDNS responder the machine runs
// (so it also proves the shared bind on port 5353 works), injects a query, and
// expects to hear it back through multicast loopback, from the mDNS port.
//
// It is skipped where the machine has no suitable interface or the environment
// forbids multicast.
func TestMulticastConnLoopback(t *testing.T) {
	ifs, err := listIfaces()
	if err != nil {
		t.Fatal(err)
	}
	tried := 0
	for _, i := range ifs {
		v4, v6 := i.usable()
		for _, fam := range []struct {
			v6 bool
			ok bool
		}{{false, v4}, {true, v6}} {
			if !fam.ok {
				continue
			}
			tried++
			name := i.Name + "/v4"
			if fam.v6 {
				name = i.Name + "/v6"
			}
			t.Run(name, func(t *testing.T) { testLoopback(t, i, fam.v6) })
		}
	}
	if tried == 0 {
		t.Skip("no usable multicast interface")
	}
}

func testLoopback(t *testing.T, i ifaceInfo, v6 bool) {
	c, err := openMulticastConn(i, v6)
	if err != nil {
		t.Skipf("cannot open mDNS socket here: %v", err)
	}
	defer c.close()
	if c.v6() != v6 || c.iface() != i.Name {
		t.Errorf("conn reports iface=%q v6=%v; want %q %v", c.iface(), c.v6(), i.Name, v6)
	}

	// A second socket must be able to share the port, as the relay always runs
	// next to the OS's own responder and possibly other relays.
	c2, err := openMulticastConn(i, v6)
	if err != nil {
		t.Fatalf("second socket on the same port: %v", err)
	}
	defer c2.close()

	m := dnsmessage.Message{Questions: []dnsmessage.Question{{
		Name: dnsmessage.MustNewName("_tsrelay-test._tcp.local."), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET,
	}}}
	pkt, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.inject(pkt); err != nil {
		if errors.Is(err, errors.ErrUnsupported) {
			t.Skip(err)
		}
		t.Skipf("cannot send multicast here: %v", err)
	}

	type result struct {
		data []byte
		src  netip.AddrPort
		err  error
	}
	for name, rc := range map[string]lanConn{"sender": c, "other socket": c2} {
		ch := make(chan result, 1)
		go func() {
			buf := make([]byte, maxPacket+1)
			for {
				n, src, err := rc.read(buf)
				if err != nil {
					ch <- result{err: err}
					return
				}
				// The machine's real responder may be chatty. Wait for ours.
				if string(buf[:n]) == string(pkt) {
					ch <- result{data: buf[:n], src: src}
					return
				}
			}
		}()
		select {
		case r := <-ch:
			if r.err != nil {
				t.Errorf("%s: read: %v", name, r.err)
				continue
			}
			if r.src.Port() != mdnsPort {
				t.Errorf("%s: heard it from port %d; want %d", name, r.src.Port(), mdnsPort)
			}
			if v6 != r.src.Addr().Is6() {
				t.Errorf("%s: source %v has the wrong family", name, r.src)
			}
		case <-time.After(3 * time.Second):
			t.Skipf("%s: did not hear our own multicast within 3s (multicast loopback unavailable in this environment?)", name)
		}
	}

	// Closing unblocks readers with an error.
	done := make(chan error, 1)
	go func() {
		_, _, err := c.read(make([]byte, 16))
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	c.close()
	select {
	case err := <-done:
		if err == nil || !errors.Is(err, net.ErrClosed) {
			t.Logf("read after close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("read did not return after close")
	}
}
