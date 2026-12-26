// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

package netmon

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"testing"

	"github.com/jsimonetti/rtnetlink"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/eventbus/eventbustest"
)

func newAddrMsg(iface uint32, addr string, typ netlink.HeaderType) netlink.Message {
	ip := net.ParseIP(addr)
	if ip == nil {
		panic("newAddrMsg: invalid addr: " + addr)
	}

	addrMsg := rtnetlink.AddressMessage{
		Index: iface,
		Attributes: &rtnetlink.AddressAttributes{
			Address: ip,
		},
	}

	b, err := addrMsg.MarshalBinary()
	if err != nil {
		panic(err)
	}

	return netlink.Message{
		Header: netlink.Header{Type: typ},
		Data:   b,
	}
}

func TestAddrDeletedEvent(t *testing.T) {
	bus := eventbustest.NewBus(t)
	tw := eventbustest.NewWatcher(t, bus)
	c := nlConn{
		addrsDeleted: eventbus.Publish[AddrDeleted](bus.Client("test")),
		buffered: []netlink.Message{
			newAddrMsg(7, "100.64.0.1", unix.RTM_NEWADDR),
			newAddrMsg(7, "100.64.0.1", unix.RTM_DELADDR),
		},
		addrCache: make(map[uint32]map[netip.Addr]bool),
	}
	for range 2 {
		if _, err := c.Receive(); err != nil {
			t.Fatalf("Receive: %v", err)
		}
	}
	want := AddrDeleted{IfIndex: 7, Addr: netip.MustParseAddr("100.64.0.1")}
	check := func(got AddrDeleted) error {
		if got != want {
			return fmt.Errorf("got %+v, want %+v", got, want)
		}
		return nil
	}
	if err := eventbustest.ExpectExactly(tw, check); err != nil {
		t.Fatal(err)
	}
}

// See issue #4282 and nlConn.addrCache.
func TestIgnoreDuplicateNEWADDR(t *testing.T) {
	mustReceive := func(c *nlConn) message {
		msg, err := c.Receive()
		if err != nil {
			t.Fatalf("mustReceive: unwanted error: %s", err)
		}
		return msg
	}

	t.Run("suppress-duplicate-NEWADDRs", func(t *testing.T) {
		c := nlConn{
			buffered: []netlink.Message{
				newAddrMsg(1, "192.168.0.5", unix.RTM_NEWADDR),
				newAddrMsg(1, "192.168.0.5", unix.RTM_NEWADDR),
			},
			addrCache: make(map[uint32]map[netip.Addr]bool),
		}

		msg := mustReceive(&c)
		if _, ok := msg.(*newAddrMessage); !ok {
			t.Fatalf("want newAddrMessage, got %T %v", msg, msg)
		}

		msg = mustReceive(&c)
		if _, ok := msg.(ignoreMessage); !ok {
			t.Fatalf("want ignoreMessage, got %T %v", msg, msg)
		}
	})

	t.Run("no-suppress-after-DELADDR", func(t *testing.T) {
		c := nlConn{
			buffered: []netlink.Message{
				newAddrMsg(1, "192.168.0.5", unix.RTM_NEWADDR),
				newAddrMsg(1, "192.168.0.5", unix.RTM_DELADDR),
				newAddrMsg(1, "192.168.0.5", unix.RTM_NEWADDR),
			},
			addrCache: make(map[uint32]map[netip.Addr]bool),
		}

		msg := mustReceive(&c)
		if _, ok := msg.(*newAddrMessage); !ok {
			t.Fatalf("want newAddrMessage, got %T %v", msg, msg)
		}

		msg = mustReceive(&c)
		if m, ok := msg.(*newAddrMessage); !ok {
			t.Fatalf("want newAddrMessage, got %T %v", msg, msg)
		} else {
			if !m.Delete {
				t.Fatalf("want delete, got %#v", m)
			}
		}

		msg = mustReceive(&c)
		if _, ok := msg.(*newAddrMessage); !ok {
			t.Fatalf("want newAddrMessage, got %T %v", msg, msg)
		}
	})
}

// fibRuleDelMsg builds an RTM_DELRULE message for the given table, carrying an
// FRA_UID_RANGE attribute. That is the shape Android's netd produces for
// per-UID rules, and attribute 20 is FRA_UID_RANGE for rules but RTA_PREF for
// routes, so decoding it as a route message fails on the attributes.
func fibRuleDelMsg(table uint8) netlink.Message {
	data := make([]byte, unix.SizeofRtMsg)
	data[0] = unix.AF_INET
	data[4] = table

	// rta_len, rta_type, then struct fib_rule_uid_range{start, end}.
	attr := make([]byte, 12)
	binary.NativeEndian.PutUint16(attr[0:], 12)
	binary.NativeEndian.PutUint16(attr[2:], 20)
	binary.NativeEndian.PutUint32(attr[4:], 1000)
	binary.NativeEndian.PutUint32(attr[8:], 2000)

	return netlink.Message{
		Header: netlink.Header{Type: unix.RTM_DELRULE},
		Data:   append(data, attr...),
	}
}

// TestRuleDeletedUnparseableAttributes checks that a rule deletion whose
// attributes cannot be decoded as route attributes is still reported with the
// table from its header, and does not log.
func TestRuleDeletedUnparseableAttributes(t *testing.T) {
	bus := eventbustest.NewBus(t)
	watcher := eventbustest.NewWatcher(t, bus)

	var logged []string
	client := bus.Client(t.Name())
	c := &nlConn{
		busClient:    client,
		rulesDeleted: eventbus.Publish[RuleDeleted](client),
		logf:         func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) },
		buffered:     []netlink.Message{fibRuleDelMsg(52)},
	}

	msg, err := c.Receive()
	if err != nil {
		t.Fatalf("Receive: %v", err)
	}
	if _, ok := msg.(ignoreMessage); !ok {
		t.Fatalf("want ignoreMessage, got %T %v", msg, msg)
	}

	// The header parsed, so the event must carry its table.
	if err := eventbustest.Expect(watcher, eventbustest.EqualTo[RuleDeleted](RuleDeleted{Table: 52})); err != nil {
		t.Fatal(err)
	}
	if len(logged) > 0 {
		t.Errorf("unexpected log output: %q", logged)
	}
}
