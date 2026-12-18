// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package magicsock

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/tun/tuntest"
	"tailscale.com/tstest"
	"tailscale.com/tstest/natlab"
	"tailscale.com/types/logger"
	"tailscale.com/types/nettype"
)

type cfilFlowState uint8

const (
	cfilFlowUnknown cfilFlowState = iota
	cfilFlowAllowed
	cfilFlowDropped
)

// cfilFirewallMachine models XNU's per-socket so_flow_db + content_filter (CFIL)
// behavior under macOS Application Firewall blockAllIncomingConnections:
//   - An outbound packet on a socket creates an allowed 4-tuple flow.
//   - An unsolicited inbound packet (no existing flow) is dropped and poisons
//     that 4-tuple with CFIF_DROP without marking the socket defunct.
//   - Subsequent outbound writes to a CFIF_DROP 4-tuple return EPIPE while
//     IsSocketDefunct reports (false, true).
//   - If a socket is explicitly marked defunct, outbound writes return EPIPE
//     and IsSocketDefunct reports (true, true).
type cfilFirewallMachine struct {
	machine *natlab.Machine

	mu    sync.Mutex
	conns map[uint16]*cfilTestConn
}

func newCFILFirewallMachine(name string) *cfilFirewallMachine {
	m := &cfilFirewallMachine{
		machine: &natlab.Machine{Name: name},
		conns:   make(map[uint16]*cfilTestConn),
	}
	m.machine.PacketHandler = m
	return m
}

func (f *cfilFirewallMachine) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	pc, err := f.machine.ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	c := &cfilTestConn{
		PacketConn: pc,
		udp:        pc.(nettype.PacketConn),
		fw:         f,
		port:       port,
		flows:      make(map[netip.AddrPort]cfilFlowState),
	}
	f.mu.Lock()
	f.conns[port] = c
	f.mu.Unlock()
	return c, nil
}

func (f *cfilFirewallMachine) HandleIn(p *natlab.Packet, iif *natlab.Interface) *natlab.Packet {
	f.mu.Lock()
	c := f.conns[p.Dst.Port()]
	f.mu.Unlock()
	if c == nil {
		return p
	}
	if c.defunct.Load() {
		p.Trace("cfil drop (socket defunct)")
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch c.flows[p.Src] {
	case cfilFlowAllowed:
		p.Trace("cfil in ok")
		return p
	case cfilFlowDropped:
		p.Trace("cfil drop (existing CFIF_DROP)")
		return nil
	default:
		// Unsolicited inbound packet creates a CFIF_DROP flow entry.
		c.flows[p.Src] = cfilFlowDropped
		p.Trace("cfil drop (unsolicited inbound -> CFIF_DROP)")
		return nil
	}
}

func (f *cfilFirewallMachine) HandleOut(p *natlab.Packet, oif *natlab.Interface) *natlab.Packet {
	return p
}

func (f *cfilFirewallMachine) HandleForward(p *natlab.Packet, iif, oif *natlab.Interface) *natlab.Packet {
	return nil
}

// evictFlow removes the cached flow entry for remote on localPort, simulating
// XNU's SOFLOW_GC_IDLE_TO expiration so a subsequent inbound packet from remote
// is treated as unsolicited.
func (f *cfilFirewallMachine) evictFlow(localPort uint16, remote netip.AddrPort) {
	f.mu.Lock()
	c := f.conns[localPort]
	f.mu.Unlock()
	if c == nil {
		return
	}
	c.mu.Lock()
	delete(c.flows, remote)
	c.mu.Unlock()
}

func (f *cfilFirewallMachine) flowState(localPort uint16, remote netip.AddrPort) cfilFlowState {
	f.mu.Lock()
	c := f.conns[localPort]
	f.mu.Unlock()
	if c == nil {
		return cfilFlowUnknown
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.flows[remote]
}

func (f *cfilFirewallMachine) markDefunct(localPort uint16) {
	f.mu.Lock()
	c := f.conns[localPort]
	f.mu.Unlock()
	if c != nil {
		c.defunct.Store(true)
	}
}

type cfilTestConn struct {
	net.PacketConn
	udp  nettype.PacketConn
	fw   *cfilFirewallMachine
	port uint16

	defunct atomic.Bool

	mu    sync.Mutex
	flows map[netip.AddrPort]cfilFlowState
}

func (c *cfilTestConn) IsSocketDefunct() (defunct, known bool) {
	return c.defunct.Load(), true
}

func (c *cfilTestConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	return c.udp.ReadFromUDPAddrPort(b)
}

func (c *cfilTestConn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	if c.defunct.Load() {
		return 0, &net.OpError{Op: "write", Net: "udp", Err: syscall.EPIPE}
	}
	c.mu.Lock()
	st := c.flows[addr]
	if st == cfilFlowDropped {
		c.mu.Unlock()
		return 0, &net.OpError{Op: "write", Net: "udp", Err: syscall.EPIPE}
	}
	if st == cfilFlowUnknown {
		c.flows[addr] = cfilFlowAllowed
	}
	c.mu.Unlock()
	return c.udp.WriteToUDPAddrPort(b, addr)
}

func (c *cfilTestConn) Close() error {
	c.fw.mu.Lock()
	if c.fw.conns[c.port] == c {
		delete(c.fw.conns, c.port)
	}
	c.fw.mu.Unlock()
	return c.PacketConn.Close()
}

func sendPingUntilReceived(t *testing.T, src, dst *magicStack) {
	t.Helper()
	err := tstest.WaitFor(10*time.Second, func() error {
		pkt := tuntest.Ping(dst.IP(), src.IP())
		select {
		case src.tun.Outbound <- pkt:
		default:
			return errors.New("outbound channel full")
		}
		select {
		case <-dst.tun.Inbound:
			return nil
		case <-time.After(100 * time.Millisecond):
			return errors.New("ping not yet received")
		}
	})
	if err != nil {
		t.Fatalf("ping %s->%s failed: %v", src, dst, err)
	}
}

// TestMacOSFirewallEPIPE exercises end-to-end magicsock behavior against a
// natlab simulation of macOS Application Firewall (CFIL) under
// blockAllIncomingConnections.
func TestMacOSFirewallEPIPE(t *testing.T) {
	tstest.ResourceCheck(t)

	t.Run("per_flow_drop_falls_back_without_rebinding", func(t *testing.T) {
		tstest.PanicOnLog()
		logf, closeLogf := logger.LogfCloser(t.Logf)
		defer closeLogf()

		mstun := &natlab.Machine{Name: "stun"}
		m1FW := newCFILFirewallMachine("m1")
		m2 := &natlab.Machine{Name: "m2"}
		m3 := &natlab.Machine{Name: "m3"}

		inet := natlab.NewInternet()
		sif := mstun.Attach("eth0", inet)
		m1FW.machine.Attach("eth0", inet)
		m2.Attach("eth0", inet)
		m3.Attach("eth0", inet)

		derpMap, cleanupDERP := runDERPAndStun(t, logf, mstun, sif.V4())
		defer cleanupDERP()

		s1 := newMagicStack(t, logger.WithPrefix(logf, "m1: "), m1FW, derpMap)
		defer s1.Close()
		s2 := newMagicStack(t, logger.WithPrefix(logf, "m2: "), m2, derpMap)
		defer s2.Close()
		s3 := newMagicStack(t, logger.WithPrefix(logf, "m3: "), m3, derpMap)
		defer s3.Close()

		cleanupMesh := meshStacks(logf, nil, s1, s2, s3)
		defer cleanupMesh()

		// Establish direct paths m1<->m2 and m1<->m3.
		sendPingUntilReceived(t, s1, s2)
		sendPingUntilReceived(t, s1, s3)
		mustDirect(t, logf, s1, s2)
		mustDirect(t, logf, s2, s1)
		mustDirect(t, logf, s1, s3)
		mustDirect(t, logf, s3, s1)

		m1Port := s1.conn.LocalPort()
		m2Addr := netip.MustParseAddrPort(s1.Status().Peer[s2.Public()].CurAddr)
		m3Addr := netip.MustParseAddrPort(s1.Status().Peer[s3.Public()].CurAddr)
		rebindsBefore := metricRebindCalls.Value()

		// Evict m1's flow for m2 (modeling XNU's 30s idle GC), then have m2
		// send traffic to m1 so an unsolicited inbound packet arrives first
		// and poisons that 4-tuple with CFIF_DROP.
		m1FW.evictFlow(m1Port, m2Addr)
		if err := tstest.WaitFor(5*time.Second, func() error {
			select {
			case s2.tun.Outbound <- tuntest.Ping(s1.IP(), s2.IP()):
			default:
			}
			if m1FW.flowState(m1Port, m2Addr) != cfilFlowDropped {
				return errors.New("waiting for m2 flow to enter CFIF_DROP")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		// Sending m1->m2 hits EPIPE on m1's live socket. m1 must clear m2's
		// bestAddr (falling back to DERP) without rebinding its UDP socket.
		if err := tstest.WaitFor(5*time.Second, func() error {
			select {
			case s1.tun.Outbound <- tuntest.Ping(s2.IP(), s1.IP()):
			default:
			}
			if cur := s1.Status().Peer[s2.Public()].CurAddr; cur != "" {
				return fmt.Errorf("m1->m2 CurAddr = %q, want empty after EPIPE", cur)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		// Drain any queued packets on s2, then verify traffic m1->m2 still
		// succeeds over DERP and the poisoned address is not reselected.
		sendPingUntilReceived(t, s1, s2)
		if cur := s1.Status().Peer[s2.Public()].CurAddr; cur != "" {
			t.Errorf("m1->m2 unexpectedly reselected poisoned CurAddr %q", cur)
		}

		// m1 must not have rebound its shared socket, and m1->m3 must remain
		// direct and healthy.
		if got := metricRebindCalls.Value() - rebindsBefore; got != 0 {
			t.Errorf("rebind count = %d, want 0 for non-defunct per-flow EPIPE", got)
		}
		if got := s1.conn.LocalPort(); got != m1Port {
			t.Errorf("m1 local port changed from %d to %d", m1Port, got)
		}
		if cur := s1.Status().Peer[s3.Public()].CurAddr; cur != m3Addr.String() {
			t.Errorf("m1->m3 CurAddr = %q, want %q", cur, m3Addr)
		}
		sendPingUntilReceived(t, s1, s3)
	})

	t.Run("defunct_socket_rebinds_new_port_and_recovers", func(t *testing.T) {
		tstest.PanicOnLog()
		logf, closeLogf := logger.LogfCloser(t.Logf)
		defer closeLogf()

		mstun := &natlab.Machine{Name: "stun"}
		m1FW := newCFILFirewallMachine("m1")
		m2 := &natlab.Machine{Name: "m2"}

		inet := natlab.NewInternet()
		sif := mstun.Attach("eth0", inet)
		m1FW.machine.Attach("eth0", inet)
		m2.Attach("eth0", inet)

		derpMap, cleanupDERP := runDERPAndStun(t, logf, mstun, sif.V4())
		defer cleanupDERP()

		s1 := newMagicStack(t, logger.WithPrefix(logf, "m1: "), m1FW, derpMap)
		defer s1.Close()
		s2 := newMagicStack(t, logger.WithPrefix(logf, "m2: "), m2, derpMap)
		defer s2.Close()

		cleanupMesh := meshStacks(logf, nil, s1, s2)
		defer cleanupMesh()

		sendPingUntilReceived(t, s1, s2)
		mustDirect(t, logf, s1, s2)
		mustDirect(t, logf, s2, s1)

		oldPort := s1.conn.LocalPort()
		rebindsBefore := metricRebindCalls.Value()

		// Continuously send traffic from m2->m1 so in-flight packets keep
		// hitting m1's old port while m1 rebinds. If m1 reused oldPort, those
		// unsolicited inbound packets would immediately poison the new socket.
		ctx, cancel := context.WithCancel(context.Background())
		var senderWG sync.WaitGroup
		senderWG.Go(func() {
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					select {
					case s2.tun.Outbound <- tuntest.Ping(s1.IP(), s2.IP()):
					default:
					}
					select {
					case <-s1.tun.Inbound:
					default:
					}
				}
			}
		})
		defer func() {
			cancel()
			senderWG.Wait()
		}()

		// Mark m1's UDP socket defunct (SO_ISDEFUNCT == 1) and send traffic so
		// m1 observes EPIPE and rebinds onto a fresh ephemeral port.
		m1FW.markDefunct(oldPort)
		if err := tstest.WaitFor(5*time.Second, func() error {
			select {
			case s1.tun.Outbound <- tuntest.Ping(s2.IP(), s1.IP()):
			default:
			}
			if s1.conn.LocalPort() == oldPort {
				return fmt.Errorf("m1 still on old port %d", oldPort)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		newPort := s1.conn.LocalPort()
		if newPort == 0 || newPort == oldPort {
			t.Fatalf("m1 new port = %d, want non-zero port != %d", newPort, oldPort)
		}
		if got := metricRebindCalls.Value() - rebindsBefore; got != 1 {
			t.Errorf("rebind count = %d, want 1", got)
		}

		// Stop the background sender before running final directness and ping
		// assertions so we don't compete for s1.tun.Inbound.
		cancel()
		senderWG.Wait()

		// Trigger traffic so m1 re-establishes a direct UDP path from newPort.
		// Because m1 dropped oldPort, m2's in-flight packets to oldPort could
		// not poison newPort; m1's outbound disco ping creates an allowed flow
		// on newPort and receives m2's pong.
		sendPingUntilReceived(t, s1, s2)
		mustDirect(t, logf, s1, s2)

		m2Addr := netip.MustParseAddrPort(s1.Status().Peer[s2.Public()].CurAddr)
		if st := m1FW.flowState(newPort, m2Addr); st != cfilFlowAllowed {
			t.Errorf("m1 flow state on new port %d for %v = %v, want allowed", newPort, m2Addr, st)
		}
		if got := metricRebindCalls.Value() - rebindsBefore; got != 1 {
			t.Errorf("rebind count after recovery = %d, want 1 (no rebind loop)", got)
		}
	})
}
