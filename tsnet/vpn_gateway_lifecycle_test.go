// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
package tsnet

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// replaceableTUN models the Android app's multi-descriptor TUN. When Android
// replaces the VPN interface, the old descriptor fails with EBADFD, which
// wireguard-go reports as os.ErrClosed, although the device continues on the
// new descriptor. Done reports permanent closure.
type replaceableTUN struct {
	fixtureVPNTUN
	done       chan struct{}
	closeOnce  sync.Once
	failWrites atomic.Int32
	zeroWrites atomic.Int32
	byteWrites bool
	failReads  atomic.Int32
	readErr    error
	events     chan tun.Event
}

func (d *replaceableTUN) Done() <-chan struct{}    { return d.done }
func (d *replaceableTUN) Events() <-chan tun.Event { return d.events }
func (d *replaceableTUN) close()                   { d.closeOnce.Do(func() { close(d.done) }) }
func (d *replaceableTUN) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	if d.failReads.Add(-1) >= 0 {
		return 0, d.readErr
	}
	select {
	case <-d.done:
		return 0, os.ErrClosed
	default:
	}
	n, err := d.fixtureVPNTUN.Read(slab, packets)
	if err == io.EOF {
		<-d.done
		return 0, os.ErrClosed
	}
	return n, err
}
func (d *replaceableTUN) Write(bs [][]byte, offset int) (int, error) {
	if d.zeroWrites.Add(-1) >= 0 {
		return 0, nil
	}
	if d.failWrites.Add(-1) >= 0 {
		return 0, os.ErrClosed // EBADFD from a replaced Android interface.
	}
	n, err := d.fixtureVPNTUN.Write(bs, offset)
	if err == nil && d.byteWrites {
		n = 0
		for _, b := range bs {
			n += len(b) - offset
		}
	}
	return n, err
}

// lifecycleGateway serves a synthetic client stack. The profile network is
// closed, so accepted flows are immediately rejected after the handshake:
// these tests exercise only device lifecycle, not forwarding policy.
func lifecycleGateway(t *testing.T, ctx context.Context) (*VPNGateway, *stack.Stack, *replaceableTUN) {
	closed, cancel := context.WithCancel(ctx)
	cancel()
	g, err := NewVPNGateway(ctx, &ProfileNetwork{ctx: closed})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	client := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	link := channel.New(128, 1280, "")
	if e := client.CreateNIC(1, link); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { client.Close(); link.Close(); client.Wait() })
	if e := client.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddrFrom4([4]byte{100, 100, 100, 99}).WithPrefix()}, stack.AddressProperties{}); e != nil {
		t.Fatal(e)
	}
	client.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	dev := &replaceableTUN{fixtureVPNTUN: fixtureVPNTUN{ctx: ctx, link: link}, done: make(chan struct{}), events: make(chan tun.Event)}
	t.Cleanup(dev.close)
	return g, client, dev
}

func dialGateway(ctx context.Context, client *stack.Stack) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	c, err := gonet.DialContextTCP(ctx, client, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{100, 64, 0, 9}), Port: 80}, ipv4.ProtocolNumber)
	if err != nil {
		return err
	}
	return c.Close()
}

// A write failing on a replaced descriptor previously canceled the whole
// gateway, and Serve then reported only "context canceled".
func TestVPNGatewaySurvivesInterfaceReplacement(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	g, client, dev := lifecycleGateway(t, ctx)
	dev.failWrites.Store(1)
	dev.failReads.Store(3)
	dev.readErr = os.ErrClosed
	served := make(chan error, 1)
	go func() { served <- g.Serve(dev) }()
	go func() { dev.events <- tun.EventUp }() // an undrained event must not block
	// The SYN-ACK is lost to the failed write; TCP retransmission completes it.
	if err := dialGateway(ctx, client); err != nil {
		t.Fatalf("handshake after interface replacement: %v", err)
	}
	if err := dialGateway(ctx, client); err != nil {
		t.Fatalf("second flow: %v", err)
	}
	s := g.Stats()
	if !s.Serving || s.WriteErrors != 1 || s.ReadErrors != 3 || !strings.Contains(s.LastWriteError, "closed") || s.StopCause != "" {
		t.Fatalf("stats after replacement: %+v", s)
	}
	if s.RejectedFlows == 0 || s.PacketsToDevice == 0 || s.PacketsFromDevice == 0 {
		t.Fatalf("counters: %+v", s)
	}
	// Permanent closure is terminal, and the cause names the device.
	dev.close()
	select {
	case err := <-served:
		if err == nil || errors.Is(err, context.Canceled) || !errors.Is(err, os.ErrClosed) || !strings.Contains(err.Error(), "VPN device") {
			t.Fatalf("Serve returned %v", err)
		}
	case <-ctx.Done():
		t.Fatal("Serve did not stop after device closure")
	}
	if s := g.Stats(); s.Serving || !strings.Contains(s.StopCause, "VPN device") {
		t.Fatalf("stop cause: %+v", s)
	}
}

// Persistent read failures stop the gateway with the original error rather
// than spinning forever.
func TestVPNGatewayPersistentReadFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	g, _, dev := lifecycleGateway(t, ctx)
	g.readFailureWindow = 200 * time.Millisecond
	errIO := errors.New("input/output error")
	dev.readErr = errIO
	dev.failReads.Store(1 << 30)
	err := g.Serve(dev)
	if !errors.Is(err, errIO) || !strings.Contains(g.Stats().StopCause, "input/output error") {
		t.Fatalf("Serve: %v, stats %+v", err, g.Stats())
	}
}

// Closing the gateway reports its own cause, not a device error.
func TestVPNGatewayCloseCause(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	g, _, dev := lifecycleGateway(t, ctx)
	served := make(chan error, 1)
	go func() { served <- g.Serve(dev) }()
	time.Sleep(50 * time.Millisecond)
	g.cancel(errGatewayClosed)
	dev.close()
	if err := <-served; !errors.Is(err, errGatewayClosed) {
		t.Fatalf("Serve: %v", err)
	}
}

func TestVPNGatewayDestinationDiagnosticsOptIn(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	g, _, _ := lifecycleGateway(t, ctx)
	g.recentFailures = []VPNGatewayFlowFailure{{Destination: "100.64.0.9:80"}}
	g.SetDestinationDiagnostics(false)
	if len(g.Stats().RecentFailures) != 0 {
		t.Fatal("destinations kept after diagnostics disabled")
	}
}

func TestVPNGatewayCountsShortWrite(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	g, client, dev := lifecycleGateway(t, ctx)
	dev.zeroWrites.Store(1)
	served := make(chan error, 1)
	go func() { served <- g.Serve(dev) }()
	defer func() { cancel(); dev.close(); <-served }()
	if err := dialGateway(ctx, client); err != nil {
		t.Fatalf("handshake after short write: %v", err)
	}
	if s := g.Stats(); s.WriteErrors != 1 || s.LastWriteError != io.ErrShortWrite.Error() {
		t.Fatalf("short write counted as delivery: %+v", s)
	}
}

func TestVPNGatewayAcceptsByteWriteCounts(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	g, client, dev := lifecycleGateway(t, ctx)
	dev.byteWrites = true
	served := make(chan error, 1)
	go func() { served <- g.Serve(dev) }()
	defer func() { cancel(); dev.close(); <-served }()
	if err := dialGateway(ctx, client); err != nil {
		t.Fatal(err)
	}
	if s := g.Stats(); s.WriteErrors != 0 || s.PacketsToDevice == 0 {
		t.Fatalf("byte count treated as packet count: %+v", s)
	}
}
