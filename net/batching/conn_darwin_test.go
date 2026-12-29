// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin

package batching

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"tailscale.com/net/packet"
	"tailscale.com/version"
)

func TestDarwinBatchingUnconnectedIPv4AndIPv6(t *testing.T) {
	tests := []struct {
		name    string
		network string
		ip      net.IP
	}{
		{"udp4", "udp4", net.IPv4(127, 0, 0, 1)},
		{"udp6", "udp6", net.IPv6loopback},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rxRaw, err := net.ListenUDP(tc.network, &net.UDPAddr{IP: tc.ip})
			if err != nil {
				t.Skipf("cannot listen %s on loopback: %v", tc.network, err)
			}
			defer rxRaw.Close()

			txRaw, err := net.ListenUDP(tc.network, &net.UDPAddr{IP: tc.ip})
			if err != nil {
				t.Fatal(err)
			}
			defer txRaw.Close()

			rxConn, ok := TryUpgradeToConn(rxRaw, tc.network, "", nil).(Conn)
			if !ok {
				t.Fatal("failed to upgrade rx UDPConn")
			}
			txConn, ok := TryUpgradeToConn(txRaw, tc.network, "", nil).(Conn)
			if !ok {
				t.Fatal("failed to upgrade tx UDPConn")
			}

			dstAP := rxRaw.LocalAddr().(*net.UDPAddr).AddrPort()
			dstAP = netip.AddrPortFrom(dstAP.Addr().Unmap(), dstAP.Port())
			wantSrc := txRaw.LocalAddr().(*net.UDPAddr).AddrPort()
			wantSrc = netip.AddrPortFrom(wantSrc.Addr().Unmap(), wantSrc.Port())

			const count = 16
			const offset = packet.GeneveFixedHeaderLength
			buffs := make([][]byte, count)
			for i := range buffs {
				b := make([]byte, offset+80+i)
				b[offset] = byte(i + 1)
				b[len(b)-1] = byte(0xA0 + i)
				buffs[i] = b
			}

			if err := txConn.WriteBatchTo(buffs, dstAP, packet.GeneveHeader{}, offset); err != nil {
				t.Fatalf("WriteBatchTo: %v", err)
			}

			slab := make([]byte, ReadSlabMultiple*2)
			pkts := make([]ReceivedPacket, MinimumReadBatchSize)
			if err := rxConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}

			got := 0
			for got < count {
				n, err := rxConn.ReadBatch(slab, pkts)
				if err != nil {
					t.Fatalf("ReadBatch (got %d/%d): %v", got, count, err)
				}
				if n == 0 {
					t.Fatal("ReadBatch returned 0 packets without error")
				}
				for i := range n {
					p := pkts[i]
					wantSize := 80 + got
					if p.Size != wantSize {
						t.Fatalf("pkt %d size = %d, want %d", got, p.Size, wantSize)
					}
					if p.Source != wantSrc {
						t.Fatalf("pkt %d source = %v, want %v", got, p.Source, wantSrc)
					}
					payload := slab[p.Offset : p.Offset+p.Size]
					if payload[0] != byte(got+1) || payload[len(payload)-1] != byte(0xA0+got) {
						t.Fatalf("pkt %d corrupted payload endpoints: first=%d last=%d", got, payload[0], payload[len(payload)-1])
					}
					got++
				}
			}
		})
	}
}

func TestDarwinBatchingConnectedIPv4AndIPv6(t *testing.T) {
	tests := []struct {
		name    string
		network string
		ip      net.IP
	}{
		{"udp4", "udp4", net.IPv4(127, 0, 0, 1)},
		{"udp6", "udp6", net.IPv6loopback},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			aRaw, err := net.ListenUDP(tc.network, &net.UDPAddr{IP: tc.ip})
			if err != nil {
				t.Skipf("cannot listen %s on loopback: %v", tc.network, err)
			}
			defer aRaw.Close()

			bRaw, err := net.DialUDP(tc.network, &net.UDPAddr{IP: tc.ip}, aRaw.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer bRaw.Close()

			// Also connect a second socket in reverse to test connected ReadBatch.
			aConn, ok := TryUpgradeToConn(aRaw, tc.network, "", nil).(Conn)
			if !ok {
				t.Fatal("failed to upgrade aRaw")
			}
			bConn, ok := TryUpgradeToConn(bRaw, tc.network, "", nil).(Conn)
			if !ok {
				t.Fatal("failed to upgrade bRaw")
			}

			const count = 12
			const offset = packet.GeneveFixedHeaderLength
			buffs := make([][]byte, count)
			for i := range buffs {
				b := make([]byte, offset+64)
				b[offset] = byte(i + 1)
				buffs[i] = b
			}

			// Connected WriteBatchTo with zero AddrPort (msg.Name == nil).
			if err := bConn.WriteBatchTo(buffs, netip.AddrPort{}, packet.GeneveHeader{}, offset); err != nil {
				t.Fatalf("WriteBatchTo(connected): %v", err)
			}

			slab := make([]byte, ReadSlabMultiple*2)
			pkts := make([]ReceivedPacket, MinimumReadBatchSize)
			aConn.SetReadDeadline(time.Now().Add(2 * time.Second))

			got := 0
			for got < count {
				n, err := aConn.ReadBatch(slab, pkts)
				if err != nil {
					t.Fatalf("ReadBatch: %v", err)
				}
				for i := range n {
					if pkts[i].Size != 64 || slab[pkts[i].Offset] != byte(got+1) {
						t.Fatalf("pkt %d mismatch: size=%d marker=%d", got, pkts[i].Size, slab[pkts[i].Offset])
					}
					got++
				}
			}

			// Send back from aConn -> bConn (connected ReadBatch with msg.Name == nil).
			bAP := bRaw.LocalAddr().(*net.UDPAddr).AddrPort()
			bAP = netip.AddrPortFrom(bAP.Addr().Unmap(), bAP.Port())
			wantA := aRaw.LocalAddr().(*net.UDPAddr).AddrPort()
			wantA = netip.AddrPortFrom(wantA.Addr().Unmap(), wantA.Port())

			if err := aConn.WriteBatchTo(buffs, bAP, packet.GeneveHeader{}, offset); err != nil {
				t.Fatalf("WriteBatchTo(a->b): %v", err)
			}
			bConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			got = 0
			for got < count {
				n, err := bConn.ReadBatch(slab, pkts)
				if err != nil {
					t.Fatalf("connected ReadBatch: %v", err)
				}
				for i := range n {
					if pkts[i].Source != wantA {
						t.Fatalf("connected ReadBatch pkt %d source = %v, want %v", got, pkts[i].Source, wantA)
					}
					if pkts[i].Size != 64 || slab[pkts[i].Offset] != byte(got+1) {
						t.Fatalf("connected ReadBatch pkt %d mismatch", got)
					}
					got++
				}
			}
		})
	}
}

func TestDarwinBatchingLargeBatchAndGeneve(t *testing.T) {
	rxRaw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rxRaw.Close()
	txRaw, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, rxRaw.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer txRaw.Close()

	rxConn := TryUpgradeToConn(rxRaw, "udp4", "", nil).(Conn)
	txConn := TryUpgradeToConn(txRaw, "udp4", "", nil).(Conn)

	// Send > darwinMaxBatchSize (e.g. 96 packets <= MaximumWriteBatchSize) with Geneve header.
	const count = 96
	const offset = packet.GeneveFixedHeaderLength
	var gh packet.GeneveHeader
	gh.VNI.Set(42)
	gh.Protocol = packet.GeneveProtocolDisco

	buffs := make([][]byte, count)
	for i := range buffs {
		b := make([]byte, offset+48)
		b[offset] = byte(i)
		buffs[i] = b
	}

	if err := txConn.WriteBatchTo(buffs, netip.AddrPort{}, gh, offset); err != nil {
		t.Fatalf("WriteBatchTo(large+geneve): %v", err)
	}

	slab := make([]byte, ReadSlabMultiple*2)
	pkts := make([]ReceivedPacket, MinimumReadBatchSize)
	rxConn.SetReadDeadline(time.Now().Add(2 * time.Second))

	got := 0
	for got < count {
		n, err := rxConn.ReadBatch(slab, pkts)
		if err != nil {
			t.Fatalf("ReadBatch (got %d/%d): %v", got, count, err)
		}
		for i := range n {
			p := pkts[i]
			if p.Size != offset+48 {
				t.Fatalf("pkt %d size = %d, want %d", got, p.Size, offset+48)
			}
			var decoded packet.GeneveHeader
			if err := decoded.Decode(slab[p.Offset : p.Offset+p.Size]); err != nil {
				t.Fatalf("pkt %d Geneve Decode: %v", got, err)
			}
			if decoded.VNI.Get() != 42 {
				t.Fatalf("pkt %d VNI = %d, want 42", got, decoded.VNI.Get())
			}
			if slab[p.Offset+offset] != byte(got) {
				t.Fatalf("pkt %d payload[0] = %d, want %d", got, slab[p.Offset+offset], got)
			}
			got++
		}
	}
}

func TestDarwinBatchingErrorsAndWakeup(t *testing.T) {
	rxRaw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rxRaw.Close()

	rxConn := TryUpgradeToConn(rxRaw, "udp4", "", nil).(Conn)

	// ReadFromUDPAddrPort is unsupported on batching.Conn.
	if _, _, err := rxConn.ReadFromUDPAddrPort(make([]byte, 64)); err == nil {
		t.Fatal("expected error from ReadFromUDPAddrPort")
	}

	// Short slab and short packets slice must fail validation.
	if _, err := rxConn.ReadBatch(make([]byte, ReadSlabMultiple-1), make([]ReceivedPacket, MinimumReadBatchSize)); err == nil {
		t.Fatal("expected error for short slab")
	}
	if _, err := rxConn.ReadBatch(make([]byte, ReadSlabMultiple), make([]ReceivedPacket, MinimumReadBatchSize-1)); err == nil {
		t.Fatal("expected error for short packets slice")
	}

	// IPv6 destination on udp4 socket must return an error.
	if err := rxConn.WriteBatchTo([][]byte{make([]byte, 32)}, netip.MustParseAddrPort("[::1]:1234"), packet.GeneveHeader{}, 0); err == nil {
		t.Fatal("expected error writing IPv6 addr on udp4 socket")
	}

	// Read deadline must wake up blocked ReadBatch cleanly.
	slab := make([]byte, ReadSlabMultiple)
	pkts := make([]ReceivedPacket, MinimumReadBatchSize)
	rxConn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := rxConn.ReadBatch(slab, pkts); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("ReadBatch deadline err = %v, want os.ErrDeadlineExceeded", err)
	}

	// Reset deadline and verify Close() unblocks a blocked ReadBatch.
	rxConn.SetReadDeadline(time.Time{})
	done := make(chan error, 1)
	go func() {
		_, err := rxConn.ReadBatch(slab, pkts)
		done <- err
	}()
	time.Sleep(30 * time.Millisecond)
	rxConn.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected error after Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadBatch did not unblock on Close")
	}
}

func TestDarwinBatchingZeroAllocs(t *testing.T) {
	if version.IsRace() {
		t.Skip("sync.Pool drops entries under -race")
	}
	rxRaw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rxRaw.Close()
	txRaw, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, rxRaw.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer txRaw.Close()

	rxConn := TryUpgradeToConn(rxRaw, "udp4", "", nil).(Conn)
	txConn := TryUpgradeToConn(txRaw, "udp4", "", nil).(Conn)

	buffs := [][]byte{bytes.Repeat([]byte{0x42}, 128), bytes.Repeat([]byte{0x43}, 128)}
	slab := make([]byte, ReadSlabMultiple)
	pkts := make([]ReceivedPacket, MinimumReadBatchSize)

	// Warm pools.
	if err := txConn.WriteBatchTo(buffs, netip.AddrPort{}, packet.GeneveHeader{}, 0); err != nil {
		t.Fatal(err)
	}
	for got := 0; got < len(buffs); {
		n, err := rxConn.ReadBatch(slab, pkts)
		if err != nil {
			t.Fatal(err)
		}
		got += n
	}

	allocs := testing.AllocsPerRun(50, func() {
		if err := txConn.WriteBatchTo(buffs, netip.AddrPort{}, packet.GeneveHeader{}, 0); err != nil {
			t.Fatal(err)
		}
		for got := 0; got < len(buffs); {
			n, err := rxConn.ReadBatch(slab, pkts)
			if err != nil {
				t.Fatal(err)
			}
			got += n
		}
	})
	if allocs > 0 {
		t.Fatalf("steady-state ReadBatch+WriteBatchTo allocs = %v, want 0", allocs)
	}
}

func TestDarwinBatchingJumboFallback(t *testing.T) {
	rxRaw, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rxRaw.Close()
	txRaw, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, rxRaw.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer txRaw.Close()

	rxConn := TryUpgradeToConn(rxRaw, "udp4", "", nil).(*darwinBatchingConn)
	txConn := TryUpgradeToConn(txRaw, "udp4", "", nil).(Conn)

	// Send a datagram larger than darwinDefaultReadSlotSize (4096) but within
	// macOS's default net.inet.udp.maxdgram (9216).
	const jumboSize = 5000
	jumbo := bytes.Repeat([]byte{0x7A}, jumboSize)
	if err := txConn.WriteBatchTo([][]byte{jumbo}, netip.AddrPort{}, packet.GeneveHeader{}, 0); err != nil {
		t.Fatalf("WriteBatchTo(jumbo 1): %v", err)
	}

	slab := make([]byte, ReadSlabMultiple*2)
	pkts := make([]ReceivedPacket, MinimumReadBatchSize)
	rxConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := rxConn.ReadBatch(slab, pkts); err != nil {
		t.Fatalf("ReadBatch(jumbo 1): %v", err)
	}
	if got := rxConn.readSlotSize.Load(); got != darwinLargeReadSlotSize {
		t.Fatalf("readSlotSize after MSG_TRUNC = %d, want %d", got, darwinLargeReadSlotSize)
	}

	// Second jumbo datagram must now be received completely intact.
	if err := txConn.WriteBatchTo([][]byte{jumbo}, netip.AddrPort{}, packet.GeneveHeader{}, 0); err != nil {
		t.Fatalf("WriteBatchTo(jumbo 2): %v", err)
	}
	n, err := rxConn.ReadBatch(slab, pkts)
	if err != nil {
		t.Fatalf("ReadBatch(jumbo 2): %v", err)
	}
	if n != 1 || pkts[0].Size != jumboSize {
		t.Fatalf("ReadBatch(jumbo 2) = (%d, size=%d), want (1, %d)", n, pkts[0].Size, jumboSize)
	}
}
