// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package batching

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"tailscale.com/control/controlknobs"
	"tailscale.com/net/neterror"
	"tailscale.com/net/packet"
	"tailscale.com/version"
)

func TestWindowsBatchingUnconnected(t *testing.T) {
	for _, tc := range []struct {
		name    string
		network string
		addr    string
	}{
		{"udp4", "udp4", "127.0.0.1:0"},
		{"udp6", "udp6", "[::1]:0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rxPC, err := net.ListenPacket(tc.network, tc.addr)
			if err != nil {
				t.Skipf("listen %s %s: %v", tc.network, tc.addr, err)
			}
			defer rxPC.Close()
			txPC, err := net.ListenPacket(tc.network, tc.addr)
			if err != nil {
				t.Fatalf("tx listen: %v", err)
			}
			defer txPC.Close()

			rxConn, ok := TryUpgradeToConn(rxPC.(*net.UDPConn), tc.network, "", nil).(Conn)
			if !ok {
				t.Fatalf("rx TryUpgradeToConn did not return Conn")
			}
			txConn, ok := TryUpgradeToConn(txPC.(*net.UDPConn), tc.network, "", nil).(Conn)
			if !ok {
				t.Fatalf("tx TryUpgradeToConn did not return Conn")
			}

			dst := rxConn.LocalAddr().(*net.UDPAddr).AddrPort()
			srcWant := txConn.LocalAddr().(*net.UDPAddr).AddrPort()
			srcWant = netip.AddrPortFrom(srcWant.Addr().Unmap(), srcWant.Port())

			// 16 packets: 15 equal-size (1200B) + 1 smaller tail (400B) to exercise USO+URO.
			const nPkts = 16
			const offset = packet.GeneveFixedHeaderLength
			buffs := make([][]byte, nPkts)
			want := make([][]byte, nPkts)
			for i := range nPkts {
				sz := 1200
				if i == nPkts-1 {
					sz = 400
				}
				buf := make([]byte, offset+sz)
				for j := range sz {
					buf[offset+j] = byte((i*31 + j) & 0xff)
				}
				buffs[i] = buf
				want[i] = buf[offset:]
			}

			if err := txConn.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, offset); err != nil {
				t.Fatalf("WriteBatchTo: %v", err)
			}

			slab := make([]byte, 2*ReadSlabMultiple)
			pkts := make([]ReceivedPacket, MinimumReadBatchSize)
			rxConn.SetReadDeadline(time.Now().Add(2 * time.Second))

			var got [][]byte
			for len(got) < nPkts {
				n, err := rxConn.ReadBatch(slab, pkts)
				if err != nil {
					t.Fatalf("ReadBatch (got %d/%d): %v", len(got), nPkts, err)
				}
				for i := range n {
					if pkts[i].Source != srcWant {
						t.Fatalf("pkt[%d] source = %v, want %v", len(got)+i, pkts[i].Source, srcWant)
					}
					cp := append([]byte(nil), slab[pkts[i].Offset:pkts[i].Offset+pkts[i].Size]...)
					got = append(got, cp)
				}
			}
			for i := range nPkts {
				if !bytes.Equal(got[i], want[i]) {
					t.Fatalf("pkt %d payload mismatch: got len %d, want len %d", i, len(got[i]), len(want[i]))
				}
			}
		})
	}
}

func TestWindowsBatchingConnected(t *testing.T) {
	for _, tc := range []struct {
		name    string
		network string
		addr    string
	}{
		{"udp4", "udp4", "127.0.0.1:0"},
		{"udp6", "udp6", "[::1]:0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rxPC, err := net.ListenPacket(tc.network, tc.addr)
			if err != nil {
				t.Skipf("listen %s %s: %v", tc.network, tc.addr, err)
			}
			defer rxPC.Close()
			txRaw, err := net.Dial(tc.network, rxPC.LocalAddr().String())
			if err != nil {
				t.Fatalf("dial %s: %v", tc.network, err)
			}
			defer txRaw.Close()

			rxConn := TryUpgradeToConn(rxPC.(*net.UDPConn), tc.network, "", nil).(Conn)
			txConn := TryUpgradeToConn(txRaw.(*net.UDPConn), tc.network, "", nil).(Conn)

			const nPkts = 12
			buffs := make([][]byte, nPkts)
			for i := range nPkts {
				b := make([]byte, 512)
				binary.BigEndian.PutUint32(b, uint32(i))
				buffs[i] = b
			}

			// Zero AddrPort selects connected-socket TX path.
			if err := txConn.WriteBatchTo(buffs, netip.AddrPort{}, packet.GeneveHeader{}, 0); err != nil {
				t.Fatalf("connected WriteBatchTo: %v", err)
			}

			slab := make([]byte, ReadSlabMultiple)
			pkts := make([]ReceivedPacket, MinimumReadBatchSize)
			rxConn.SetReadDeadline(time.Now().Add(2 * time.Second))

			seen := 0
			for seen < nPkts {
				n, err := rxConn.ReadBatch(slab, pkts)
				if err != nil {
					t.Fatalf("ReadBatch: %v", err)
				}
				for i := range n {
					gotIdx := binary.BigEndian.Uint32(slab[pkts[i].Offset : pkts[i].Offset+4])
					if int(gotIdx) != seen {
						t.Fatalf("pkt %d idx=%d, want %d", seen, gotIdx, seen)
					}
					seen++
				}
			}

			// Also test connected ReadBatch on txConn.
			txAddr := txConn.LocalAddr().(*net.UDPAddr).AddrPort()
			reply := [][]byte{[]byte("pong-connected")}
			if err := rxConn.WriteBatchTo(reply, txAddr, packet.GeneveHeader{}, 0); err != nil {
				t.Fatalf("reply WriteBatchTo: %v", err)
			}
			txConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			rn, err := txConn.ReadBatch(slab, pkts)
			if err != nil {
				t.Fatalf("connected ReadBatch: %v", err)
			}
			if rn != 1 || string(slab[pkts[0].Offset:pkts[0].Offset+pkts[0].Size]) != "pong-connected" {
				t.Fatalf("unexpected connected reply: rn=%d data=%q", rn, string(slab[pkts[0].Offset:pkts[0].Offset+pkts[0].Size]))
			}
			rxAP := rxConn.LocalAddr().(*net.UDPAddr).AddrPort()
			rxAP = netip.AddrPortFrom(rxAP.Addr().Unmap(), rxAP.Port())
			if pkts[0].Source != rxAP {
				t.Fatalf("connected ReadBatch source=%v, want %v", pkts[0].Source, rxAP)
			}
		})
	}
}

func TestWindowsBatchingGeneveAndLargeBatch(t *testing.T) {
	rxPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rxPC.Close()
	txPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer txPC.Close()

	rxConn := TryUpgradeToConn(rxPC.(*net.UDPConn), "udp4", "", nil).(Conn)
	txConn := TryUpgradeToConn(txPC.(*net.UDPConn), "udp4", "", nil).(Conn)

	// 80 packets (> udpSegmentMaxDatagrams=64, <= MaximumWriteBatchSize=128) with Geneve header.
	const nPkts = 80
	const offset = packet.GeneveFixedHeaderLength
	var gh packet.GeneveHeader
	gh.VNI.Set(0x123456)
	gh.Control = true

	buffs := make([][]byte, nPkts)
	for i := range nPkts {
		b := make([]byte, offset+256)
		binary.BigEndian.PutUint32(b[offset:], uint32(i))
		buffs[i] = b
	}

	dst := rxConn.LocalAddr().(*net.UDPAddr).AddrPort()
	if err := txConn.WriteBatchTo(buffs, dst, gh, offset); err != nil {
		t.Fatalf("WriteBatchTo with Geneve: %v", err)
	}

	slab := make([]byte, 2*ReadSlabMultiple)
	pkts := make([]ReceivedPacket, MinimumReadBatchSize)
	rxConn.SetReadDeadline(time.Now().Add(2 * time.Second))

	seen := 0
	for seen < nPkts {
		n, err := rxConn.ReadBatch(slab, pkts)
		if err != nil {
			t.Fatalf("ReadBatch (seen=%d): %v", seen, err)
		}
		for i := range n {
			raw := slab[pkts[i].Offset : pkts[i].Offset+pkts[i].Size]
			if len(raw) != offset+256 {
				t.Fatalf("pkt %d len=%d, want %d", seen, len(raw), offset+256)
			}
			var decoded packet.GeneveHeader
			if err := decoded.Decode(raw); err != nil {
				t.Fatalf("pkt %d Geneve Decode: %v", seen, err)
			}
			if decoded.VNI != gh.VNI || !decoded.Control {
				t.Fatalf("pkt %d Geneve=%+v, want %+v", seen, decoded, gh)
			}
			idx := binary.BigEndian.Uint32(raw[offset:])
			if int(idx) != seen {
				t.Fatalf("pkt %d idx=%d, want %d", seen, idx, seen)
			}
			seen++
		}
	}
}

type fakeWinMsgConn struct {
	writeMsgCalls   int
	writeToCalls    int
	writeMsgErr     error
	writtenPayloads [][]byte
}

func (f *fakeWinMsgConn) ReadMsgUDPAddrPort(b, oob []byte) (int, int, int, netip.AddrPort, error) {
	return 0, 0, 0, netip.AddrPort{}, io.EOF
}

func (f *fakeWinMsgConn) WriteMsgUDPAddrPort(b, oob []byte, addr netip.AddrPort) (int, int, error) {
	f.writeMsgCalls++
	if f.writeMsgErr != nil {
		return 0, 0, f.writeMsgErr
	}
	f.writtenPayloads = append(f.writtenPayloads, append([]byte(nil), b...))
	return len(b), len(oob), nil
}

func (f *fakeWinMsgConn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	f.writeToCalls++
	f.writtenPayloads = append(f.writtenPayloads, append([]byte(nil), b...))
	return len(b), nil
}

func (f *fakeWinMsgConn) Write(b []byte) (int, error) {
	f.writeToCalls++
	f.writtenPayloads = append(f.writtenPayloads, append([]byte(nil), b...))
	return len(b), nil
}

func TestWindowsUSORuntimeDisableFallback(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	wc := TryUpgradeToConn(pc.(*net.UDPConn), "udp4", "", nil).(*windowsBatchingConn)
	wc.txOffload.Store(true)
	fake := &fakeWinMsgConn{writeMsgErr: windows.WSAEOPNOTSUPP}
	wc.mc = fake

	const offset = packet.GeneveFixedHeaderLength
	var gh packet.GeneveHeader
	gh.VNI.Set(0xabcdef)

	buffs := [][]byte{
		make([]byte, offset+100),
		make([]byte, offset+100),
		make([]byte, offset+100),
	}
	for i, b := range buffs {
		b[offset] = byte(i + 1)
	}

	err = wc.WriteBatchTo(buffs, netip.MustParseAddrPort("127.0.0.1:9999"), gh, offset)
	errGSO, ok := errors.AsType[neterror.ErrUDPGSODisabled](err)
	if !ok {
		t.Fatalf("got err %v, want ErrUDPGSODisabled", err)
	}
	if errGSO.RetryErr != nil {
		t.Fatalf("RetryErr = %v, want nil", errGSO.RetryErr)
	}
	if wc.txOffload.Load() {
		t.Fatal("txOffload still true after USO failure")
	}
	if fake.writeMsgCalls != 1 || fake.writeToCalls != 3 {
		t.Fatalf("calls: writeMsg=%d writeTo=%d, want 1 and 3", fake.writeMsgCalls, fake.writeToCalls)
	}
	for i, p := range fake.writtenPayloads {
		if len(p) != offset+100 || p[offset] != byte(i+1) {
			t.Fatalf("retried payload %d len=%d marker=%d", i, len(p), p[offset])
		}
	}

	// Subsequent WriteBatchTo skips USO completely.
	if err := wc.WriteBatchTo(buffs, netip.MustParseAddrPort("127.0.0.1:9999"), gh, offset); err != nil {
		t.Fatalf("second WriteBatchTo: %v", err)
	}
	if fake.writeMsgCalls != 1 || fake.writeToCalls != 6 {
		t.Fatalf("after second call: writeMsg=%d writeTo=%d, want 1 and 6", fake.writeMsgCalls, fake.writeToCalls)
	}
}

func TestWindowsBatchingControlKnobsDisable(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	var knobs controlknobs.Knobs
	knobs.DisableUDPGSO.Store(true)
	knobs.DisableUDPGRO.Store(true)

	wc := TryUpgradeToConn(pc.(*net.UDPConn), "udp4", "", &knobs).(*windowsBatchingConn)
	if wc.txOffload.Load() || wc.rxOffload {
		t.Fatalf("expected both offloads disabled, got tx=%v rx=%v", wc.txOffload.Load(), wc.rxOffload)
	}
}

func TestWindowsBatchingValidationDeadlineAndClose(t *testing.T) {
	rxPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rxConn := TryUpgradeToConn(rxPC.(*net.UDPConn), "udp4", "", nil).(Conn)

	if _, _, err := rxConn.ReadFromUDPAddrPort(make([]byte, 64)); err == nil {
		t.Fatal("expected ReadFromUDPAddrPort error")
	}
	if _, err := rxConn.ReadBatch(make([]byte, ReadSlabMultiple-1), make([]ReceivedPacket, MinimumReadBatchSize)); err == nil {
		t.Fatal("expected short slab error")
	}
	if _, err := rxConn.ReadBatch(make([]byte, ReadSlabMultiple), make([]ReceivedPacket, MinimumReadBatchSize-1)); err == nil {
		t.Fatal("expected short packets error")
	}

	// Deadline wakeup.
	slab := make([]byte, ReadSlabMultiple)
	pkts := make([]ReceivedPacket, MinimumReadBatchSize)
	rxConn.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	if _, err := rxConn.ReadBatch(slab, pkts); !errors.Is(err, os.ErrDeadlineExceeded) {
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("expected timeout error, got %v", err)
		}
	}

	// Close wakeup.
	rxConn.SetReadDeadline(time.Time{})
	done := make(chan error, 1)
	go func() {
		_, err := rxConn.ReadBatch(slab, pkts)
		done <- err
	}()
	time.Sleep(25 * time.Millisecond)
	rxConn.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected error after Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadBatch did not wake up after Close")
	}
}

func TestWindowsBatchingZeroAllocs(t *testing.T) {
	if version.IsRace() {
		t.Skip("sync.Pool drops entries under -race")
	}
	rxPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rxPC.Close()
	txPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer txPC.Close()

	rxConn := TryUpgradeToConn(rxPC.(*net.UDPConn), "udp4", "", nil).(Conn)
	txConn := TryUpgradeToConn(txPC.(*net.UDPConn), "udp4", "", nil).(Conn)
	dst := rxConn.LocalAddr().(*net.UDPAddr).AddrPort()

	const nPkts = 8
	buffs := make([][]byte, nPkts)
	for i := range nPkts {
		buffs[i] = make([]byte, 512)
	}
	slab := make([]byte, ReadSlabMultiple)
	pkts := make([]ReceivedPacket, MinimumReadBatchSize)

	// Warm pools.
	if err := txConn.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0); err != nil {
		t.Fatal(err)
	}
	rxConn.SetReadDeadline(time.Now().Add(time.Second))
	for got := 0; got < nPkts; {
		n, err := rxConn.ReadBatch(slab, pkts)
		if err != nil {
			t.Fatal(err)
		}
		got += n
	}

	allocs := testing.AllocsPerRun(50, func() {
		if err := txConn.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0); err != nil {
			t.Fatal(err)
		}
		for got := 0; got < nPkts; {
			n, err := rxConn.ReadBatch(slab, pkts)
			if err != nil {
				t.Fatal(err)
			}
			got += n
		}
	})
	if allocs != 0 {
		t.Fatalf("steady-state WriteBatchTo+ReadBatch allocs = %.1f, want 0", allocs)
	}
}
