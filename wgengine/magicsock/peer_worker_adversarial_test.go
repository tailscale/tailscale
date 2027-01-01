// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"sync"
	"testing"
	"time"
)

// TestPeerDatapathIdleRetirementRace stresses aggressive idle retirement racing
// with new outbound packets to verify that no packet is stranded in p.txQueue
// and no data races occur between txWorker, txSendLoop, and connected sockets.
func TestPeerDatapathIdleRetirementRace(t *testing.T) {
	a, b := newDatapathTestStack(t, 1), newDatapathTestStack(t, 2)
	a.peerMode, b.peerMode = true, true
	configureDatapathTestStack(t, a, []*datapathTestStack{b})
	configureDatapathTestStack(t, b, []*datapathTestStack{a})

	// Aggressive idle timeout to force frequent worker + socket retirements.
	a.peer.setIdleTimeout(20 * time.Millisecond)

	// Warm session.
	injectDatapathBatch(t, a, [][]byte{datapathTestPacket(128, a.ip, b.ip, 1)})
	receiveDatapathPacket(t, b, 128, 1)

	// Interleave pauses around the 20ms idle boundary with single-packet sends.
	// If enqueueTX races with idle retirement and strands a packet in txQueue,
	// receiveDatapathPacket will time out.
	for i := range 20 {
		if i%2 == 0 {
			time.Sleep(25 * time.Millisecond)
		} else {
			time.Sleep(18 * time.Millisecond)
		}
		seq := uint64(100 + i)
		injectDatapathBatch(t, a, [][]byte{datapathTestPacket(128, a.ip, b.ip, seq)})
		receiveDatapathPacket(t, b, 128, seq)
	}
}

// TestSharedDatapathSlabPoolConcurrent verifies that concurrent get/put across
// multiple goroutines never aliases an in-use slab.
func TestSharedDatapathSlabPoolConcurrent(t *testing.T) {
	pool := &sharedDatapathSlabPool{
		free: make(chan *datapathSlab, 8),
	}
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id byte) {
			defer wg.Done()
			for range 200 {
				s := pool.get()
				if len(s.b) != datapathSlabSize {
					t.Errorf("slab size = %d, want %d", len(s.b), datapathSlabSize)
					return
				}
				s.b[0] = id
				s.b[len(s.b)-1] = id
				if s.b[0] != id || s.b[len(s.b)-1] != id {
					t.Errorf("slab aliased while owned by goroutine %d", id)
					return
				}
				pool.put(s)
			}
		}(byte(g + 1))
	}
	wg.Wait()
}

func TestSynthesizePeerICMPUnreachableAdversarial(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"1byte_v4", []byte{0x45}},
		{"1byte_v6", []byte{0x60}},
		{"short_v4", make([]byte, 19)},
		{"short_v6", make([]byte, 39)},
		{"bad_version", []byte{0x75, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2}},
		{"v4_nonfirst_frag", func() []byte {
			b := make([]byte, 28)
			b[0] = 0x45
			b[3] = 28
			b[6] = 0x00
			b[7] = 0x08 // frag offset = 64 bytes
			b[8] = 64
			b[9] = 17
			copy(b[12:16], []byte{100, 64, 0, 1})
			copy(b[16:20], []byte{100, 64, 0, 2})
			return b
		}()},
		{"v6_frag_ext_hdr", func() []byte {
			b := make([]byte, 56)
			b[0] = 0x60
			b[5] = 16
			b[6] = 44 // Fragment header
			b[7] = 64
			b[8], b[23] = 0xfd, 1
			b[24], b[39] = 0xfd, 2
			b[40] = 17
			b[42] = 0x00
			b[43] = 0x09 // offset=8, M=1
			return b
		}()},
		{"v4_unspecified_src", func() []byte {
			b := make([]byte, 28)
			b[0] = 0x45
			b[3] = 28
			b[8] = 64
			b[9] = 17
			copy(b[16:20], []byte{100, 64, 0, 2})
			return b
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := synthesizePeerICMPUnreachable(tc.raw); got != nil {
				t.Fatalf("synthesizePeerICMPUnreachable(%s) = %x, want nil", tc.name, got)
			}
		})
	}
}
