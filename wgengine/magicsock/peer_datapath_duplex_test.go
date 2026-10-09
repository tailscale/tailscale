// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"encoding/binary"
	"fmt"
	"sync"
	"testing"
	"time"
)

// Both directions submit/drain independently, with bounded 16-packet turns.
// Main test checks worker results; no fatal testing calls occur in a worker.
func TestMagicDatapathFullDuplex(t *testing.T) {
	a, b := newDatapathTestStack(t, 1), newDatapathTestStack(t, 2)
	a.peerMode, b.peerMode = true, true
	configureDatapathTestStack(t, a, []*datapathTestStack{b})
	configureDatapathTestStack(t, b, []*datapathTestStack{a})
	for _, d := range [][2]*datapathTestStack{{a, b}, {b, a}} {
		injectDatapathBatch(t, d[0], [][]byte{datapathTestPacket(1280, d[0].ip, d[1].ip, 999)})
		receiveDatapathPacket(t, d[1], 1280, 999)
	}
	results := make(chan error, 2)
	for _, d := range [][2]*datapathTestStack{{a, b}, {b, a}} {
		go func() {
			deadline := time.NewTimer(10 * time.Second)
			defer deadline.Stop()
			for turn := range 64 {
				batch := make([][]byte, 16)
				for j := range batch {
					batch[j] = datapathTestPacket(1280, d[0].ip, d[1].ip, uint64(turn*16+j))
				}
				select {
				case d[0].tun.out <- batch:
				case <-deadline.C:
					results <- fmt.Errorf("duplex submit timeout")
					return
				}
				for j := range batch {
					select {
					case p := <-d[1].tun.in:
						if len(p) != 1280 || binary.BigEndian.Uint64(p[28:]) != uint64(turn*16+j) {
							results <- fmt.Errorf("duplex mismatch")
							return
						}
					case <-deadline.C:
						results <- fmt.Errorf("duplex receive timeout")
						return
					}
				}
			}
			results <- nil
		}()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
}

func BenchmarkMagicDatapathDuplex(b *testing.B) {
	for _, mode := range []string{"Device", "Peer"} {
		for _, window := range []int{1, 16, 64} {
			b.Run(fmt.Sprintf("%s/bytes=1280/window=%d", mode, window), func(b *testing.B) { benchmarkMagicDatapathDuplex(b, window, mode == "Peer") })
		}
	}
}
func benchmarkMagicDatapathDuplex(b *testing.B, window int, peerMode bool) {
	a, r := newDatapathTestStack(b, 1), newDatapathTestStack(b, 2)
	a.peerMode, r.peerMode = peerMode, peerMode
	configureDatapathTestStack(b, a, []*datapathTestStack{r})
	configureDatapathTestStack(b, r, []*datapathTestStack{a})
	for _, d := range [][2]*datapathTestStack{{a, r}, {r, a}} {
		injectDatapathBatch(b, d[0], [][]byte{datapathTestPacket(1280, d[0].ip, d[1].ip, 999)})
		receiveDatapathPacket(b, d[1], 1280, 999)
	}
	start := make(chan struct{})
	errors := make(chan error, 2)
	var ready, done sync.WaitGroup
	ready.Add(2)
	for _, d := range [][2]*datapathTestStack{{a, r}, {r, a}} {
		batch := make([][]byte, window)
		for j := range batch {
			batch[j] = datapathTestPacket(1280, d[0].ip, d[1].ip, uint64(j))
		}
		done.Go(func() {
			watchdog := time.NewTimer(45 * time.Second)
			defer watchdog.Stop()
			ready.Done()
			<-start
			for i := range b.N {
				for j, p := range batch {
					binary.BigEndian.PutUint64(p[28:], uint64(i)*uint64(window)+uint64(j))
				}
				select {
				case d[0].tun.out <- batch:
				case <-watchdog.C:
					errors <- fmt.Errorf("duplex submit watchdog")
					return
				}
				for j := range window {
					select {
					case p := <-d[1].tun.in:
						if len(p) != 1280 || binary.BigEndian.Uint64(p[28:]) != uint64(i)*uint64(window)+uint64(j) {
							errors <- fmt.Errorf("duplex mismatch")
							return
						}
					case <-watchdog.C:
						errors <- fmt.Errorf("duplex receive watchdog")
						return
					}
				}
			}
			errors <- nil
		})
	}
	ready.Wait()
	b.ReportAllocs()
	b.SetBytes(int64(1280 * window * 2))
	b.ResetTimer()
	close(start)
	done.Wait()
	b.StopTimer()
	for range 2 {
		if err := <-errors; err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(window*2), "ns/delivered")
}
