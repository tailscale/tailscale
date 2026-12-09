// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package rioconn_test

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"

	"tailscale.com/net/batching"
	"tailscale.com/net/neterror"
	"tailscale.com/net/packet"
	"tailscale.com/net/rioconn"
)

const benchPacketLen = 1200

// BenchmarkUDPWriteBatch measures [rioconn.UDPConn.WriteBatchTo],
// on its own and while the same connection is also receiving packets.
func BenchmarkUDPWriteBatch(b *testing.B) {
	for _, receiving := range []bool{false, true} {
		for _, uso := range []bool{false, true} {
			for _, batchSize := range []int{1, 128} {
				name := fmt.Sprintf("receiving=%v/uso=%v/batch=%d", receiving, uso, batchSize)
				b.Run(name, func(b *testing.B) {
					conn := listenForBench(b, rioconn.USO(uso))
					peer := listenForBench(b)
					readInBackground(b, peer)
					if receiving {
						writeInBackground(b, peer, conn, batchSize)
						readInBackground(b, conn)
					}

					buffs := benchPackets(batchSize)
					dst := peer.LocalAddrPort()
					sent := 0
					for b.Loop() {
						ok, err := writeBatch(conn, buffs, dst)
						if err != nil {
							b.Fatalf("WriteBatchTo: %v", err)
						}
						if ok {
							sent += batchSize
						}
					}
					reportPacketRate(b, sent)
				})
			}
		}
	}
}

// BenchmarkUDPReadBatch measures [rioconn.UDPConn.ReadBatch],
// on its own and while the same connection is also sending packets.
func BenchmarkUDPReadBatch(b *testing.B) {
	for _, sending := range []bool{false, true} {
		for _, uro := range []bool{false, true} {
			name := fmt.Sprintf("sending=%v/uro=%v", sending, uro)
			b.Run(name, func(b *testing.B) {
				conn := listenForBench(b, rioconn.URO(uro))
				peer := listenForBench(b, rioconn.USO(uro))
				writeInBackground(b, peer, conn, 128)
				if sending {
					readInBackground(b, peer)
					writeInBackground(b, conn, peer, 128)
				}

				slab := make([]byte, batching.ReadSlabMultiple*2)
				packets := make([]batching.ReceivedPacket, batching.MinimumReadBatchSize)
				received := 0
				for b.Loop() {
					n, err := conn.ReadBatch(slab, packets)
					if err != nil {
						b.Fatalf("ReadBatch: %v", err)
					}
					received += n
				}
				reportPacketRate(b, received)
			})
		}
	}
}

func listenForBench(b *testing.B, opts ...rioconn.UDPOption) *rioconn.UDPConn {
	b.Helper()
	conn, err := rioconn.ListenUDP("udp4", loopbackUDPAddr("udp4", 0), opts...)
	if err != nil {
		b.Fatalf("ListenUDP: %v", err)
	}
	b.Cleanup(func() { conn.Close() })
	return conn
}

func benchPackets(n int) [][]byte {
	buffs := make([][]byte, n)
	for i := range buffs {
		buffs[i] = make([]byte, benchPacketLen)
	}
	return buffs
}

// readInBackground reads and discards the packets
// that conn receives until it is closed.
func readInBackground(b *testing.B, conn *rioconn.UDPConn) {
	inBackground(b, conn, func() error {
		slab := make([]byte, batching.ReadSlabMultiple*2)
		packets := make([]batching.ReceivedPacket, batching.MinimumReadBatchSize)
		for {
			if _, err := conn.ReadBatch(slab, packets); err != nil {
				return err
			}
		}
	})
}

// writeInBackground sends batches of packets
// from conn to dst until conn is closed.
func writeInBackground(b *testing.B, conn, dst *rioconn.UDPConn, batchSize int) {
	inBackground(b, conn, func() error {
		buffs := benchPackets(batchSize)
		for {
			if _, err := writeBatch(conn, buffs, dst.LocalAddrPort()); err != nil {
				return err
			}
		}
	})
}

// inBackground runs fn, which must return once conn is closed,
// until the end of the benchmark, which fails if fn returns earlier.
func inBackground(b *testing.B, conn *rioconn.UDPConn, fn func() error) {
	var wg sync.WaitGroup
	var err error
	wg.Go(func() { err = fn() })
	b.Cleanup(func() {
		conn.Close()
		wg.Wait()
		if !errors.Is(err, net.ErrClosed) {
			b.Errorf("background reads or writes stopped early: %v", err)
		}
	})
}

// writeBatch sends buffs from conn to dst. It reports whether conn accepted
// all of them, which is not the case if it dropped some or all of them
// while its sends were stalled, and that is not an error.
func writeBatch(conn *rioconn.UDPConn, buffs [][]byte, dst netip.AddrPort) (ok bool, err error) {
	err = conn.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0)
	if errGSO, isGSO := errors.AsType[neterror.ErrUDPGSODisabled](err); isGSO {
		err = errGSO.RetryErr // the connection has stopped using USO
	}
	if errors.Is(err, neterror.ErrUDPSendStalled) {
		return false, nil
	}
	return err == nil, err
}

func reportPacketRate(b *testing.B, packets int) {
	b.ReportMetric(float64(packets)/b.Elapsed().Seconds(), "packets/s")
}
