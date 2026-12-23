// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package localapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/largetailnet"
	"tailscale.com/types/key"
)

func memoryNotifyFixtures(count int) map[string]*ipn.Notify {
	peers := make([]tailcfg.NodeView, 0, count)
	status := &ipnstate.Status{Peer: make(map[key.NodePublic]*ipnstate.PeerStatus)}
	for i := range count {
		n := largetailnet.MakePeer(tailcfg.NodeID(i+2), largetailnet.SelfUserID)
		n.LastSeen = new(time.Unix(1700000000, 0).UTC())
		peers = append(peers, n.View())
		status.Peer[n.Key] = &ipnstate.PeerStatus{
			ID: n.StableID, NodeID: n.ID, PublicKey: n.Key,
			HostName: fmt.Sprintf("peer-%d<&>\u2028", i), DNSName: n.Name,
			UserID: n.User, LastSeen: *n.LastSeen,
			TailscaleIPs: []netip.Addr{n.Addresses[0].Addr()},
		}
	}
	return map[string]*ipn.Notify{
		"initial":      {InitialStatus: status},
		"changed":      {PeersChanged: peers},
		"empty":        {},
		"empty-slices": {PeersChanged: []tailcfg.NodeView{}, PeersRemoved: []tailcfg.NodeID{}},
	}
}

func TestMemoryNotifyStreamingCompatibility(t *testing.T) {
	for name, n := range memoryNotifyFixtures(3500) {
		t.Run(name, func(t *testing.T) {
			var baseline, candidate bytes.Buffer
			// Two records check newline framing as well as exact wire bytes.
			for range 2 {
				if err := json.NewEncoder(&baseline).Encode(n); err != nil {
					t.Fatal(err)
				}
				if err := encodeWatchNotification(&candidate, n); err != nil {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(baseline.Bytes(), candidate.Bytes()) {
				t.Fatalf("wire bytes differ: baseline=%d candidate=%d", baseline.Len(), candidate.Len())
			}
		})
	}
}

type memoryFailWriter struct {
	err error
}

func (w memoryFailWriter) Write([]byte) (int, error) { return 0, w.err }

func TestMemoryNotifyStreamingWriteError(t *testing.T) {
	want := errors.New("disconnected consumer")
	if err := encodeWatchNotification(memoryFailWriter{want}, &ipn.Notify{}); !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

type memoryWriteFunc func([]byte) (int, error)

func (f memoryWriteFunc) Write(p []byte) (int, error) { return f(p) }

func TestMemoryNotifyStreamingPartialWrite(t *testing.T) {
	n := memoryNotifyFixtures(3500)["changed"]
	var baseline bytes.Buffer
	if err := json.NewEncoder(&baseline).Encode(n); err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int{8192, baseline.Len() - 1} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			var accepted bytes.Buffer
			want := errors.New("consumer disconnected mid-record")
			failed := false
			writer := memoryWriteFunc(func(p []byte) (int, error) {
				if failed {
					t.Fatal("attempted write after failure")
				}
				remaining := limit - accepted.Len()
				if len(p) > remaining {
					accepted.Write(p[:remaining])
					failed = true
					return remaining, want
				}
				return accepted.Write(p)
			})
			if err := encodeWatchNotification(writer, n); !errors.Is(err, want) {
				t.Fatalf("got %v, want %v", err, want)
			}
			if !bytes.Equal(accepted.Bytes(), baseline.Bytes()[:limit]) {
				t.Fatal("partial record differs from expected prefix")
			}
			if bytes.ContainsRune(accepted.Bytes(), '\n') {
				t.Fatal("failed record must not have a newline terminator")
			}
		})
	}
}

// This sink retains no output. maxWrite measures write granularity, NOT peak
// memory; B/op measures total allocations, NOT retained heap or device footprint.
type memoryEncodingSink struct {
	bytes, writes, maxWrite int64
}

func (w *memoryEncodingSink) Write(p []byte) (int, error) {
	w.bytes += int64(len(p))
	w.writes++
	w.maxWrite = max(w.maxWrite, int64(len(p)))
	return len(p), nil
}

func BenchmarkMemoryNotifyEncoding(b *testing.B) {
	benchmarkMemoryNotifyEncoding(b, false)
}

// Clear sync.Pool's current and victim caches outside the measured operation.
// This isolates allocation cost without buffer reuse. It does not simulate
// device footprint, concurrent map work, or GC during encoding.
func BenchmarkMemoryNotifyEncodingCold(b *testing.B) {
	benchmarkMemoryNotifyEncoding(b, true)
}

func benchmarkMemoryNotifyEncoding(b *testing.B, cold bool) {
	for _, count := range []int{3500, 5000} {
		fixtures := memoryNotifyFixtures(count)
		for _, kind := range []string{"initial", "changed"} {
			n := fixtures[kind]
			for _, mode := range []string{"buffered", "streaming"} {
				b.Run(fmt.Sprintf("%d/%s/%s", count, kind, mode), func(b *testing.B) {
					var sink memoryEncodingSink
					enc := json.NewEncoder(&sink)
					encode := enc.Encode
					if mode == "streaming" {
						encode = func(v any) error { return encodeWatchNotification(&sink, v.(*ipn.Notify)) }
					}
					b.ReportAllocs()
					b.ResetTimer()
					for range b.N {
						if cold {
							b.StopTimer()
							runtime.GC()
							runtime.GC()
							b.StartTimer()
						}
						if err := encode(n); err != nil {
							b.Fatal(err)
						}
					}
					b.StopTimer()
					b.ReportMetric(float64(sink.bytes)/float64(b.N), "wire-B/op")
					b.ReportMetric(float64(sink.writes)/float64(b.N), "writes/op")
					b.ReportMetric(float64(sink.maxWrite), "max-write-B")
				})
			}
		}
	}
}
