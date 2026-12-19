// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package clientmetric

import (
	"math"
	"sync"
	"testing"
)

// remoteDelta returns a delta as encoded by a remote process.
func remoteDelta(f func(*deltaEncBuf)) string {
	var enc deltaEncBuf
	f(&enc)
	return enc.buf.String()
}

func TestRemote(t *testing.T) {
	type localMetric struct {
		name string
		typ  Type
		val  int64
	}
	// step is an update from, or the exit of, one of the remote processes,
	// followed by the checks to make.
	type step struct {
		remote    int                // index of the remote process
		update    func(*deltaEncBuf) // the delta to apply, if not nil
		reset     bool               // whether the remote process exits
		want      map[string]int64   // values of the metrics by name
		wantDelta string             // delta that this process encodes, if not empty
	}
	tests := []struct {
		name  string
		local []localMetric
		steps []step
	}{
		{
			name:  "counter-in-both-is-summed",
			local: []localMetric{{"c", TypeCounter, 3}},
			steps: []step{
				{
					update: func(enc *deltaEncBuf) {
						enc.writeName("c", TypeCounter)
						enc.writeValue(1, 5)
					},
					want:      map[string]int64{"c": 8},
					wantDelta: "N02cS0210",
				},
				{
					update:    func(enc *deltaEncBuf) { enc.writeDelta(1, 2) },
					want:      map[string]int64{"c": 10},
					wantDelta: "I0204",
				},
			},
		},
		{
			name: "remote-only-metrics-are-published",
			steps: []step{
				{
					update: func(enc *deltaEncBuf) {
						enc.writeName("c", TypeCounter)
						enc.writeValue(1, 100)
						enc.writeName("g", TypeGauge)
						enc.writeValue(2, 7)
					},
					want:      map[string]int64{"c": 100, "g": 7},
					wantDelta: "N02cS02c801N0egauge_gS040e",
				},
				{
					update: func(enc *deltaEncBuf) {
						enc.writeDelta(1, 50)
						enc.writeDelta(2, -3)
					},
					want:      map[string]int64{"c": 150, "g": 4},
					wantDelta: "I0264I0405",
				},
			},
		},
		{
			name:  "gauge-in-both-is-replaced",
			local: []localMetric{{"g", TypeGauge, 1}},
			steps: []step{
				{
					update: func(enc *deltaEncBuf) {
						enc.writeName("g", TypeGauge)
						enc.writeValue(1, 1)
					},
					want: map[string]int64{"g": 1}, // rather than 2
				},
				{
					update: func(enc *deltaEncBuf) { enc.writeValue(1, 5) },
					want:   map[string]int64{"g": 5},
				},
				{
					reset: true,
					want:  map[string]int64{"g": 0},
				},
			},
		},
		{
			name: "name-is-repeated",
			steps: []step{
				{
					update: func(enc *deltaEncBuf) {
						enc.writeName("c", TypeCounter)
						enc.writeValue(1, 100)
					},
					want: map[string]int64{"c": 100},
				},
				{
					update: func(enc *deltaEncBuf) {
						enc.writeName("c", TypeCounter)
						enc.writeValue(1, 150)
					},
					want: map[string]int64{"c": 150},
				},
			},
		},
		{
			name:  "exit-keeps-counters-and-drops-gauges",
			local: []localMetric{{"c", TypeCounter, 3}},
			steps: []step{
				{
					update: func(enc *deltaEncBuf) {
						enc.writeName("c", TypeCounter)
						enc.writeValue(1, 7)
						enc.writeName("g", TypeGauge)
						enc.writeValue(2, 4)
					},
					want: map[string]int64{"c": 10, "g": 4},
				},
				{
					reset: true,
					want:  map[string]int64{"c": 10, "g": 0},
				},
				{
					// The new remote process allocates its wire IDs anew.
					update: func(enc *deltaEncBuf) {
						enc.writeName("g", TypeGauge)
						enc.writeValue(1, 2)
						enc.writeName("c", TypeCounter)
						enc.writeValue(2, 1)
					},
					want: map[string]int64{"c": 11, "g": 2},
				},
			},
		},
		{
			name:  "two-remotes",
			local: []localMetric{{"c", TypeCounter, 1}, {"g", TypeGauge, 1}},
			steps: []step{
				{
					remote: 0,
					update: func(enc *deltaEncBuf) {
						enc.writeName("c", TypeCounter)
						enc.writeValue(1, 10)
						enc.writeName("g", TypeGauge)
						enc.writeValue(2, 2)
					},
					want: map[string]int64{"c": 11, "g": 2},
				},
				{
					remote: 1,
					update: func(enc *deltaEncBuf) {
						enc.writeName("g", TypeGauge)
						enc.writeValue(1, 5)
						enc.writeName("c", TypeCounter)
						enc.writeValue(2, 100)
					},
					want: map[string]int64{"c": 111, "g": 5}, // the gauge is as last set
				},
				{
					remote: 0,
					reset:  true,
					want:   map[string]int64{"c": 111},
				},
				{
					remote: 1,
					reset:  true,
					want:   map[string]int64{"c": 111, "g": 0},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearMetrics()
			for _, lm := range tt.local {
				m := NewUnpublished(lm.name, lm.typ)
				m.Publish()
				m.Set(lm.val)
			}

			var remotes [2]Remote
			for i, st := range tt.steps {
				r := &remotes[st.remote]
				if st.update != nil {
					if err := r.Update(remoteDelta(st.update)); err != nil {
						t.Fatalf("step %d: %v", i, err)
					}
				}
				if st.reset {
					r.Reset()
				}
				for name, want := range st.want {
					mu.Lock()
					m, ok := metrics[name]
					mu.Unlock()
					if !ok {
						t.Errorf("step %d: metric %q is not published", i, name)
					} else if got := m.Value(); got != want {
						t.Errorf("step %d: %s = %d; want %d", i, name, got, want)
					}
				}
				if st.wantDelta != "" {
					advanceTime()
					if got := EncodeLogTailMetricsDelta(); got != st.wantDelta {
						t.Errorf("step %d: delta = %q; want %q", i, got, st.wantDelta)
					}
				}
			}
		})
	}
}

func TestRemoteInvalid(t *testing.T) {
	clearMetrics()
	for _, delta := range []string{
		"X",
		"N",
		"N06fo",
		"N00S0202",
		"N06f-oS0202",
		"S0202",
		"N06fooS02",
		"N06fooSzz02",
		"N06fooS8080808080808080808002",
		"N06fooS02ffffffffffffffffff7f",
	} {
		var r Remote
		if err := r.Update(delta); err == nil {
			t.Errorf("Update(%q) succeeded; want error", delta)
		}
	}
}

// TestRemoteSkipsUnresolved tests that Update applies the records that
// follow one whose metric it cannot resolve.
func TestRemoteSkipsUnresolved(t *testing.T) {
	clearMetrics()
	mismatched := NewGauge("mismatched")
	applied := NewCounter("applied")
	var r Remote
	err := r.Update(remoteDelta(func(enc *deltaEncBuf) {
		enc.writeDelta(1, 5) // has no name
		enc.writeName("mismatched", TypeCounter)
		enc.writeValue(2, 7)
		enc.writeName("applied", TypeCounter)
		enc.writeValue(3, 9)
	}))
	if err == nil {
		t.Error("Update succeeded; want error")
	}
	if got := applied.Value(); got != 9 {
		t.Errorf("applied = %d; want 9", got)
	}
	if got := mismatched.Value(); got != 0 {
		t.Errorf("mismatched = %d; want 0", got)
	}
}

func TestReadHexVarint(t *testing.T) {
	for _, want := range []int64{
		0,
		1,
		-1,
		63, // the largest value encoded in one byte
		64,
		-64, // the smallest value encoded in one byte
		-65,
		300,
		-300,
		1 << 40,
		math.MaxInt64,
		math.MinInt64,
	} {
		var enc deltaEncBuf
		enc.writeHexVarint(want)
		const tail = "S0202"
		got, rest, err := readHexVarint(enc.buf.String() + tail)
		if err != nil {
			t.Errorf("readHexVarint(%q): %v", enc.buf.String()+tail, err)
			continue
		}
		if got != want || rest != tail {
			t.Errorf("readHexVarint(%q) = %d, %q; want %d, %q", enc.buf.String()+tail, got, rest, want, tail)
		}
	}

	for _, s := range []string{
		"",                       // empty
		"0",                      // half of a byte
		"zz",                     // not hex
		"80",                     // continues past the end
		"800",                    // continues into half of a byte
		"80zz",                   // continues into non-hex
		"8080808080808080808001", // longer than a 64-bit varint
	} {
		if v, rest, err := readHexVarint(s); err == nil {
			t.Errorf("readHexVarint(%q) = %d, %q; want error", s, v, rest)
		}
	}
}

// TestRemoteConcurrent tests that metrics can be updated and read
// while a Remote is being updated. It is mostly for the race detector.
func TestRemoteConcurrent(t *testing.T) {
	clearMetrics()
	c := NewCounter("c")
	g := NewGauge("g")

	const n = 1000
	var wg sync.WaitGroup
	wg.Go(func() {
		for range n {
			c.Add(1)
			g.Set(1)
		}
	})
	wg.Go(func() {
		for range n {
			c.Value()
			g.Value()
		}
	})

	var r Remote
	for i := range int64(n) {
		err := r.Update(remoteDelta(func(enc *deltaEncBuf) {
			if i == 0 {
				enc.writeName("c", TypeCounter)
			}
			enc.writeValue(1, i+1)
			if i == 0 {
				enc.writeName("g", TypeGauge)
			}
			enc.writeValue(2, i+1)
		}))
		if err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()

	// Local and remote gauge writes store to the same value, so either
	// may have landed last. A final remote update makes it deterministic.
	if err := r.Update(remoteDelta(func(enc *deltaEncBuf) {
		enc.writeValue(2, n)
	})); err != nil {
		t.Fatal(err)
	}

	if got, want := c.Value(), int64(2*n); got != want {
		t.Errorf("c = %d; want %d", got, want)
	}
	if got, want := g.Value(), int64(n); got != want {
		t.Errorf("g = %d; want %d", got, want)
	}
}
