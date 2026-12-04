// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_clientmetrics

package clientmetric

import (
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"tailscale.com/util/mak"
)

// Remote merges the client metrics of another process into those of this one,
// for [Metric.Value] and [EncodeLogTailMetricsDelta] to report them as one.
// It is for processes whose logs, and so metrics, are uploaded by this process.
// For example, tailscaled runs as a service on Windows, which uploads the logs,
// and has a subprocess that does the actual work and has most of the metrics.
//
// A counter is the sum of its values in both processes.
// A gauge is set to its value in the remote process,
// and to zero when that process exits.
//
// There should be one Remote per remote process. The zero value is ready to use.
type Remote struct {
	mu sync.Mutex
	// metrics maps the wire IDs in the remote process's deltas,
	// which that process assigns independently of this one,
	// to the metrics they refer to.
	metrics map[int64]*remoteMetric
}

type remoteMetric struct {
	m   *Metric // the local metric with the same name
	val int64   // the remote's last known value
}

// replaces reports whether the remote's value of the metric
// replaces the local one rather than adds to it.
func (rm *remoteMetric) replaces() bool {
	// A metric with a value function has no local value to replace.
	return rm.m.typ == TypeGauge && rm.m.f == nil
}

// set sets the remote's value of the metric to v.
func (rm *remoteMetric) set(v int64) {
	if rm.replaces() {
		atomic.StoreInt64(rm.m.v, v)
	} else {
		atomic.AddInt64(&rm.m.vals.ext, v-rm.val)
	}
	rm.val = v
}

// release is called when the remote process no longer has the metric.
// A counter keeps what the process has added to it,
// so that it doesn't go backwards if the process is restarted.
func (rm *remoteMetric) release() {
	if rm.m.typ == TypeGauge {
		rm.set(0)
	}
}

// Update applies delta, as returned by [EncodeLogTailMetricsDelta]
// in the remote process. Every delta must be applied, in order.
//
// A record of a metric that cannot be resolved is skipped, and the rest
// of delta is still applied. Update then returns the first such error.
func (r *Remote) Update(delta string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	var skipped error // the first error for a record that was skipped
	var name string   // of the metric in the following record, if not empty
	for len(delta) > 0 {
		op := delta[0]
		delta = delta[1:]
		switch op {
		case 'N':
			n, rest, err := readHexVarint(delta)
			if err != nil {
				return fmt.Errorf("reading name length: %w", err)
			}
			if n < 1 || n > int64(len(rest)) {
				return fmt.Errorf("invalid name length %d", n)
			}
			name, delta = rest[:n], rest[n:]
		case 'S', 'I':
			id, rest, err := readHexVarint(delta)
			if err != nil {
				return fmt.Errorf("reading wire ID: %w", err)
			}
			v, rest, err := readHexVarint(rest)
			if err != nil {
				return fmt.Errorf("reading value: %w", err)
			}
			delta = rest

			rm, err := r.metricLocked(id, name)
			name = ""
			if err != nil {
				skipped = cmp.Or(skipped, err)
				continue
			}
			if op == 'I' {
				v += rm.val
			}
			rm.set(v)
		default:
			return fmt.Errorf("unknown op %q", op)
		}
	}
	return skipped
}

// metricLocked returns the metric with the given wire ID in the remote process.
// The name is that of the metric on the wire if the record has one,
// and is empty otherwise.
//
// r.mu must be held.
func (r *Remote) metricLocked(id int64, name string) (*remoteMetric, error) {
	rm := r.metrics[id]
	if name == "" {
		if rm == nil {
			return nil, fmt.Errorf("no name for wire ID %d", id)
		}
		return rm, nil
	}
	if rm != nil && wireName(rm.m) == name {
		return rm, nil
	}
	m, err := metricForWireName(name)
	if err != nil {
		return nil, err
	}
	if rm != nil {
		rm.release()
	}
	rm = &remoteMetric{m: m}
	mak.Set(&r.metrics, id, rm)
	return rm, nil
}

// Reset is called when the remote process has exited.
func (r *Remote) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, rm := range r.metrics {
		rm.release()
	}
	clear(r.metrics)
}

// wireName returns the name of m as written by [deltaEncBuf.writeName].
func wireName(m *Metric) string {
	if m.typ == TypeGauge {
		return gaugeWireNamePrefix + m.name
	}
	return m.name
}

// metricForWireName returns the metric with the given name on the wire,
// publishing it if this process doesn't have it.
func metricForWireName(wireName string) (*Metric, error) {
	typ := TypeCounter
	name, isGauge := strings.CutPrefix(wireName, gaugeWireNamePrefix)
	if isGauge {
		typ = TypeGauge
	}
	if i := strings.IndexFunc(name, isIllegalMetricRune); name == "" || i != -1 {
		return nil, fmt.Errorf("illegal metric name %q", wireName)
	}

	mu.Lock()
	defer mu.Unlock()
	if m, ok := metrics[name]; ok {
		if m.typ != typ {
			return nil, fmt.Errorf("metric %q is of another type in this process", wireName)
		}
		return m, nil
	}
	m := NewUnpublished(name, typ)
	m.publishLocked()
	return m, nil
}

// readHexVarint reads a value written by [deltaEncBuf.writeHexVarint]
// from the start of s, and returns it along with the rest of s.
func readHexVarint(s string) (v int64, rest string, err error) {
	var buf [binary.MaxVarintLen64]byte
	for i := range buf {
		if len(s) < 2*(i+1) {
			break
		}
		if _, err := hex.Decode(buf[i:i+1], []byte(s[2*i:2*i+2])); err != nil {
			return 0, "", err
		}
		if buf[i] < 0x80 {
			v, n := binary.Varint(buf[:i+1])
			if n <= 0 {
				break // overflows 64 bits
			}
			return v, s[2*(i+1):], nil
		}
	}
	return 0, "", errors.New("invalid varint")
}
