// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build ts_omit_clientmetrics

package clientmetric

type Metric struct{}

func (*Metric) Add(int64)              {}
func (*Metric) Set(int64)              {}
func (*Metric) Value() int64           { return 0 }
func (*Metric) Register(expvarInt any) {}
func (*Metric) UnregisterAll()         {}
func (*Metric) DisableDeltas()         {}

type MetricUpdate struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value int    `json:"value"`
	Op    string `json:"op"`
}

func HasPublished(string) bool            { panic("unreachable") }
func EncodeLogTailMetricsDelta() string   { return "" }
func WritePrometheusExpositionFormat(any) {}

var zeroMetric Metric

func NewCounter(string) *Metric                   { return &zeroMetric }
func NewGauge(string) *Metric                     { return &zeroMetric }
func NewAggregateCounter(string) *Metric          { return &zeroMetric }
func NewCounterFunc(string, func() int64) *Metric { return &zeroMetric }
func NewGaugeFunc(string, func() int64) *Metric   { return &zeroMetric }

type Remote struct{}

func (*Remote) Update(string) error { return nil }
func (*Remote) Reset()              {}

func ResetForTest(any) {}
