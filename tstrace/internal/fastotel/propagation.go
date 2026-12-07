// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package fastotel

import (
	"context"
	"net/http"

	"go.opentelemetry.io/otel/propagation"
)

const (
	TraceparentHeader = "Traceparent"
	TracestateHeader  = "Tracestate"
)

// TraceContext wraps [propagation.TraceContext] which always calls
// http.Headers.Get/Set with names in lowercase. [http.Header] then immediately
// canonicalises (Title-cases) those header names, causing allocations.
//
// TODO(icio): Change upstream [propagation.HeaderCarrier] to avoid Get/Set, or
// [propagation.TraceContext] to use canonical header names. It's likely only
// the latter is backwards-compatible.
type TraceContext struct{ propagation.TraceContext }

func (tc TraceContext) Inject(ctx context.Context, carrier propagation.TextMapCarrier) {
	if h, ok := carrier.(propagation.HeaderCarrier); ok {
		carrier = precanonHeaderCarrier(h)
	}
	tc.TraceContext.Inject(ctx, carrier)
}

func (tc TraceContext) Extract(ctx context.Context, carrier propagation.TextMapCarrier) context.Context {
	if h, ok := carrier.(propagation.HeaderCarrier); ok {
		carrier = precanonHeaderCarrier(h)
	}
	return tc.TraceContext.Extract(ctx, carrier)
}

// precanonHeaderCarrier wraps [propagation.HeaderCarrier] to pre-canonicalise
// known header names, avoiding allocations in textproto.canonicalMIMEHeaderKey
// from [propagation.TraceContext] calling http.Header.Get("traceparent").
type precanonHeaderCarrier http.Header

func (c precanonHeaderCarrier) Get(key string) string {
	return propagation.HeaderCarrier(c).Get(fastcanon(key))
}

func (c precanonHeaderCarrier) Set(key string, value string) {
	propagation.HeaderCarrier(c).Set(fastcanon(key), value)
}

func (c precanonHeaderCarrier) Keys() []string {
	return propagation.HeaderCarrier(c).Keys()
}

func fastcanon(key string) string {
	switch key {
	case "traceparent":
		return "Traceparent"
	case "tracestate":
		return "Tracestate"
	}
	return key
}
