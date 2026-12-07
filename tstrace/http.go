// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tstrace

import (
	"net/http"
	"strings"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/trace"
	"tailscale.com/tstrace/internal/fastotel"
	"tailscale.com/util/testenv"
)

// Transport wraps a [http.RoundTripper] with standard [otelhttp.Transport]
// tracing when the span is recording. If the span is not recording, we go
// straight to the underlying RoundTripper to avoid unnecessary overhead.
type Transport struct {
	untraced http.RoundTripper
	traced   http.RoundTripper
}

func otelDefaultOpts(tp trace.TracerProvider, customOpts []otelhttp.Option) []otelhttp.Option {
	return append(
		[]otelhttp.Option{
			otelhttp.WithPropagators(fastotel.TraceContext{}),
		},
		append(
			customOpts,
			otelhttp.WithTracerProvider(tp),
		)...)
}

// NewTransport wraps rt in [otelhttp.NewTransport] and uses the traced
// transport only if the current span is recording. If not, the original rt
// handled the request directly.
func NewTransport(tp trace.TracerProvider, rt http.RoundTripper, opts ...otelhttp.Option) *Transport {
	return &Transport{
		untraced: rt,
		traced:   otelhttp.NewTransport(rt, otelDefaultOpts(tp, opts)...),
	}
}

func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if trace.SpanFromContext(req.Context()).IsRecording() {
		return t.traced.RoundTrip(req)
	}
	return t.untraced.RoundTrip(req)
}

// NewMiddleware returns a function for decorating http.Handlers with tracing.
// It's a very thin wrapper around otelhttp.NewMiddleware which tries to skip
// tracing overhead when not recording.
//
// There's a very sharp edge here in that otelhttp.Middleware's sampling
// decisions align with our cheap decision only works if the TracerProvider uses
// a sampler derived from [RandomSampler].
func NewMiddleware(tp trace.TracerProvider, op string, opts ...otelhttp.Option) func(http.Handler) http.Handler {
	return NewMiddlewareWithFilter(tp, op, nil, opts...)
}

// NewMiddlewareWithFilter is like [NewMiddleware] but only traces requests
// for which filter returns true. Other requests go straight to the wrapped
// handler, exactly as requests that are not sampled do. A nil filter
// traces every sampled request.
//
// This has the same effect as passing [otelhttp.WithFilter] in opts, but
// the filter is applied before the otelhttp handler is called rather than
// inside it, so a filtered request never has the otelhttp handler's stack
// frame on its goroutine's stack. That matters for handlers that then
// block for a long time, such as long polls.
func NewMiddlewareWithFilter(tp trace.TracerProvider, op string, filter otelhttp.Filter, opts ...otelhttp.Option) func(http.Handler) http.Handler {
	// otelhttp v0.69 started naming server spans "GET /route" by
	// default; keep naming them after op unless opts override it.
	opts = append([]otelhttp.Option{
		otelhttp.WithSpanNameFormatter(func(op string, _ *http.Request) string { return op }),
	}, opts...)
	tracemw := otelhttp.NewMiddleware(op, otelDefaultOpts(tp, opts)...)

	return func(untraced http.Handler) http.Handler {
		traced := tracemw(untraced)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if testenv.InTest() {
				r.RemoteAddr = strings.TrimSuffix(r.RemoteAddr, "|0")
				r.RemoteAddr = strings.TrimSuffix(r.RemoteAddr, "|1")
			}

			// Decide in advance whether we're going to record this trace, so we
			// know whether it's worthwhile calling the traced handler.
			record := sampler.ShouldSampleBool(r.Context())

			// The TraceID later chosen by the tracing middleware will be
			// independent of the random one we used above, and when
			// TraceIDBased is used as an underlying sampler, may choose
			// differently to use whether to sample or not.
			// Record our decision for consistency.
			ctx := forceRecordKey.WithValue(r.Context(), record)
			r = r.WithContext(ctx)

			// Route accordingly.
			if record && (filter == nil || filter(r)) {
				traced.ServeHTTP(w, r)
				return
			}
			untraced.ServeHTTP(w, r)
		})
	}
}

// NewHandler is short-hand for [NewMiddleware](tp, op, opts...)(h).
func NewHandler(tp trace.TracerProvider, h http.Handler, op string, opts ...otelhttp.Option) http.Handler {
	return NewMiddleware(tp, op, opts...)(h)
}
