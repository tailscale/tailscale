// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ts2021trace

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/trace"
	"tailscale.com/control/ts2021"
)

func init() {
	ts2021.HookWrapTransport.Set(func(base http.RoundTripper, tp trace.TracerProvider) http.RoundTripper {
		return newTracedTransport(base, tp)
	})
}

const redactedHost = "control"

var errRedacted = errors.New("noise round trip failed")

type tracedTransport struct {
	base   http.RoundTripper
	traced http.RoundTripper
}

type tracedReqKey struct{}

type tracedReq struct {
	host string // original req.URL.Host
	hdr  string // original req.Host
	err  error  // original error from base, hidden from otelhttp
}

func newTracedTransport(base http.RoundTripper, tp trace.TracerProvider) *tracedTransport {
	t := &tracedTransport{base: base}
	t.traced = otelhttp.NewTransport(roundTripFunc(t.restoreAndRoundTrip),
		otelhttp.WithTracerProvider(tp),
		otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string {
			return r.Method + " " + r.URL.Path
		}),
	)
	return t
}

func (t *tracedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !trace.SpanFromContext(req.Context()).IsRecording() || strings.HasSuffix(req.URL.Path, "/map") {
		return t.base.RoundTrip(req)
	}
	st := &tracedReq{host: req.URL.Host, hdr: req.Host}
	r := req.Clone(context.WithValue(req.Context(), tracedReqKey{}, st))
	r.URL.Host = redactedHost
	r.Host = ""
	res, err := t.traced.RoundTrip(r)
	if st.err != nil {
		err = st.err
	}
	return res, err
}

func (t *tracedTransport) restoreAndRoundTrip(req *http.Request) (*http.Response, error) {
	st := req.Context().Value(tracedReqKey{}).(*tracedReq)
	req.URL.Host = st.host
	req.Host = st.hdr
	res, err := t.base.RoundTrip(req)
	if err != nil {
		st.err = err
		return nil, errRedacted
	}
	return res, nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
