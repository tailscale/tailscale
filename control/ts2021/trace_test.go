// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ts2021

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestTracedTransport(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
	defer tp.Shutdown(context.Background())

	errDial := errors.New("dial 192.0.2.1:443: refused")
	var gotHosts []string
	var gotTraceparents []string
	base := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotHosts = append(gotHosts, r.URL.Host)
		gotTraceparents = append(gotTraceparents, r.Header.Get("Traceparent"))
		if r.URL.Path == "/fail" {
			return nil, errDial
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
	})
	tr := newTracedTransport(base, tp)

	recording, span := tp.Tracer("test").Start(context.Background(), "parent")
	do := func(ctx context.Context, path string) error {
		req, _ := http.NewRequestWithContext(ctx, "POST", "https://ctrl.example.com"+path, nil)
		res, err := tr.RoundTrip(req)
		if err == nil {
			io.ReadAll(res.Body)
			res.Body.Close()
		}
		return err
	}
	do(context.Background(), "/machine/register")
	do(recording, "/machine/map")
	do(recording, "/machine/register")
	if err := do(recording, "/fail"); err != errDial {
		t.Errorf("error = %v; want original error", err)
	}
	span.End()

	for i, h := range gotHosts {
		if h != "ctrl.example.com" {
			t.Errorf("request %d reached base with host %q", i, h)
		}
	}
	wantTraceID := span.SpanContext().TraceID().String()
	if gotTraceparents[0] != "" || gotTraceparents[1] != "" {
		t.Errorf("untraced / /map requests sent Traceparent: %q, %q", gotTraceparents[0], gotTraceparents[1])
	}
	for _, i := range []int{2, 3} {
		if !strings.Contains(gotTraceparents[i], wantTraceID) {
			t.Errorf("traced request %d Traceparent = %q; want trace ID %s", i, gotTraceparents[i], wantTraceID)
		}
	}
	var names []string
	for _, s := range exp.GetSpans() {
		names = append(names, s.Name)
		for _, kv := range s.Attributes {
			if v := kv.Value.Emit(); strings.Contains(v, "example.com") || strings.Contains(v, "192.0.2.1") {
				t.Errorf("span %q attribute %s = %q leaks host", s.Name, kv.Key, v)
			}
		}
		if strings.Contains(s.Status.Description, "192.0.2.1") {
			t.Errorf("span %q status leaks address: %q", s.Name, s.Status.Description)
		}
	}
	if got, want := strings.Join(names, ","), "POST /machine/register,POST /fail,parent"; got != want {
		t.Errorf("spans = %s; want %s", got, want)
	}
}
