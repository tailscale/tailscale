// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package controlclient

import (
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
	"tailscale.com/tailcfg"
)

const tracerName = "tailscale.com/control/controlclient"

const (
	spanLogin       = "controlclient.login"
	spanRegister    = "controlclient.register"
	spanMapResponse = "controlclient.map_response"
)

const (
	outcomeSuccess    = "success"
	outcomeSuperseded = "superseded"
	outcomeCancelled  = "cancelled"
)

func newTracer(tp trace.TracerProvider) trace.Tracer {
	if tp == nil {
		tp = noop.NewTracerProvider()
	}
	return tp.Tracer(tracerName)
}

func (c *Direct) getTracer() trace.Tracer {
	if c == nil || c.tracer == nil {
		return newTracer(nil)
	}
	return c.tracer
}

type loginTrace struct {
	tracer trace.Tracer
	id     string
	flags  LoginFlags
	start  time.Time

	mu        sync.Mutex
	root      trace.Span // nil after end
	attempts  int
	authURLAt time.Time
}

func newLoginTrace(tracer trace.Tracer, flags LoginFlags) *loginTrace {
	var b [8]byte
	crand.Read(b[:])
	lt := &loginTrace{
		tracer: tracer,
		id:     hex.EncodeToString(b[:]),
		flags:  flags,
		start:  time.Now(),
	}
	_, lt.root = tracer.Start(context.Background(), spanLogin,
		trace.WithNewRoot(),
		trace.WithTimestamp(lt.start),
		trace.WithAttributes(
			attribute.String("login.id", lt.id),
			attribute.Bool("login.interactive", flags&LoginInteractive != 0),
			attribute.Bool("login.ephemeral", flags&LoginEphemeral != 0),
		),
	)
	return lt
}

func (lt *loginTrace) beginAttempt(ctx context.Context) (context.Context, int) {
	lt.mu.Lock()
	defer lt.mu.Unlock()
	lt.attempts++
	if lt.root == nil {
		return ctx, lt.attempts
	}
	return trace.ContextWithSpan(ctx, lt.root), lt.attempts
}

func (lt *loginTrace) end(outcome string, attrs ...attribute.KeyValue) {
	if lt == nil {
		return
	}
	lt.mu.Lock()
	defer lt.mu.Unlock()
	if lt.root == nil {
		return
	}
	now := time.Now()
	lt.root.SetAttributes(attrs...)
	lt.root.SetAttributes(
		attribute.String("login.outcome", outcome),
		attribute.Int("login.attempts", lt.attempts),
	)
	if outcome == outcomeSuccess {
		lt.root.SetAttributes(attribute.Int64("login.total_ms", now.Sub(lt.start).Milliseconds()))
		if !lt.authURLAt.IsZero() {
			lt.root.SetAttributes(attribute.Int64("login.time_to_auth_url_ms", lt.authURLAt.Sub(lt.start).Milliseconds()))
		}
	}
	lt.root.End(trace.WithTimestamp(now))
	lt.root = nil
}

func (lt *loginTrace) markAuthURL() time.Duration {
	lt.mu.Lock()
	defer lt.mu.Unlock()
	if !lt.authURLAt.IsZero() {
		return 0
	}
	lt.authURLAt = time.Now()
	d := lt.authURLAt.Sub(lt.start)
	if lt.root != nil {
		lt.root.SetAttributes(attribute.Int64("login.time_to_auth_url_ms", d.Milliseconds()))
	}
	return d
}

type loginTraceKey struct{}

func withLoginTrace(ctx context.Context, lt *loginTrace) context.Context {
	if lt == nil {
		return ctx
	}
	return context.WithValue(ctx, loginTraceKey{}, lt)
}

type registerSpan struct {
	span      trace.Span
	start     time.Time
	lt        *loginTrace
	followup  bool
	sent      bool
	status    int
	requestID string
	resp      *tailcfg.RegisterResponse
}

func (c *Direct) startRegisterSpan(ctx context.Context, opt loginOpt, authKeyPresent, authKeyWrapped bool) (context.Context, *registerSpan) {
	rs := &registerSpan{start: time.Now(), followup: opt.URL != ""}
	rs.lt, _ = ctx.Value(loginTraceKey{}).(*loginTrace)
	flags := opt.Flags
	attempt := 1
	attrs := make([]attribute.KeyValue, 0, 10)
	var opts []trace.SpanStartOption
	if lt := rs.lt; lt != nil {
		flags |= lt.flags
		ctx, attempt = lt.beginAttempt(ctx)
		attrs = append(attrs, attribute.String("login.id", lt.id))
	} else {
		opts = append(opts, trace.WithNewRoot())
	}
	attrs = append(attrs,
		attribute.Bool("login.interactive", flags&LoginInteractive != 0),
		attribute.Bool("login.ephemeral", flags&LoginEphemeral != 0),
		attribute.Bool("register.followup", opt.URL != ""),
		attribute.Bool("register.logout", opt.Logout),
		attribute.Bool("register.auth_key_present", authKeyPresent),
		attribute.Bool("register.auth_key_wrapped", authKeyWrapped),
		attribute.Int("register.attempt", attempt),
		attribute.Bool("control.is_default", strings.Contains(c.serverURL, "controlplane.tailscale.com")),
	)
	opts = append(opts, trace.WithAttributes(attrs...))
	ctx, rs.span = c.getTracer().Start(ctx, spanRegister, opts...)
	return ctx, rs
}

func (rs *registerSpan) end(err error) {
	s := rs.span
	if rs.status != 0 {
		s.SetAttributes(attribute.Int("http.response.status_code", rs.status))
	}
	if rs.requestID != "" {
		s.SetAttributes(attribute.String("control.request_id", rs.requestID))
	}
	gotAuthURL := false
	if r := rs.resp; r != nil {
		gotAuthURL = r.AuthURL != ""
		s.SetAttributes(
			attribute.Bool("register.resp.has_auth_url", gotAuthURL),
			attribute.Bool("register.resp.machine_authorized", r.MachineAuthorized),
			attribute.Bool("register.resp.node_key_expired", r.NodeKeyExpired),
			attribute.Bool("register.resp.has_node_key_signature", len(r.NodeKeySignature) > 0),
		)
	}
	shardRedirect := err != nil && rs.followup && rs.status == http.StatusGone
	var et string
	switch {
	case shardRedirect:
		s.SetAttributes(attribute.Bool("register.shard_redirect", true))
	case err != nil:
		et = rs.errorType(err)
		s.SetAttributes(attribute.String("error.type", et))
		s.SetStatus(codes.Error, et)
	}
	if gotAuthURL {
		d := time.Since(rs.start)
		if rs.lt != nil {
			d = rs.lt.markAuthURL()
		}
		if d > 0 {
			s.SetAttributes(attribute.Int64("login.time_to_auth_url_ms", d.Milliseconds()))
		}
	}
	s.End()
}

func (rs *registerSpan) errorType(err error) string {
	switch {
	case errors.As(err, new(*rateLimitError)):
		return "rate_limited"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case !rs.sent:
		return "client"
	case rs.status == 0:
		return "transport"
	case rs.status != 200:
		return "http"
	case rs.resp == nil:
		return "decode"
	case rs.resp.Error != "":
		return "server_error"
	}
	return "other"
}

type mapResponseSpan struct {
	span trace.Span
}

// startMapResponseSpan starts a controlclient.map_response span with resp.Traceparent
// as parent when resp carries a valid traceparent and tracing is configured. Otherwise
// it returns ctx and a nil mapResponseSpan.
func (c *Direct) startMapResponseSpan(ctx context.Context, resp *tailcfg.MapResponse, compressedBytes int, isDelta bool) (context.Context, *mapResponseSpan) {
	if resp == nil || resp.Traceparent == "" || c.tracerProvider == nil {
		return ctx, nil
	}
	pctx := (propagation.TraceContext{}).Extract(ctx, propagation.MapCarrier{"traceparent": resp.Traceparent})
	remoteSC := trace.SpanContextFromContext(pctx)
	if !remoteSC.IsValid() || !remoteSC.IsSampled() {
		return ctx, nil
	}
	pctx, span := c.getTracer().Start(pctx, spanMapResponse,
		trace.WithSpanKind(trace.SpanKindConsumer),
		trace.WithAttributes(
			attribute.Int("map_response.compressed_bytes", compressedBytes),
			attribute.Bool("map_response.delta", isDelta),
			attribute.Bool("map_response.has_node", resp.Node != nil),
			attribute.Int("map_response.peers", len(resp.Peers)),
			attribute.Int("map_response.peers_changed", len(resp.PeersChanged)),
			attribute.Int("map_response.peers_changed_patch", len(resp.PeersChangedPatch)),
			attribute.Int("map_response.peers_removed", len(resp.PeersRemoved)),
		),
	)
	return pctx, &mapResponseSpan{span: span}
}

func (mrs *mapResponseSpan) end(err error) {
	if mrs == nil || mrs.span == nil {
		return
	}
	if err != nil {
		mrs.span.SetStatus(codes.Error, err.Error())
	}
	mrs.span.End()
}

func flushTraces(ctx context.Context, tp trace.TracerProvider) {
	if f, ok := tp.(interface{ ForceFlush(context.Context) error }); ok {
		f.ForceFlush(ctx)
	}
}
