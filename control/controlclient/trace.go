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
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
	"tailscale.com/tailcfg"
)

const tracerName = "tailscale.com/control/controlclient"

const (
	spanLogin               = "controlclient.login"
	spanInteractiveGetURL   = "controlclient.interactive_login.get_auth_url"
	spanInteractiveWaitUser = "controlclient.interactive_login.wait_for_user"
	spanRegister            = "controlclient.register"
)

const (
	outcomeSuccess       = "success"
	outcomeAuthURL       = "auth_url"
	outcomeShardRedirect = "shard_redirect"
	outcomeError         = "error"
	outcomeSuperseded    = "superseded"
	outcomeCancelled     = "cancelled"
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
	root      trace.Span // nil between roots
	rootName  string     // name for the next root
	prev      trace.SpanContext
	segment   int
	attempts  int
	authURLAt time.Time
}

func newLoginTrace(tracer trace.Tracer, flags LoginFlags) *loginTrace {
	var b [8]byte
	crand.Read(b[:])
	lt := &loginTrace{
		tracer:   tracer,
		id:       hex.EncodeToString(b[:]),
		flags:    flags,
		start:    time.Now(),
		rootName: spanLogin,
	}
	lt.mu.Lock()
	defer lt.mu.Unlock()
	lt.startRootLocked(lt.start)
	return lt
}

func (lt *loginTrace) startRootLocked(start time.Time) {
	lt.segment++
	opts := []trace.SpanStartOption{
		trace.WithNewRoot(),
		trace.WithTimestamp(start),
		trace.WithAttributes(
			attribute.String("login.id", lt.id),
			attribute.Int("login.segment", lt.segment),
			attribute.Bool("login.interactive", lt.flags&LoginInteractive != 0),
			attribute.Bool("login.ephemeral", lt.flags&LoginEphemeral != 0),
		),
	}
	if lt.prev.IsValid() {
		opts = append(opts, trace.WithLinks(trace.Link{SpanContext: lt.prev}))
	}
	_, lt.root = lt.tracer.Start(context.Background(), lt.rootName, opts...)
}

func (lt *loginTrace) beginAttempt(ctx context.Context) (context.Context, int) {
	lt.mu.Lock()
	defer lt.mu.Unlock()
	if lt.root == nil {
		lt.startRootLocked(time.Now())
	}
	lt.attempts++
	return trace.ContextWithSpan(ctx, lt.root), lt.attempts
}

func (lt *loginTrace) end(outcome string, attrs ...attribute.KeyValue) {
	if lt == nil {
		return
	}
	lt.mu.Lock()
	defer lt.mu.Unlock()
	lt.endLocked(outcome, attrs...)
}

func (lt *loginTrace) endLocked(outcome string, attrs ...attribute.KeyValue) {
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
	if outcome == outcomeError {
		lt.root.SetStatus(codes.Error, outcome)
	}
	lt.root.End(trace.WithTimestamp(now))
	lt.prev = lt.root.SpanContext()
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

func (lt *loginTrace) endForAuthURL() {
	lt.mu.Lock()
	defer lt.mu.Unlock()
	if lt.root != nil {
		lt.root.SetName(spanInteractiveGetURL)
	}
	lt.endLocked(outcomeAuthURL)
	lt.rootName = spanInteractiveWaitUser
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
	switch {
	case rs.lt == nil:
	case shardRedirect:
		rs.lt.end(outcomeShardRedirect)
	case err != nil:
		outcome := outcomeError
		if et == "canceled" {
			outcome = outcomeCancelled
		}
		rs.lt.end(outcome, attribute.String("error.type", et))
	case gotAuthURL:
		rs.lt.endForAuthURL()
	}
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

func flushTraces(ctx context.Context, tp trace.TracerProvider) {
	if f, ok := tp.(interface{ ForceFlush(context.Context) error }); ok {
		f.ForceFlush(ctx)
	}
}
