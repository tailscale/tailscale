// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package controlclient

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
	_ "tailscale.com/tstrace/ts2021trace"
)

func newTestTracing(t *testing.T) (*tracetest.InMemoryExporter, func(*Options)) {
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
	t.Cleanup(func() { tp.Shutdown(context.Background()) })
	return exp, func(o *Options) { o.TracerProvider = tp }
}

func spanAttr(s tracetest.SpanStub, k string) (attribute.Value, bool) {
	for _, kv := range s.Attributes {
		if string(kv.Key) == k {
			return kv.Value, true
		}
	}
	return attribute.Value{}, false
}

func wantAttr(t *testing.T, s tracetest.SpanStub, k string, want any) {
	t.Helper()
	v, ok := spanAttr(s, k)
	if !ok {
		t.Errorf("span %q (%s): missing attribute %q", s.Name, s.SpanContext.SpanID(), k)
		return
	}
	if got := v.AsInterface(); got != want {
		t.Errorf("span %q: %s = %v (%T), want %v (%T)", s.Name, k, got, got, want, want)
	}
}

func checkNoSensitive(t *testing.T, spans tracetest.SpanStubs, forbidden ...string) {
	t.Helper()
	for _, s := range spans {
		vals := []string{s.Status.Description}
		for _, kv := range s.Attributes {
			vals = append(vals, kv.Value.Emit())
		}
		for _, ev := range s.Events {
			vals = append(vals, ev.Name)
			for _, kv := range ev.Attributes {
				vals = append(vals, kv.Value.Emit())
			}
		}
		for _, v := range vals {
			for _, f := range forbidden {
				if f != "" && strings.Contains(v, f) {
					t.Errorf("span %q contains sensitive %q in %q", s.Name, f, v)
				}
			}
		}
	}
}

func byName(spans tracetest.SpanStubs, name string) (out tracetest.SpanStubs) {
	for _, s := range spans {
		if s.Name == name {
			out = append(out, s)
		}
	}
	return out
}

func checkRegisterTree(t *testing.T, spans tracetest.SpanStubs, wantRoots bool) tracetest.SpanStubs {
	t.Helper()
	regs := byName(spans, spanRegister)
	https := byName(spans, "POST /machine/register")
	if len(regs) == 0 || len(regs) != len(https) {
		t.Fatalf("got %d register spans and %d http spans; want equal and non-zero; all: %v", len(regs), len(https), spanNames(spans))
	}
	byID := map[trace.SpanID]tracetest.SpanStub{}
	for _, s := range spans {
		byID[s.SpanContext.SpanID()] = s
	}
	for i, r := range regs {
		if wantRoots && r.Parent.IsValid() {
			t.Errorf("register span %d has parent %v; want root", i, r.Parent.SpanID())
		}
		if !wantRoots {
			p, ok := byID[r.Parent.SpanID()]
			if !ok || (p.Name != spanLogin && p.Name != spanInteractiveGetURL && p.Name != spanInteractiveWaitUser) || p.Parent.IsValid() {
				t.Errorf("register span %d parent = %q; want a login root", i, p.Name)
			}
		}
		h := https[i]
		if h.Parent.SpanID() != r.SpanContext.SpanID() || h.SpanContext.TraceID() != r.SpanContext.TraceID() {
			t.Errorf("http span %d is not a child of register span %d", i, i)
		}
		if h.SpanKind != trace.SpanKindClient {
			t.Errorf("http span kind = %v; want client", h.SpanKind)
		}
		if h.EndTime.After(r.EndTime) {
			t.Errorf("http span %d ends after its register span", i)
		}
		if v, ok := spanAttr(r, "control.request_id"); !ok || !strings.HasPrefix(v.AsString(), "REQ-") {
			t.Errorf("register span %d control.request_id = %q, %v; want REQ-...", i, v.AsString(), ok)
		}
	}
	return regs
}

func mustAttr(t *testing.T, s tracetest.SpanStub, k string) any {
	t.Helper()
	v, ok := spanAttr(s, k)
	if !ok {
		t.Errorf("span %q: missing %q", s.Name, k)
	}
	return v.AsInterface()
}

func spanNames(spans tracetest.SpanStubs) (names []string) {
	for _, s := range spans {
		names = append(names, s.Name)
	}
	return names
}

func TestRegisterSpansDirectOnly(t *testing.T) {
	const authKey = "tskey-auth-supersecret"
	tc := &testcontrol.Server{RequireAuthKey: authKey}
	exp, withTP := newTestTracing(t)
	d := newDirectForTestControl(t, tc, withTP, func(o *Options) { o.AuthKey = "tskey-auth-wrong" })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := d.TryLogin(ctx, LoginEphemeral); err == nil {
		t.Fatal("TryLogin with wrong auth key succeeded")
	}
	d.mu.Lock()
	d.authKey = authKey
	d.mu.Unlock()
	if url, err := d.TryLogin(ctx, LoginEphemeral); err != nil || url != "" {
		t.Fatalf("TryLogin = %q, %v; want success", url, err)
	}

	spans := exp.GetSpans()
	regs := checkRegisterTree(t, spans, true)
	if len(regs) != 2 {
		t.Fatalf("got %d register spans; want 2", len(regs))
	}
	for _, r := range regs {
		if _, ok := spanAttr(r, "login.id"); ok {
			t.Errorf("Direct-only register span has login.id")
		}
		wantAttr(t, r, "register.attempt", int64(1))
		wantAttr(t, r, "login.ephemeral", true)
		wantAttr(t, r, "login.interactive", false)
		wantAttr(t, r, "register.followup", false)
		wantAttr(t, r, "register.auth_key_present", true)
		wantAttr(t, r, "register.auth_key_wrapped", false)
		wantAttr(t, r, "http.response.status_code", int64(200))
		wantAttr(t, r, "control.is_default", false)
	}
	wantAttr(t, regs[0], "error.type", "server_error")
	if regs[0].Status.Code != codes.Error {
		t.Errorf("failed register span status = %v; want error", regs[0].Status.Code)
	}
	wantAttr(t, regs[1], "register.resp.machine_authorized", true)
	wantAttr(t, regs[1], "register.resp.has_auth_url", false)
	if _, ok := spanAttr(regs[1], "error.type"); ok {
		t.Errorf("successful register span has error.type")
	}

	pers := d.GetPersist()
	checkNoSensitive(t, spans,
		authKey, "tskey", "controlplane.tstest", "127.0.0.1", "1.2.3.4",
		"nodekey:", "mkey:", "nlpub:", "user-1", "User 1", "test-backend-log-id",
		pers.PrivateNodeKey().Public().String(),
	)
}

func TestRegisterSpansDirectOnlyAuthURL(t *testing.T) {
	tc := &testcontrol.Server{RequireAuth: true, ExplicitBaseURL: "https://controlplane.tstest"}
	exp, withTP := newTestTracing(t)
	d := newDirectForTestControl(t, tc, withTP)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	authURL, err := d.TryLogin(ctx, LoginInteractive)
	if err != nil || authURL == "" {
		t.Fatalf("TryLogin = %q, %v; want auth URL", authURL, err)
	}
	spans := exp.GetSpans()
	regs := checkRegisterTree(t, spans, true)
	if len(regs) != 1 {
		t.Fatalf("got %d register spans; want 1", len(regs))
	}
	wantAttr(t, regs[0], "register.resp.has_auth_url", true)
	mustAttr(t, regs[0], "login.time_to_auth_url_ms")
	if n := len(byName(spans, spanLogin)); n != 0 {
		t.Errorf("Direct-only produced %d login spans", n)
	}
	checkNoSensitive(t, spans, authURL, "/auth/", "controlplane.tstest")
}

func rootOf(t *testing.T, spans tracetest.SpanStubs, s tracetest.SpanStub) tracetest.SpanStub {
	t.Helper()
	for _, r := range spans {
		if r.SpanContext.SpanID() == s.Parent.SpanID() {
			return r
		}
	}
	t.Fatalf("no parent for span %q", s.Name)
	return tracetest.SpanStub{}
}

func wantLinkTo(t *testing.T, s, to tracetest.SpanStub) {
	t.Helper()
	if len(s.Links) != 1 || s.Links[0].SpanContext.SpanID() != to.SpanContext.SpanID() {
		t.Errorf("span %q links = %v; want one link to %q %v", s.Name, s.Links, to.Name, to.SpanContext.SpanID())
	}
}

func TestLoginTraceInteractive(t *testing.T) {
	tc := &testcontrol.Server{RequireAuth: true, ExplicitBaseURL: "https://controlplane.tstest"}
	exp, withTP := newTestTracing(t)
	d := newDirectForTestControl(t, tc, withTP)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	lt := newLoginTrace(d.getTracer(), LoginInteractive)
	lctx := withLoginTrace(ctx, lt)
	authURL, err := d.TryLogin(lctx, LoginInteractive)
	if err != nil || authURL == "" {
		t.Fatalf("TryLogin = %q, %v; want auth URL", authURL, err)
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		if !tc.CompleteAuth(authURL) {
			t.Errorf("CompleteAuth failed")
		}
	}()
	if url, err := d.WaitLoginURL(lctx, authURL); err != nil || url != "" {
		t.Fatalf("WaitLoginURL = %q, %v; want success", url, err)
	}
	lt.end(outcomeSuccess)

	spans := exp.GetSpans()
	regs := checkRegisterTree(t, spans, false)
	if len(regs) != 2 {
		t.Fatalf("got %d register spans; want 2; all: %v", len(regs), spanNames(spans))
	}
	root1, root2 := rootOf(t, spans, regs[0]), rootOf(t, spans, regs[1])
	if root1.Name != spanInteractiveGetURL || root2.Name != spanInteractiveWaitUser {
		t.Fatalf("roots = %q, %q; want %q, %q", root1.Name, root2.Name, spanInteractiveGetURL, spanInteractiveWaitUser)
	}
	if root1.SpanContext.TraceID() == root2.SpanContext.TraceID() {
		t.Errorf("login and wait roots share a trace")
	}
	if !root1.StartTime.Equal(lt.start) {
		t.Errorf("login root start = %v; want Login time %v", root1.StartTime, lt.start)
	}
	if regs[0].EndTime.After(root1.EndTime) {
		t.Errorf("first register span ends after its root")
	}
	if regs[1].EndTime.After(root2.EndTime) {
		t.Errorf("follow-up register span ends after its root")
	}
	wantLinkTo(t, root2, root1)
	if n := len(spans); n != 6 {
		t.Errorf("got %d spans; want 6: %v", n, spanNames(spans))
	}

	for i, r := range regs {
		wantAttr(t, r, "login.id", lt.id)
		wantAttr(t, r, "login.interactive", true)
		wantAttr(t, r, "register.attempt", int64(i+1))
		wantAttr(t, r, "register.auth_key_present", false)
	}
	wantAttr(t, regs[0], "register.followup", false)
	wantAttr(t, regs[0], "register.regen", true)
	wantAttr(t, regs[0], "register.resp.has_auth_url", true)
	mustAttr(t, regs[0], "login.time_to_auth_url_ms")
	wantAttr(t, regs[1], "register.followup", true)
	wantAttr(t, regs[1], "register.resp.has_auth_url", false)
	if d := regs[1].EndTime.Sub(regs[1].StartTime); d < 150*time.Millisecond {
		t.Errorf("follow-up register span duration = %v; want it to cover the auth wait", d)
	}

	for _, r := range []tracetest.SpanStub{root1, root2} {
		wantAttr(t, r, "login.id", lt.id)
		wantAttr(t, r, "login.interactive", true)
		mustAttr(t, r, "login.time_to_auth_url_ms")
	}
	wantAttr(t, root1, "login.outcome", outcomeAuthURL)
	wantAttr(t, root1, "login.segment", int64(1))
	wantAttr(t, root1, "login.attempts", int64(1))
	wantAttr(t, root2, "login.outcome", outcomeSuccess)
	wantAttr(t, root2, "login.segment", int64(2))
	wantAttr(t, root2, "login.attempts", int64(2))
	if v, ok := spanAttr(root2, "login.total_ms"); !ok || v.AsInt64() < 150 {
		t.Errorf("login.total_ms = %v, %v; want >= 150", v.AsInt64(), ok)
	}

	checkNoSensitive(t, spans,
		authURL, "/auth/", "controlplane.tstest", "127.0.0.1", "1.2.3.4",
		"nodekey:", "mkey:", "nlpub:", "user-1", "User 1", "test-backend-log-id",
	)
}

func TestLoginTraceRetry(t *testing.T) {
	const authKey = "tskey-auth-supersecret"
	exp, withTP := newTestTracing(t)
	d := newDirectForTestControl(t, &testcontrol.Server{RequireAuthKey: authKey}, withTP, func(o *Options) { o.AuthKey = "tskey-auth-wrong" })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	lt := newLoginTrace(d.getTracer(), 0)
	lctx := withLoginTrace(ctx, lt)
	if _, err := d.TryLogin(lctx, 0); err == nil {
		t.Fatal("TryLogin with wrong auth key succeeded")
	}
	d.mu.Lock()
	d.authKey = authKey
	d.mu.Unlock()
	if url, err := d.TryLogin(lctx, 0); err != nil || url != "" {
		t.Fatalf("TryLogin = %q, %v; want success", url, err)
	}
	lt.end(outcomeSuccess)

	spans := exp.GetSpans()
	regs := checkRegisterTree(t, spans, false)
	if len(regs) != 2 {
		t.Fatalf("got %d register spans; want 2", len(regs))
	}
	root1, root2 := rootOf(t, spans, regs[0]), rootOf(t, spans, regs[1])
	if root1.Name != spanLogin || root2.Name != spanLogin {
		t.Errorf("roots = %q, %q; want both %q", root1.Name, root2.Name, spanLogin)
	}
	wantAttr(t, root1, "login.outcome", outcomeError)
	wantAttr(t, root1, "error.type", "server_error")
	if root1.Status.Code != codes.Error {
		t.Errorf("failed root status = %v; want error", root1.Status.Code)
	}
	wantAttr(t, regs[0], "error.type", "server_error")
	wantAttr(t, root2, "login.outcome", outcomeSuccess)
	wantAttr(t, root2, "login.segment", int64(2))
	wantLinkTo(t, root2, root1)
	if _, ok := spanAttr(root2, "login.time_to_auth_url_ms"); ok {
		t.Errorf("auth key login has login.time_to_auth_url_ms")
	}
	checkNoSensitive(t, spans, authKey, "tskey")
}

func TestLoginTraceSuperseded(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
	defer tp.Shutdown(context.Background())

	lt := newLoginTrace(tp.Tracer("test"), LoginInteractive)
	lt.end(outcomeSuperseded)
	lt.end(outcomeCancelled)

	spans := exp.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("got %d spans; want 1", len(spans))
	}
	wantAttr(t, spans[0], "login.outcome", outcomeSuperseded)
	wantAttr(t, spans[0], "login.attempts", int64(0))
}

func TestLoginTraceShardRedirect(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
	defer tp.Shutdown(context.Background())

	d := &Direct{tracer: tp.Tracer("test"), serverURL: "https://control.example"}
	lt := newLoginTrace(d.tracer, LoginInteractive)
	ctx := withLoginTrace(context.Background(), lt)
	followup := loginOpt{URL: "https://control.example/a/x"}

	_, rs := d.startRegisterSpan(ctx, loginOpt{Flags: LoginInteractive}, false, false)
	rs.sent, rs.status = true, http.StatusOK
	rs.resp = &tailcfg.RegisterResponse{AuthURL: followup.URL}
	rs.end(nil)

	_, rs = d.startRegisterSpan(ctx, followup, false, false)
	rs.sent, rs.status = true, http.StatusGone
	rs.end(errors.New("register request: http 410: auth path not found"))

	_, rs = d.startRegisterSpan(ctx, followup, false, false)
	rs.sent, rs.status = true, http.StatusOK
	rs.resp = &tailcfg.RegisterResponse{MachineAuthorized: true}
	rs.end(nil)
	lt.end(outcomeSuccess)

	spans := exp.GetSpans()
	if n := len(byName(spans, spanInteractiveGetURL)); n != 1 {
		t.Fatalf("got %d %s roots; want 1; spans: %v", n, spanInteractiveGetURL, spanNames(spans))
	}
	waits := byName(spans, spanInteractiveWaitUser)
	if len(waits) != 2 {
		t.Fatalf("got %d %s roots; want 2; spans: %v", len(waits), spanInteractiveWaitUser, spanNames(spans))
	}
	wantAttr(t, waits[0], "login.outcome", outcomeShardRedirect)
	wantAttr(t, waits[1], "login.outcome", outcomeSuccess)
	for _, w := range waits {
		if w.Status.Code == codes.Error {
			t.Errorf("%s (%v) has error status", w.Name, mustAttr(t, w, "login.outcome"))
		}
	}

	var redirected tracetest.SpanStub
	for _, r := range byName(spans, spanRegister) {
		if v, ok := spanAttr(r, "register.shard_redirect"); ok && v.AsBool() {
			redirected = r
		}
	}
	if redirected.Name == "" {
		t.Fatalf("no register span with register.shard_redirect=true")
	}
	if redirected.Status.Code == codes.Error {
		t.Errorf("redirected register span has error status %q", redirected.Status.Description)
	}
	if _, ok := spanAttr(redirected, "error.type"); ok {
		t.Errorf("redirected register span has error.type")
	}
	wantAttr(t, redirected, "http.response.status_code", int64(http.StatusGone))
}
