// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package integration

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"tailscale.com/tstest"
	"tailscale.com/tstest/integration/testcontrol"
)

type sinkSpan struct {
	name     string
	traceID  string
	spanID   string
	parentID string
	links    []string // span IDs
	start    time.Time
	end      time.Time
	attrs    map[string]any
	resource map[string]any
	values   []string // every string value, for leak checks
}

type otlpSink struct {
	t     *testing.T
	srv   *httptest.Server
	mu    sync.Mutex
	spans []sinkSpan
}

func newOTLPSink(t *testing.T) *otlpSink {
	s := &otlpSink{t: t}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serveHTTP))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *otlpSink) addr() string {
	return strings.TrimPrefix(s.srv.URL, "http://")
}

type jsonAnyValue struct {
	StringValue *string  `json:"stringValue"`
	BoolValue   *bool    `json:"boolValue"`
	IntValue    *string  `json:"intValue"`
	DoubleValue *float64 `json:"doubleValue"`
	ArrayValue  *struct {
		Values []jsonAnyValue `json:"values"`
	} `json:"arrayValue"`
}

type jsonKeyValue struct {
	Key   string       `json:"key"`
	Value jsonAnyValue `json:"value"`
}

type jsonSpan struct {
	TraceID           string         `json:"traceId"`
	SpanID            string         `json:"spanId"`
	ParentSpanID      string         `json:"parentSpanId"`
	Name              string         `json:"name"`
	StartTimeUnixNano string         `json:"startTimeUnixNano"`
	EndTimeUnixNano   string         `json:"endTimeUnixNano"`
	Attributes        []jsonKeyValue `json:"attributes"`
	Status            struct {
		Message string `json:"message"`
	} `json:"status"`
	Events []struct {
		Name       string         `json:"name"`
		Attributes []jsonKeyValue `json:"attributes"`
	} `json:"events"`
	Links []struct {
		SpanID string `json:"spanId"`
	} `json:"links"`
}

type jsonExportRequest struct {
	ResourceSpans []struct {
		Resource struct {
			Attributes []jsonKeyValue `json:"attributes"`
		} `json:"resource"`
		ScopeSpans []struct {
			Spans []jsonSpan `json:"spans"`
		} `json:"scopeSpans"`
	} `json:"resourceSpans"`
}

func anyValue(v jsonAnyValue) any {
	switch {
	case v.StringValue != nil:
		return *v.StringValue
	case v.BoolValue != nil:
		return *v.BoolValue
	case v.IntValue != nil:
		n, _ := strconv.ParseInt(*v.IntValue, 10, 64)
		return n
	case v.DoubleValue != nil:
		return *v.DoubleValue
	case v.ArrayValue != nil:
		var out []any
		for _, e := range v.ArrayValue.Values {
			out = append(out, anyValue(e))
		}
		return out
	}
	return nil
}

func kvMap(kvs []jsonKeyValue, values *[]string) map[string]any {
	m := map[string]any{}
	for _, kv := range kvs {
		m[kv.Key] = anyValue(kv.Value)
		*values = append(*values, fmt.Sprint(m[kv.Key]))
	}
	return m
}

func unixNano(s string) time.Time {
	n, _ := strconv.ParseInt(s, 10, 64)
	return time.Unix(0, n)
}

func (s *otlpSink) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.URL.Path != "/v1/traces" {
		s.t.Errorf("otlp sink: unexpected %s %s", r.Method, r.URL.Path)
		http.Error(w, "not found", 404)
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "application/json" {
		s.t.Errorf("otlp sink: Content-Type = %q; want application/json", ct)
	}
	var body io.Reader = r.Body
	switch ce := r.Header.Get("Content-Encoding"); ce {
	case "zstd":
		zr, err := zstd.NewReader(r.Body)
		if err != nil {
			s.t.Errorf("otlp sink: zstd: %v", err)
			http.Error(w, err.Error(), 400)
			return
		}
		defer zr.Close()
		body = zr
	case "":
	default:
		s.t.Errorf("otlp sink: unexpected Content-Encoding %q", ce)
		http.Error(w, "bad encoding", 400)
		return
	}
	var req jsonExportRequest
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		s.t.Errorf("otlp sink: decoding: %v", err)
		http.Error(w, err.Error(), 400)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rs := range req.ResourceSpans {
		var resValues []string
		res := kvMap(rs.Resource.Attributes, &resValues)
		for _, ss := range rs.ScopeSpans {
			for _, sp := range ss.Spans {
				ss := sinkSpan{
					name:     sp.Name,
					traceID:  sp.TraceID,
					spanID:   sp.SpanID,
					parentID: sp.ParentSpanID,
					start:    unixNano(sp.StartTimeUnixNano),
					end:      unixNano(sp.EndTimeUnixNano),
					resource: res,
					values:   append([]string{sp.Name, sp.Status.Message}, resValues...),
				}
				ss.attrs = kvMap(sp.Attributes, &ss.values)
				for _, l := range sp.Links {
					ss.links = append(ss.links, l.SpanID)
				}
				for _, ev := range sp.Events {
					ss.values = append(ss.values, ev.Name)
					kvMap(ev.Attributes, &ss.values)
				}
				s.spans = append(s.spans, ss)
			}
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *otlpSink) snapshot() []sinkSpan {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]sinkSpan(nil), s.spans...)
}

func (s *otlpSink) awaitLogin(t *testing.T) []sinkSpan {
	t.Helper()
	if err := tstest.WaitFor(20*time.Second, func() error {
		for _, sp := range s.snapshot() {
			if sp.parentID == "" && sp.attrs["login.outcome"] == "success" {
				return nil
			}
		}
		return fmt.Errorf("no successful login root yet; have %d spans", len(s.snapshot()))
	}); err != nil {
		t.Fatal(err)
	}
	return s.snapshot()
}

func otelNodeOpts(sink *otlpSink) []TestNodeOpt {
	return []TestNodeOpt{
		TUNMode(false),
		daemonArgs("--collector-addr="+sink.addr(), "--trace-rate=1"),
	}
}

type otelTraces struct {
	byID     map[string]sinkSpan
	children map[string][]sinkSpan
	roots    []sinkSpan
}

func (ot *otelTraces) kids(sp sinkSpan, name string) (out []sinkSpan) {
	for _, k := range ot.children[sp.spanID] {
		if k.name == name {
			out = append(out, k)
		}
	}
	return out
}

func (ot *otelTraces) successRoot(t *testing.T) (final sinkSpan, earlier []sinkSpan) {
	t.Helper()
	for _, r := range ot.roots {
		if r.attrs["login.outcome"] == "success" {
			final = r
		}
	}
	if final.name == "" {
		t.Fatalf("no successful login root")
	}
	for _, r := range ot.roots {
		if r.attrs["login.id"] == final.attrs["login.id"] && r.spanID != final.spanID {
			earlier = append(earlier, r)
		}
	}
	return final, earlier
}

func checkOTelSpans(t *testing.T, spans []sinkSpan, forbidden ...string) *otelTraces {
	t.Helper()
	ot := &otelTraces{byID: map[string]sinkSpan{}, children: map[string][]sinkSpan{}}
	ends := map[string][]time.Time{}
	for _, sp := range spans {
		ot.byID[sp.spanID] = sp
		ot.children[sp.parentID] = append(ot.children[sp.parentID], sp)
		ends[sp.traceID] = append(ends[sp.traceID], sp.end)
		if sp.parentID == "" {
			ot.roots = append(ot.roots, sp)
		}
		t.Logf("span %-25s trace=%s span=%s parent=%-16s links=%v dur=%v attrs=%v", sp.name, sp.traceID[:8], sp.spanID, sp.parentID, sp.links, sp.end.Sub(sp.start).Round(time.Millisecond), sp.attrs)
	}
	if len(spans) > 0 {
		t.Logf("resource attributes: %v", spans[0].resource)
	}
	for tid, es := range ends {
		lo, hi := es[0], es[0]
		for _, e := range es {
			if e.Before(lo) {
				lo = e
			}
			if e.After(hi) {
				hi = e
			}
		}
		if hi.Sub(lo) > 5*time.Second {
			t.Errorf("trace %s: span end times spread over %v; want them close together for Refinery", tid, hi.Sub(lo))
		}
	}
	for _, sp := range spans {
		if sp.resource["service.name"] != "tailscaled" {
			t.Errorf("span %q resource service.name = %v", sp.name, sp.resource["service.name"])
		}
		for _, k := range []string{"service.version"} {
			if _, ok := sp.resource[k]; !ok {
				t.Errorf("span %q resource missing %s", sp.name, k)
			}
		}
		if _, ok := sp.resource["host.name"]; ok {
			t.Errorf("resource has host.name")
		}
		if strings.HasSuffix(sp.name, "/map") {
			t.Errorf("map poll was traced: %q", sp.name)
		}
		for _, v := range sp.values {
			for _, f := range forbidden {
				if f != "" && strings.Contains(v, f) {
					t.Errorf("span %q contains sensitive %q in %q", sp.name, f, v)
				}
			}
		}
		switch sp.name {
		case "controlclient.login", "controlclient.interactive_login.get_auth_url", "controlclient.interactive_login.wait_for_user":
			if sp.parentID != "" {
				t.Errorf("%s span has a parent", sp.name)
			}
			if _, ok := sp.attrs["login.outcome"]; !ok {
				t.Errorf("%s span %s has no login.outcome", sp.name, sp.spanID)
			}
		case "controlclient.register":
			p := ot.byID[sp.parentID]
			if p.name != "controlclient.login" && p.name != "controlclient.interactive_login.get_auth_url" && p.name != "controlclient.interactive_login.wait_for_user" {
				t.Errorf("register span %s parent = %q; want a login root", sp.spanID, p.name)
			}
			if sp.attrs["login.id"] != p.attrs["login.id"] {
				t.Errorf("register span login.id %v != root's %v", sp.attrs["login.id"], p.attrs["login.id"])
			}
			if id, _ := sp.attrs["control.request_id"].(string); !strings.HasPrefix(id, "REQ-") {
				t.Errorf("register span control.request_id = %q", id)
			}
			if kids := ot.kids(sp, "POST /machine/register"); len(kids) != 1 {
				t.Errorf("register span %s has %d POST /machine/register children; want 1", sp.spanID, len(kids))
			}
		}
	}
	return ot
}

func commonForbidden(t *testing.T, env *TestEnv) []string {
	hostname, _ := os.Hostname()
	return []string{
		env.ControlURL(),
		strings.TrimPrefix(env.ControlURL(), "http://"),
		"127.0.0.1",
		"/auth/",
		"nodekey:", "mkey:", "nlpub:",
		"user-1@", "User 1",
		hostname,
	}
}

func TestOTelAuthKeyLogin(t *testing.T) {
	sink := newOTLPSink(t)

	const authKey = "opensesame-otel"
	env := NewTestEnv(t, ConfigureControl(func(c *testcontrol.Server) {
		c.RequireAuthKey = authKey
	}))
	n := NewTestNode(t, env, otelNodeOpts(sink)...)
	d := n.StartDaemon()
	n.AwaitResponding()
	n.MustUp("--auth-key=" + authKey)
	n.AwaitRunning()
	d.MustCleanShutdown(t)

	ot := checkOTelSpans(t, sink.awaitLogin(t), append(commonForbidden(t, env), authKey)...)
	final, earlier := ot.successRoot(t)
	if final.name != "controlclient.login" {
		t.Errorf("successful root = %q; want controlclient.login", final.name)
	}
	for _, r := range earlier {
		if r.name == "controlclient.interactive_login.wait_for_user" {
			t.Errorf("auth key login has a wait trace")
		}
	}
	regs := ot.kids(final, "controlclient.register")
	if len(regs) == 0 {
		t.Fatalf("successful login root has no register children")
	}
	for _, r := range regs {
		if r.attrs["register.auth_key_present"] != true {
			t.Errorf("register span auth_key_present = %v", r.attrs["register.auth_key_present"])
		}
		if r.attrs["register.resp.has_auth_url"] != false {
			t.Errorf("auth key login got auth URL")
		}
	}
	if _, ok := final.attrs["login.total_ms"]; !ok {
		t.Errorf("successful root has no login.total_ms")
	}
	if _, ok := final.attrs["login.time_to_auth_url_ms"]; ok {
		t.Errorf("auth key login has login.time_to_auth_url_ms")
	}
}

func TestOTelInteractiveLogin(t *testing.T) {
	sink := newOTLPSink(t)

	env := NewTestEnv(t, ConfigureControl(func(c *testcontrol.Server) {
		c.RequireAuth = true
	}))
	n := NewTestNode(t, env, otelNodeOpts(sink)...)
	d := n.StartDaemon()
	n.AwaitResponding()

	var authURLCount atomic.Int32
	cmd := n.Tailscale("up", "--login-server="+env.ControlURL())
	cmd.Stdout = &authURLParserWriter{t: t, authURLFn: func(u string) error {
		time.Sleep(time.Second) // a stand-in for the human in the browser
		return completeLogin(t, env.Control, &authURLCount)(u)
	}}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Run(); err != nil {
		t.Fatalf("up: %v", err)
	}
	n.AwaitRunning()
	d.MustCleanShutdown(t)

	ot := checkOTelSpans(t, sink.awaitLogin(t), commonForbidden(t, env)...)
	final, earlier := ot.successRoot(t)
	if final.name != "controlclient.interactive_login.wait_for_user" {
		t.Fatalf("successful root = %q; want controlclient.interactive_login.wait_for_user", final.name)
	}
	if len(final.links) != 1 {
		t.Fatalf("wait root links = %v; want 1", final.links)
	}
	first := ot.byID[final.links[0]]
	if first.name != "controlclient.interactive_login.get_auth_url" || first.attrs["login.outcome"] != "auth_url" || first.attrs["login.id"] != final.attrs["login.id"] {
		t.Errorf("wait root links to %q outcome=%v login.id=%v; want the auth_url login root", first.name, first.attrs["login.outcome"], first.attrs["login.id"])
	}
	if first.traceID == final.traceID {
		t.Errorf("login and wait roots share a trace")
	}
	t.Logf("login %v: %d roots", final.attrs["login.id"], len(earlier)+1)

	var sawAuthURL bool
	for _, r := range ot.kids(first, "controlclient.register") {
		if r.attrs["register.resp.has_auth_url"] == true {
			sawAuthURL = true
			if _, ok := r.attrs["login.time_to_auth_url_ms"]; !ok {
				t.Errorf("register span with auth URL has no login.time_to_auth_url_ms")
			}
		}
	}
	if !sawAuthURL {
		t.Errorf("first login root has no register child with an auth URL")
	}
	waits := ot.kids(final, "controlclient.register")
	if len(waits) == 0 {
		t.Fatalf("wait root has no register children")
	}
	last := waits[len(waits)-1]
	if last.attrs["register.followup"] != true {
		t.Errorf("wait register span followup = %v; want true", last.attrs["register.followup"])
	}
	if d := last.end.Sub(last.start); d < 900*time.Millisecond {
		t.Errorf("follow-up register span lasted %v; want it to cover the auth wait", d)
	}
	if v, _ := final.attrs["login.total_ms"].(int64); v < 900 {
		t.Errorf("login.total_ms = %v; want >= 900", final.attrs["login.total_ms"])
	}
	if _, ok := final.attrs["login.time_to_auth_url_ms"]; !ok {
		t.Errorf("wait root has no login.time_to_auth_url_ms")
	}
}
