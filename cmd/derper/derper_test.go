// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"expvar"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/metrics"
	"tailscale.com/net/netmon"
	"tailscale.com/net/wsconn"
	"tailscale.com/tstest"
	"tailscale.com/tstest/deptest"
	"tailscale.com/tsweb/varz"
	"tailscale.com/types/key"
)

func TestProdAutocertHostPolicy(t *testing.T) {
	tests := []struct {
		in     string
		wantOK bool
	}{
		{"derp.tailscale.com", true},
		{"derp.tailscale.com.", true},
		{"derp1.tailscale.com", true},
		{"derp1b.tailscale.com", true},
		{"derp2.tailscale.com", true},
		{"derp02.tailscale.com", true},
		{"derp-nyc.tailscale.com", true},
		{"derpfoo.tailscale.com", true},
		{"derp02.bar.tailscale.com", false},
		{"example.net", false},
	}
	for _, tt := range tests {
		got := prodAutocertHostPolicy(context.Background(), tt.in) == nil
		if got != tt.wantOK {
			t.Errorf("f(%q) = %v; want %v", tt.in, got, tt.wantOK)
		}
	}
}

func TestNoContent(t *testing.T) {
	testCases := []struct {
		name  string
		input string
		want  string
	}{
		{
			name: "no-challenge",
		},
		{
			name:  "valid-challenge",
			input: "input",
			want:  "response input",
		},
		{
			name:  "valid-challenge-hostname",
			input: "ts_derp99b.tailscale.com",
			want:  "response ts_derp99b.tailscale.com",
		},
		{
			name:  "invalid-challenge",
			input: "foo\x00bar",
			want:  "",
		},
		{
			name:  "whitespace-invalid-challenge",
			input: "foo bar",
			want:  "",
		},
		{
			name:  "long-challenge",
			input: strings.Repeat("x", 65),
			want:  "",
		},
	}
	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "https://localhost/generate_204", nil)
			if tt.input != "" {
				req.Header.Set(derpserver.NoContentChallengeHeader, tt.input)
			}
			w := httptest.NewRecorder()
			derpserver.ServeNoContent(w, req)
			resp := w.Result()

			if tt.want == "" {
				if h, found := resp.Header[derpserver.NoContentResponseHeader]; found {
					t.Errorf("got %+v; expected no response header", h)
				}
				return
			}

			if got := resp.Header.Get(derpserver.NoContentResponseHeader); got != tt.want {
				t.Errorf("got %q; want %q", got, tt.want)
			}
		})
	}
}

func TestDeps(t *testing.T) {
	deptest.DepChecker{
		BadDeps: map[string]string{
			"testing":                            "do not use testing package in production code",
			"gvisor.dev/gvisor/pkg/buffer":       "https://github.com/tailscale/tailscale/issues/9756",
			"gvisor.dev/gvisor/pkg/cpuid":        "https://github.com/tailscale/tailscale/issues/9756",
			"gvisor.dev/gvisor/pkg/tcpip":        "https://github.com/tailscale/tailscale/issues/9756",
			"gvisor.dev/gvisor/pkg/tcpip/header": "https://github.com/tailscale/tailscale/issues/9756",
			"tailscale.com/net/packet":           "not needed in derper",
			"github.com/gaissmai/bart":           "not needed in derper",
			"database/sql/driver":                "not needed in derper", // previously came in via github.com/google/uuid
		},
	}.Check(t)
}

func TestTemplate(t *testing.T) {
	buf := &bytes.Buffer{}
	err := homePageTemplate.Execute(buf, templateData{
		ShowAbuseInfo: true,
		Disabled:      true,
		AllowDebug:    true,
	})
	if err != nil {
		t.Fatal(err)
	}

	str := buf.String()
	if !strings.Contains(str, "If you suspect abuse") {
		t.Error("Output is missing abuse mailto")
	}
	if !strings.Contains(str, "Tailscale Security Policies") {
		t.Error("Output is missing Tailscale Security Policies link")
	}
	if !strings.Contains(str, "Status:") {
		t.Error("Output is missing disabled status")
	}
	if !strings.Contains(str, "Debug info") {
		t.Error("Output is missing debug info")
	}
}

type hijackableResponseWriter struct {
	httptest.ResponseRecorder
	conn net.Conn
}

func (w *hijackableResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn)), nil
}

func TestHijackTrackingResponseWriter(t *testing.T) {
	t.Run("hijacked", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c2.Close()
		closes := 0
		htw := &hijackTrackingResponseWriter{
			ResponseWriter: &hijackableResponseWriter{conn: c1},
			onConnClose:    func() { closes++ },
		}
		conn, _, err := htw.Hijack()
		if err != nil {
			t.Fatal(err)
		}
		if !htw.hijacked {
			t.Error("hijacked = false; want true")
		}
		if closes != 0 {
			t.Errorf("closes = %d before Close; want 0", closes)
		}
		conn.Close()
		conn.Close() // once only
		if closes != 1 {
			t.Errorf("closes = %d after double Close; want 1", closes)
		}
		if _, ok := conn.(interface{ NetConn() net.Conn }); !ok {
			t.Error("hijacked conn does not expose NetConn for wrapper unwrapping")
		}
	})
	t.Run("not-hijackable", func(t *testing.T) {
		htw := &hijackTrackingResponseWriter{ResponseWriter: httptest.NewRecorder()}
		if _, _, err := htw.Hijack(); err == nil {
			t.Error("Hijack succeeded on non-Hijacker; want error")
		}
		if htw.hijacked {
			t.Error("hijacked = true; want false")
		}
	})
}

func multiLabelIntValue(m *metrics.MultiLabelMap[tlsKeyExchangeLabels], labels tlsKeyExchangeLabels) int64 {
	v := m.Get(labels)
	if v == nil {
		return 0
	}
	return v.(*expvar.Int).Value()
}

func TestTLSMetricsHandler(t *testing.T) {
	tests := []struct {
		name         string
		mode         string // "probe", "derp", "websocket"
		serverCurves []tls.CurveID
		clientCurves []tls.CurveID
		wantLabels   tlsKeyExchangeLabels
	}{
		{
			name:         "probe_pq",
			mode:         "probe",
			clientCurves: []tls.CurveID{tls.X25519MLKEM768},
			wantLabels:   tlsKeyExchangeLabels{PQ: "true", Group: "X25519MLKEM768"},
		},
		{
			name:         "probe_classic",
			mode:         "probe",
			serverCurves: []tls.CurveID{tls.X25519},
			wantLabels:   tlsKeyExchangeLabels{PQ: "false", Group: "X25519"},
		},
		{
			name:         "derp_pq",
			mode:         "derp",
			clientCurves: []tls.CurveID{tls.X25519MLKEM768},
			wantLabels:   tlsKeyExchangeLabels{PQ: "true", Group: "X25519MLKEM768"},
		},
		{
			name:         "derp_classic",
			mode:         "derp",
			serverCurves: []tls.CurveID{tls.X25519},
			wantLabels:   tlsKeyExchangeLabels{PQ: "false", Group: "X25519"},
		},
		{
			name:         "websocket_pq",
			mode:         "websocket",
			clientCurves: []tls.CurveID{tls.X25519MLKEM768},
			wantLabels:   tlsKeyExchangeLabels{PQ: "true", Group: "X25519MLKEM768"},
		},
		{
			name:         "websocket_classic",
			mode:         "websocket",
			serverCurves: []tls.CurveID{tls.X25519},
			wantLabels:   tlsKeyExchangeLabels{PQ: "false", Group: "X25519"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := derpserver.New(key.NewNode(), t.Logf)
			defer s.Close()

			mux := http.NewServeMux()
			mux.Handle("/derp", derpserver.AddWebSocketSupport(s, derpserver.Handler(s)))
			mux.HandleFunc("/derp/probe", derpserver.ProbeHandler)

			hs := httptest.NewUnstartedServer(wrapTLSMetricsHandler(s, mux))
			if tt.serverCurves != nil {
				hs.TLS = &tls.Config{CurvePreferences: tt.serverCurves}
			}
			hs.StartTLS()
			defer hs.Close()

			reqBefore := multiLabelIntValue(tlsRequestKeyExchange, tt.wantLabels)
			activeBefore := multiLabelIntValue(tlsActiveKeyExchange, tt.wantLabels)

			switch tt.mode {
			case "probe":
				hc := hs.Client()
				if tt.clientCurves != nil {
					hc.Transport.(*http.Transport).TLSClientConfig.CurvePreferences = tt.clientCurves
				}
				resp, err := hc.Get(hs.URL + "/derp/probe")
				if err != nil {
					t.Fatalf("GET /derp/probe: %v", err)
				}
				resp.Body.Close()

				if got := multiLabelIntValue(tlsRequestKeyExchange, tt.wantLabels) - reqBefore; got != 1 {
					t.Errorf("request delta = %d; want 1", got)
				}
				if got := multiLabelIntValue(tlsActiveKeyExchange, tt.wantLabels) - activeBefore; got != 0 {
					t.Errorf("active delta = %d; want 0", got)
				}

			case "derp":
				c, err := derphttp.NewClient(key.NewNode(), hs.URL+"/derp", t.Logf, netmon.NewStatic())
				if err != nil {
					t.Fatal(err)
				}
				roots := x509.NewCertPool()
				roots.AddCert(hs.Certificate())
				c.TLSConfig = &tls.Config{
					RootCAs:          roots,
					CurvePreferences: tt.clientCurves,
				}
				if err := c.Connect(context.Background()); err != nil {
					c.Close()
					t.Fatalf("Connect: %v", err)
				}
				if m, err := c.Recv(); err != nil {
					c.Close()
					t.Fatalf("Recv: %v", err)
				} else if _, ok := m.(derp.ServerInfoMessage); !ok {
					c.Close()
					t.Fatalf("first message = %T; want ServerInfoMessage", m)
				}

				if got := multiLabelIntValue(tlsRequestKeyExchange, tt.wantLabels) - reqBefore; got != 1 {
					t.Errorf("request delta = %d; want 1", got)
				}
				if got := multiLabelIntValue(tlsActiveKeyExchange, tt.wantLabels) - activeBefore; got != 1 {
					t.Errorf("active delta while connected = %d; want 1", got)
				}

				c.Close()
				if err := tstest.WaitFor(5*time.Second, func() error {
					if multiLabelIntValue(tlsActiveKeyExchange, tt.wantLabels) != activeBefore {
						return io.ErrShortBuffer
					}
					return nil
				}); err != nil {
					t.Errorf("active delta after close = %d; want 0", multiLabelIntValue(tlsActiveKeyExchange, tt.wantLabels)-activeBefore)
				}

			case "websocket":
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				hc := hs.Client()
				if tt.clientCurves != nil {
					hc.Transport.(*http.Transport).TLSClientConfig.CurvePreferences = tt.clientCurves
				}
				wc, _, err := websocket.Dial(ctx, hs.URL+"/derp", &websocket.DialOptions{
					HTTPClient:   hc,
					Subprotocols: []string{"derp"},
				})
				if err != nil {
					t.Fatalf("websocket.Dial: %v", err)
				}
				nc := wsconn.NetConn(context.Background(), wc, websocket.MessageBinary, hs.URL)
				brw := bufio.NewReadWriter(bufio.NewReader(nc), bufio.NewWriter(nc))
				dc, err := derp.NewClient(key.NewNode(), nc, brw, t.Logf)
				if err != nil {
					nc.Close()
					t.Fatalf("derp.NewClient: %v", err)
				}
				if m, err := dc.Recv(); err != nil {
					nc.Close()
					t.Fatalf("Recv: %v", err)
				} else if _, ok := m.(derp.ServerInfoMessage); !ok {
					nc.Close()
					t.Fatalf("first message = %T; want ServerInfoMessage", m)
				}

				if got := multiLabelIntValue(tlsRequestKeyExchange, tt.wantLabels) - reqBefore; got != 1 {
					t.Errorf("request delta = %d; want 1", got)
				}
				if got := multiLabelIntValue(tlsActiveKeyExchange, tt.wantLabels) - activeBefore; got != 1 {
					t.Errorf("active delta while connected = %d; want 1", got)
				}

				nc.Close()
				if err := tstest.WaitFor(5*time.Second, func() error {
					if multiLabelIntValue(tlsActiveKeyExchange, tt.wantLabels) != activeBefore {
						return io.ErrShortBuffer
					}
					return nil
				}); err != nil {
					t.Errorf("active delta after close = %d; want 0", multiLabelIntValue(tlsActiveKeyExchange, tt.wantLabels)-activeBefore)
				}
			}

			var prom bytes.Buffer
			varz.WritePrometheusExpvar(&prom, expvar.KeyValue{Key: "derper_tls_request_key_exchange", Value: tlsRequestKeyExchange})
			varz.WritePrometheusExpvar(&prom, expvar.KeyValue{Key: "derper_tls_active_key_exchange", Value: tlsActiveKeyExchange})
			wantSub := `derper_tls_request_key_exchange{pq="` + tt.wantLabels.PQ + `",group="` + tt.wantLabels.Group + `"}`
			if !strings.Contains(prom.String(), wantSub) {
				t.Errorf("prometheus output missing %q:\n%s", wantSub, prom.String())
			}
			if !strings.Contains(prom.String(), "# TYPE derper_tls_active_key_exchange gauge") {
				t.Errorf("prometheus output missing gauge TYPE:\n%s", prom.String())
			}
		})
	}
}

func TestRateLimitedListenerAccept(t *testing.T) {
	newConn := func() *trackedConn {
		c, peer := net.Pipe()
		t.Cleanup(func() { c.Close(); peer.Close() })
		return &trackedConn{Conn: c}
	}
	accepted, rejected1, rejected2 := newConn(), newConn(), newConn()
	listenerErr := errors.New("listener closed")
	ln := newRateLimitedListener(&connSequenceListener{
		conns: []net.Conn{accepted, rejected1, rejected2},
		err:   listenerErr,
	}, 0, 1)

	got, err := ln.Accept()
	if err != nil {
		t.Fatalf("first Accept: %v", err)
	}
	if got != accepted {
		t.Fatalf("first Accept = %v; want the first connection", got)
	}

	// The limiter's burst is exhausted: the next connections are rejected and
	// closed, and Accept keeps going until the listener itself fails.
	if _, err := ln.Accept(); !errors.Is(err, listenerErr) {
		t.Fatalf("second Accept error = %v; want %v", err, listenerErr)
	}
	if !rejected1.closed.Load() || !rejected2.closed.Load() {
		t.Errorf("rejected connections closed = %v, %v; want both closed", rejected1.closed.Load(), rejected2.closed.Load())
	}
}

type trackedConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *trackedConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

type connSequenceListener struct {
	conns []net.Conn
	err   error
}

func (l *connSequenceListener) Accept() (net.Conn, error) {
	if len(l.conns) == 0 {
		return nil, l.err
	}
	c := l.conns[0]
	l.conns = l.conns[1:]
	return c, nil
}

func (l *connSequenceListener) Close() error   { return nil }
func (l *connSequenceListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
