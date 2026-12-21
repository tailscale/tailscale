// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package derpserver

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"expvar"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"
	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/net/memnet"
	"tailscale.com/net/netmon"
	"tailscale.com/net/wsconn"
	"tailscale.com/tstest"
	"tailscale.com/tstest/tlstest"
	"tailscale.com/tsweb/varz"
	"tailscale.com/types/key"
)

// TestHandlerUpgradeWriteTimeout verifies that a client that stops reading the
// HTTP upgrade response cannot leave the handler blocked indefinitely.
func TestHandlerUpgradeWriteTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs tstest.MemLogger
		logf := func(format string, args ...any) {
			t.Logf(format, args...)
			logs.Logf(format, args...)
		}
		s := New(key.NewNode(), logf)
		defer s.Close()
		ln := memnet.Listen("derp:80")
		ln.NewConn = func(_, addr string, _ int) (memnet.Conn, memnet.Conn) {
			return memnet.NewConn(addr, 1)
		}
		done := make(chan struct{})
		h := Handler(s)
		hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(w, r)
			close(done)
		})}
		defer hs.Close()
		go hs.Serve(ln)
		c, err := ln.Dial(context.Background(), "tcp", "derp:80")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := io.WriteString(c, "GET /derp HTTP/1.1\r\nHost: derp\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		// A peer that stops consuming the upgrade response must still be
		// subject to the ten-second handshake write timeout.
		time.Sleep(11 * time.Second)
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Error("upgrade response is still blocked after the handshake timeout")
		}

		// The timed-out write must have taken the error path, which logs
		// and closes the connection rather than handing it off to Accept.
		if want := "writing upgrade response"; !strings.Contains(logs.String(), want) {
			t.Errorf("server log does not contain %q; got:\n%s", want, logs.String())
		}
		// After draining whatever partial response made it into the
		// buffer, the client should see EOF from the server's close, not
		// a still-open connection.
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.Copy(io.Discard, c); err != nil {
			t.Errorf("draining conn: %v; want EOF (server-side close)", err)
		}
	})
}

// TestHandlerTLSReaderSize verifies that ordinary and fast-start TLS connections
// use a small reader without disrupting packet delivery.
func TestHandlerTLSReaderSize(t *testing.T) {
	for _, fast := range []bool{false, true} {
		name := "ordinary"
		if fast {
			name = "fast_start"
		}
		t.Run(name, func(t *testing.T) {
			s := New(key.NewNode(), t.Logf)
			defer s.Close()
			h := Handler(s)
			fastHeader := make(chan string, 1)
			hs := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fastHeader <- r.Header.Get(derp.FastStartHeader)
				r.Header.Set(derp.IdealNodeHeader, "other-node")
				h.ServeHTTP(w, r)
			}))
			defer hs.Close()
			hs.TLS = tlstest.Derper.ServerTLSConfig()
			if fast {
				hs.TLS.Certificates[0].Certificate = append(hs.TLS.Certificates[0].Certificate, s.MetaCert())
			}
			hs.StartTLS()
			priv := key.NewNode()
			c, err := derphttp.NewClient(priv, "https://"+string(tlstest.Derper)+"/derp", t.Logf, netmon.NewStatic())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM(tlstest.TestRootCA())
			c.TLSConfig = &tls.Config{RootCAs: roots}
			c.SetURLDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, hs.Listener.Addr().String())
			})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			stop := context.AfterFunc(ctx, func() { c.Close() })
			defer stop()
			if err := c.Connect(ctx); err != nil {
				t.Fatal(err)
			}
			if m, err := c.Recv(); err != nil {
				t.Fatal(err)
			} else if _, ok := m.(derp.ServerInfoMessage); !ok {
				t.Fatalf("first message is %T", m)
			}
			if got := <-fastHeader; (got == "1") != fast {
				t.Fatalf("fast-start header = %q, want fast=%v", got, fast)
			}
			cs, ok := s.clients.Load(priv.Public())
			if !ok {
				t.Fatal("client not registered")
			}
			sc := cs.activeClient.Load()
			if !sc.isNotIdealConn {
				t.Error("ideal-node header was lost")
			}
			payload := bytes.Repeat([]byte("x"), 4096)
			if err := c.Send(priv.Public(), payload); err != nil {
				t.Fatal(err)
			}
			m, err := c.Recv()
			if err != nil {
				t.Fatal(err)
			}
			if p, ok := m.(derp.ReceivedPacket); !ok || !bytes.Equal(p.Data, payload) {
				t.Fatalf("unexpected packet: %T", m)
			}
			if size := sc.br.Size(); size != 1024 {
				t.Errorf("standing reader size = %d, want 1024", size)
			}
		})
	}
}

// TestKeepAlive verifies that the server sends a client keepalives. Run
// with the race detector, it also verifies that the keepalive timer's
// func (which resets the timer) is ordered after the timer is assigned.
func TestKeepAlive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := New(key.NewNode(), t.Logf)
		defer s.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		connIn, connOut := memnet.NewConn("derp", 64<<10)
		defer connIn.Close()
		defer connOut.Close()
		go s.Accept(ctx, connIn, bufio.NewReadWriter(bufio.NewReader(connIn), bufio.NewWriter(connIn)), "test-client")

		brw := bufio.NewReadWriter(bufio.NewReader(connOut), bufio.NewWriter(connOut))
		c, err := derp.NewClient(key.NewNode(), connOut, brw, t.Logf)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		for got := 0; got < 3; {
			m, err := c.Recv()
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := m.(derp.KeepAliveMessage); ok {
				got++
			}
		}
		if d := time.Since(start); d < 3*derp.KeepAlive {
			t.Errorf("got 3 keepalives in %v; want at least %v", d, 3*derp.KeepAlive)
		}
	})
}

func TestHandlerTLSMetrics(t *testing.T) {
	tests := []struct {
		name         string
		websocket    bool
		useTLS       bool
		serverCurves []tls.CurveID
		wantLabels   tlsConnLabels
	}{
		{
			name:       "https_pq",
			useTLS:     true,
			wantLabels: tlsConnLabels{Transport: "http", PQ: "true", Group: "X25519MLKEM768"},
		},
		{
			name:         "https_classic",
			useTLS:       true,
			serverCurves: []tls.CurveID{tls.X25519},
			wantLabels:   tlsConnLabels{Transport: "http", PQ: "false", Group: "X25519"},
		},
		{
			name:       "http",
			useTLS:     false,
			wantLabels: tlsConnLabels{Transport: "http", PQ: "none", Group: "none"},
		},
		{
			name:       "wss_pq",
			websocket:  true,
			useTLS:     true,
			wantLabels: tlsConnLabels{Transport: "websocket", PQ: "true", Group: "X25519MLKEM768"},
		},
		{
			name:         "wss_classic",
			websocket:    true,
			useTLS:       true,
			serverCurves: []tls.CurveID{tls.X25519},
			wantLabels:   tlsConnLabels{Transport: "websocket", PQ: "false", Group: "X25519"},
		},
		{
			name:       "ws_http",
			websocket:  true,
			useTLS:     false,
			wantLabels: tlsConnLabels{Transport: "websocket", PQ: "none", Group: "none"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := New(key.NewNode(), t.Logf)
			defer s.Close()

			hs := httptest.NewUnstartedServer(AddWebSocketSupport(s, Handler(s)))
			if tt.useTLS {
				if tt.serverCurves != nil {
					hs.TLS = &tls.Config{CurvePreferences: tt.serverCurves}
				}
				hs.StartTLS()
			} else {
				hs.Start()
			}
			defer hs.Close()

			var closeClient func()
			if tt.websocket {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				hc := hs.Client()
				if tt.useTLS && tt.wantLabels.PQ == "true" {
					hc.Transport.(*http.Transport).TLSClientConfig.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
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
				closeClient = func() { nc.Close() }
			} else {
				c, err := derphttp.NewClient(key.NewNode(), hs.URL+"/derp", t.Logf, netmon.NewStatic())
				if err != nil {
					t.Fatal(err)
				}
				if tt.useTLS {
					roots := x509.NewCertPool()
					roots.AddCert(hs.Certificate())
					tlsCfg := &tls.Config{RootCAs: roots}
					if tt.wantLabels.PQ == "true" {
						tlsCfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
					}
					c.TLSConfig = tlsCfg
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
				closeClient = func() { c.Close() }
			}

			gotAccepts := s.tlsAccepts.Get(tt.wantLabels)
			if gotAccepts == nil || gotAccepts.(*expvar.Int).Value() != 1 {
				t.Fatalf("tlsAccepts[%+v] = %v; want 1", tt.wantLabels, gotAccepts)
			}
			gotCur := s.curTLSConns.Get(tt.wantLabels)
			if gotCur == nil || gotCur.(*expvar.Int).Value() != 1 {
				t.Fatalf("curTLSConns[%+v] = %v; want 1", tt.wantLabels, gotCur)
			}

			var prom bytes.Buffer
			varz.WritePrometheusExpvar(&prom, expvar.KeyValue{Key: "derp", Value: s.ExpVar(false)})
			wantAcceptLine := `derp_tls_accepts{transport="` + tt.wantLabels.Transport + `",pq="` + tt.wantLabels.PQ + `",group="` + tt.wantLabels.Group + `"} 1`
			wantCurLine := `derp_current_tls_connections{transport="` + tt.wantLabels.Transport + `",pq="` + tt.wantLabels.PQ + `",group="` + tt.wantLabels.Group + `"} 1`
			if !strings.Contains(prom.String(), wantAcceptLine) {
				t.Errorf("prometheus output missing %q:\n%s", wantAcceptLine, prom.String())
			}
			if !strings.Contains(prom.String(), wantCurLine) {
				t.Errorf("prometheus output missing %q:\n%s", wantCurLine, prom.String())
			}

			closeClient()
			if err := tstest.WaitFor(5*time.Second, func() error {
				if v := s.curTLSConns.Get(tt.wantLabels).(*expvar.Int).Value(); v != 0 {
					return io.ErrShortBuffer
				}
				return nil
			}); err != nil {
				t.Errorf("curTLSConns[%+v] = %v after close; want 0", tt.wantLabels, s.curTLSConns.Get(tt.wantLabels))
			}
		})
	}
}
