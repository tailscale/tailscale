// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ts2021

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
	"tailscale.com/types/key"
)

// TestIdleConnTimeout checks that the connection is closed once it has no
// request, but not before, and that the next request dials again.
func TestIdleConnTimeout(t *testing.T) {
	t.Parallel()
	serverPrivate := key.NewMachine()
	release := make(chan struct{})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: &Upgrader{
		h2srv:        &http2.Server{},
		logf:         t.Logf,
		noiseKeyPriv: serverPrivate,
		httpBaseConfig: &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.(http.Flusher).Flush()
				switch r.URL.Path {
				case "/stream": // like the long poll
					<-r.Context().Done()
				case "/slow": // like an audit log request on a bad network
					<-release
				}
				io.WriteString(w, "ok")
			}),
		},
	}}
	go hs.Serve(ln)
	defer hs.Close()

	var dials atomic.Int32
	dialer := tsdial.NewDialer(netmon.NewStatic())
	dialer.SetSystemDialerForTest(func(ctx context.Context, network, _ string) (net.Conn, error) {
		dials.Add(1)
		var d net.Dialer
		return d.DialContext(ctx, network, ln.Addr().String())
	})
	nc, err := NewClient(ClientOpts{
		PrivKey:      key.NewMachine(),
		ServerPubKey: serverPrivate.Public(),
		ServerURL:    "http://" + ln.Addr().String(),
		Dialer:       dialer,
		Logf:         t.Logf,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()

	conns := func() int {
		nc.mu.Lock()
		defer nc.mu.Unlock()
		return len(nc.connPool)
	}
	wantConns := func(when string, wantOpen, wantDials int) {
		t.Helper()
		if got := conns(); got != wantOpen {
			t.Errorf("%s: %d open connections, want %d", when, got, wantOpen)
		}
		if got := int(dials.Load()); got != wantDials {
			t.Errorf("%s: %d dials, want %d", when, got, wantDials)
		}
	}
	get := func(ctx context.Context, path string) io.ReadCloser {
		t.Helper()
		res, err := nc.DoWithBody(ctx, "POST", path, key.NodePublic{}, nil)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return res.Body
	}
	finish := func(body io.ReadCloser) {
		t.Helper()
		defer body.Close()
		if got, err := io.ReadAll(body); err != nil || string(got) != "ok" {
			t.Fatalf("got body %q, %v", got, err)
		}
	}
	const quiet = idleConnTimeout + time.Second

	// Running: the long poll keeps the connection, and updates share it.
	pollCtx, cancelPoll := context.WithCancel(t.Context())
	defer cancelPoll()
	poll := get(pollCtx, "/stream")
	defer poll.Close()
	time.Sleep(quiet)
	finish(get(t.Context(), "/update"))
	wantConns("update during the long poll", 1, 1)

	// Pause: a request in flight keeps the connection although it is quiet.
	slow := get(t.Context(), "/slow")
	cancelPoll()
	time.Sleep(quiet)
	wantConns("paused, with a request in flight", 1, 1)
	close(release)
	finish(slow)
	time.Sleep(quiet)
	wantConns("paused, after the request", 0, 1)

	// A request during the pause (logout) dials, and that connection goes too.
	finish(get(t.Context(), "/logout"))
	wantConns("paused, directly after a new request", 1, 2)
	time.Sleep(quiet)
	wantConns("paused, later", 0, 2)

	// Resume: one new connection for everything.
	poll2 := get(t.Context(), "/stream")
	defer poll2.Close()
	time.Sleep(quiet)
	finish(get(t.Context(), "/update"))
	wantConns("resumed", 1, 3)
}
