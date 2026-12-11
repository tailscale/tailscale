// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build (linux || darwin) && ts_debug_websockets

package derphttp_test

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"testing"
	"time"

	"tailscale.com/derp/derphttp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/envknob"
	"tailscale.com/net/netmon"
	"tailscale.com/types/key"
)

// TestWebsocketClientIsConnected checks that LocalAddr has no error after a
// WebSocket connect.
func TestWebsocketClientIsConnected(t *testing.T) {
	envknob.SetenvForTest(t, "TS_DEBUG_DERP_WS_CLIENT", "1")

	s := derpserver.New(key.NewNode(), t.Logf)
	defer s.Close()

	httpsrv := &http.Server{
		TLSNextProto: make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
		Handler:      derpserver.AddWebSocketSupport(s, derpserver.Handler(s)),
	}
	ln, err := net.Listen("tcp4", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	go httpsrv.Serve(ln)
	defer httpsrv.Close()

	c, err := derphttp.NewClient(key.NewNode(), "http://"+ln.Addr().String()+"/derp", t.Logf, netmon.NewStatic())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}

	la, err := c.LocalAddr()
	if err != nil {
		t.Fatalf("LocalAddr after a WebSocket connect: %v", err)
	}
	if la.IsValid() {
		t.Errorf("LocalAddr = %v; want an invalid address for a WebSocket conn", la)
	}
}
