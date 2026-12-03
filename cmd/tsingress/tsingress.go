// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Command tsingress is a minimal, self-hosted ingress for Tailscale Funnel
// services. It listens on a public TCP port, reads the TLS SNI from each
// incoming connection without terminating TLS, maps the SNI to a Tailscale
// node that hosts the corresponding service, and relays the raw connection to
// that node over the tailnet using the node's ingress PeerAPI — the same
// handshake Tailscale's own Funnel relays use.
//
// Because TLS is not terminated here, tsingress never sees the plaintext: the
// serving node terminates TLS and (optionally) authenticates the end user. This
// makes tsingress a drop-in way to exercise and self-host the "OAuth at the
// serving node" (svc-auth) flow without using Tailscale's hosted Funnel.
//
// tsingress joins the tailnet as its own node (via tsnet). For the relay to be
// accepted by the serving node, the tsingress node must be granted the ingress
// capability toward the serving node in the tailnet policy file, for example:
//
//	"grants": [{
//	  "src": ["tag:tsingress"],
//	  "dst": ["tag:connector"],
//	  "app": {"tailscale.com/cap/ingress": [{}]}
//	}]
//
// (or, for a same-user quick test, run the serving tailscaled with
// TS_ALLOW_SELF_INGRESS=1). The serving node must also have the service
// configured with Funnel allowed for the target SNI:port, e.g.
//
//	tailscale serve --service=svc:myapp --https=443 --auth http://127.0.0.1:8080
//	tailscale funnel --service=svc:myapp 443 on
//
// Usage:
//
//	tsingress \
//	  --hostname=tsingress \
//	  --listen=:443 \
//	  --route=myapp.example.ts.net=connector
//
// Each --route maps an incoming SNI to the hostname (or Tailscale IP) of the
// serving node to relay to. The SNI is also sent to the serving node as the
// Funnel target, so it must match a Funnel-allowed host:port in that node's
// serve config.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
)

var (
	hostname  = flag.String("hostname", "tsingress", "hostname to use on the tailnet")
	listen    = flag.String("listen", ":443", "public TCP address to listen on")
	stateDir  = flag.String("state-dir", "", "tsnet state directory (default: OS-specific per-hostname dir)")
	controlURL = flag.String("control-url", "", "optional control server URL (for dev control)")
	authKey   = flag.String("authkey", "", "optional auth key to register the node (or set TS_AUTHKEY)")
	verbose   = flag.Bool("verbose", false, "verbose logging")
	routes    routeMap
)

func main() {
	flag.Var(&routes, "route", "SNI=nodeHostname mapping (repeatable), e.g. myapp.example.ts.net=connector")
	flag.Parse()
	if len(routes) == 0 {
		log.Fatal("at least one --route is required")
	}

	ts := &tsnet.Server{
		Hostname:   *hostname,
		Dir:        *stateDir,
		ControlURL: *controlURL,
		AuthKey:    cmp(*authKey, os.Getenv("TS_AUTHKEY")),
	}
	if *verbose {
		ts.Logf = log.Printf
	}
	defer ts.Close()

	ctx := context.Background()
	if _, err := ts.Up(ctx); err != nil {
		log.Fatalf("tsnet up: %v", err)
	}
	lc, err := ts.LocalClient()
	if err != nil {
		log.Fatalf("local client: %v", err)
	}

	srv := &server{ts: ts, lc: lc}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("listen %s: %v", *listen, err)
	}
	log.Printf("tsingress listening on %s; routes: %s", *listen, routes.String())

	for {
		c, err := ln.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go srv.handle(c)
	}
}

// localClient is the subset of the Tailscale LocalClient tsingress uses.
type localClient interface {
	Status(ctx context.Context) (*ipnstate.Status, error)
}

type server struct {
	ts *tsnet.Server
	lc localClient
}

func (s *server) handle(c net.Conn) {
	defer c.Close()

	// Peek the TLS ClientHello to read the SNI without consuming it: we must
	// forward the original bytes (including the ClientHello) unmodified to the
	// serving node, which terminates TLS. The buffer must be large enough to hold
	// a full TLS record (up to 16 KiB) so Peek of the whole ClientHello succeeds.
	br := bufio.NewReaderSize(c, 1<<14+16)
	sni, err := readSNI(br)
	if err != nil {
		if *verbose {
			log.Printf("read SNI from %v: %v", c.RemoteAddr(), err)
		}
		return
	}

	node, ok := routes.lookup(sni)
	if !ok {
		log.Printf("no route for SNI %q from %v", sni, c.RemoteAddr())
		return
	}

	backend, err := s.relayConn(context.Background(), node, sni, c.RemoteAddr())
	if err != nil {
		log.Printf("relay to %q (sni %q): %v", node, sni, err)
		return
	}
	defer backend.Close()

	if *verbose {
		log.Printf("relaying %v -> node %q (sni %q)", c.RemoteAddr(), node, sni)
	}

	// Splice: the peeked ClientHello bytes are buffered in br, so copy from br
	// (not c) client->backend; backend->client copies from the raw conn.
	proxy(backend, br, c)
}

// relayConn opens a connection to the serving node's service by performing the
// ingress PeerAPI upgrade, returning the relayed connection. srcAddr is the
// public client's address, reported to the serving node.
func (s *server) relayConn(ctx context.Context, node, sni string, srcAddr net.Addr) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	peerAPI, err := s.peerAPIURLForNode(ctx, node)
	if err != nil {
		return nil, err
	}

	// Dial the serving node's PeerAPI over the tailnet.
	host := strings.TrimPrefix(peerAPI, "http://")
	conn, err := s.ts.Dial(ctx, "tcp", host)
	if err != nil {
		return nil, fmt.Errorf("dial peerapi %s: %w", host, err)
	}

	// Report a src address to the serving node. It is informational (used for
	// logging and as the funnel source); it must be a valid ip:port.
	src := srcAddr.String()
	if _, _, err := net.SplitHostPort(src); err != nil {
		src = "0.0.0.0:0"
	}

	// Perform the ingress upgrade: POST /v0/ingress with the target and src,
	// expecting a 101 Switching Protocols, after which the connection carries
	// the raw TLS stream to/from the service.
	req, err := http.NewRequestWithContext(ctx, "POST", peerAPI+"/v0/ingress", nil)
	if err != nil {
		conn.Close()
		return nil, err
	}
	req.Header.Set("Tailscale-Ingress-Src", src)
	req.Header.Set("Tailscale-Ingress-Target", fmt.Sprintf("%s:443", sni))
	req.Header.Set("Connection", "upgrade")
	req.Header.Set("Upgrade", "ts-ingress")

	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, fmt.Errorf("write ingress request: %w", err)
	}

	// Read the status line + headers up to the blank line, then splice raw bytes.
	//
	// We must NOT use http.ReadResponse here: on a 101 it treats the response as
	// informational and keeps reading for a "final" response that never comes
	// (the connector switches to raw TLS immediately after the blank line),
	// which would hang and/or consume the TLS ServerHello as a body. Instead we
	// read exactly the status line and headers via a bufio.Reader; any TLS bytes
	// the connector already sent remain buffered in it and are preserved by
	// bufferedConn.
	cbr := bufio.NewReader(conn)
	statusLine, err := cbr.ReadString('\n')
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("read ingress status line: %w", err)
	}
	statusLine = strings.TrimRight(statusLine, "\r\n")
	// Expect "HTTP/1.1 101 Switching Protocols".
	if !strings.Contains(statusLine, " 101 ") {
		// Drain a little of the error body for context.
		var body strings.Builder
		for i := 0; i < 20; i++ {
			line, err := cbr.ReadString('\n')
			body.WriteString(line)
			if err != nil || line == "\r\n" || line == "\n" {
				break
			}
		}
		conn.Close()
		return nil, fmt.Errorf("ingress upgrade failed: %s: %s", statusLine, strings.TrimSpace(body.String()))
	}
	// Consume headers until the blank line terminating the response head.
	for {
		line, err := cbr.ReadString('\n')
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("read ingress headers: %w", err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}

	// cbr may hold TLS bytes read past the blank line; wrap so they aren't lost.
	return &bufferedConn{Conn: conn, r: cbr}, nil
}

// peerAPIURLForNode returns the PeerAPI base URL ("http://ip:port") for the
// tailnet node identified by nodeName (matched against DNSName or HostName).
func (s *server) peerAPIURLForNode(ctx context.Context, nodeName string) (string, error) {
	st, err := s.lc.Status(ctx)
	if err != nil {
		return "", fmt.Errorf("status: %w", err)
	}
	want := strings.ToLower(strings.TrimSuffix(nodeName, "."))
	for _, p := range st.Peer {
		dns := strings.ToLower(strings.TrimSuffix(p.DNSName, "."))
		host := strings.ToLower(p.HostName)
		if dns == want || host == want || strings.HasPrefix(dns, want+".") {
			if len(p.PeerAPIURL) == 0 {
				return "", fmt.Errorf("node %q has no PeerAPI URL (is it online?)", nodeName)
			}
			return p.PeerAPIURL[0], nil
		}
	}
	return "", fmt.Errorf("no tailnet node matching %q", nodeName)
}

// proxy copies bidirectionally between the backend and the client. clientRead
// is the (possibly buffered) client reader; clientWrite is the raw client conn.
func proxy(backend net.Conn, clientRead io.Reader, clientWrite net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		n, err := io.Copy(backend, clientRead)
		log.Printf("proxy: client->backend done: %d bytes, err=%v", n, err)
		if cw, ok := backend.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		n, err := io.Copy(clientWrite, backend)
		log.Printf("proxy: backend->client done: %d bytes, err=%v", n, err)
		if cw, ok := clientWrite.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
	}()
	wg.Wait()
}

func cmp(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
