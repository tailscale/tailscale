// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Command funnelauthtest is a self-contained test harness for the "OAuth at the
// serving node" (svc-auth) Funnel authentication feature. It uses tsnet to join
// a tailnet as a tagged node, advertise a single Tailscale Service, and serve a
// tiny backend behind the svc-auth middleware — all in one process, with no
// separate tailscaled.
//
// It drives the exact same serve path tailscaled uses: it pushes an
// [ipn.ServeConfig] (via the local API) whose service web handler has
// HTTPHandler.SvcAuth set and whose AllowFunnel permits the service's funnel
// hostname. Funnel connections (e.g. relayed by cmd/tsingress) therefore pass
// through the svc-auth middleware, which redirects unauthenticated browsers to
// control for OIDC login and verifies the resulting session token.
//
// Example:
//
//	TS_AUTHKEY=<tagged-authkey> funnelauthtest \
//	  --hostname=funnelauthtest \
//	  --control-url=http://host.docker.internal:31544 \
//	  --service=svc:myapp \
//	  --port=443
//
// The node must be tagged (service hosts must be tagged) and the tag must be
// allowed to host the service by the tailnet policy / auto-approvers. See
// cmd/tsingress/README.md for the full end-to-end runbook.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"

	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

var (
	hostname   = flag.String("hostname", "funnelauthtest", "hostname to use on the tailnet")
	controlURL = flag.String("control-url", "", "control server URL (for dev control)")
	authKey    = flag.String("authkey", "", "auth key to register the node (or set TS_AUTHKEY); must grant a tag")
	stateDir   = flag.String("state-dir", "", "tsnet state directory")
	service    = flag.String("service", "svc:funnelauthtest", "Tailscale Service name to advertise (svc:...)")
	port       = flag.Int("port", 443, "service HTTPS port to serve on")
	sessionTTL = flag.Duration("session-ttl", 0, "svc-auth session lifetime hint (0 = control default)")
	verbose    = flag.Bool("verbose", false, "verbose logging")
)

func main() {
	flag.Parse()

	svcName := tailcfg.ServiceName(*service)
	if err := svcName.Validate(); err != nil {
		log.Fatalf("invalid --service %q: %v", *service, err)
	}

	// The backend we protect: a tiny HTTP server on a local loopback port. Its
	// greeting echoes the Tailscale identity headers the middleware/proxy adds,
	// so a successful auth is visible in the browser.
	backend := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "funnelauthtest backend OK\n\n")
		fmt.Fprintf(w, "method: %s\npath: %s\n", r.Method, r.URL.Path)
		if u := r.Header.Get("Tailscale-User-Login"); u != "" {
			fmt.Fprintf(w, "Tailscale-User-Login: %s\n", u)
		}
	})}
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatalf("backend listen: %v", err)
	}
	go backend.Serve(backendLn)
	backendAddr := backendLn.Addr().String()
	log.Printf("backend serving on http://%s", backendAddr)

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
	st, err := ts.Up(ctx)
	if err != nil {
		log.Fatalf("tsnet up: %v", err)
	}
	if st.Self == nil || st.Self.Tags == nil || st.Self.Tags.Len() == 0 {
		log.Fatalf("this node is untagged; svc-auth service hosts must be tagged (use a tagged auth key)")
	}
	mds := st.CurrentTailnet.MagicDNSSuffix
	fqdn := svcName.WithoutPrefix() + "." + mds
	log.Printf("node %q up; advertising %s at https://%s:%d", *hostname, svcName, fqdn, *port)

	lc, err := ts.LocalClient()
	if err != nil {
		log.Fatalf("local client: %v", err)
	}

	// Advertise this node as a host for the service so control can approve it.
	if _, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{
		Prefs:                ipn.Prefs{AdvertiseServices: []string{svcName.String()}},
		AdvertiseServicesSet: true,
	}); err != nil {
		log.Fatalf("advertise service: %v", err)
	}

	// Build and push the serve config: an HTTPS service web handler proxying to
	// our backend, protected by svc-auth, with Funnel allowed for the service's
	// funnel hostname. This is the same shape tailscaled's serve/funnel CLI
	// produces; pushing it via the local API exercises the real serve path and
	// the svc-auth middleware.
	p16 := uint16(*port)
	h := &ipn.HTTPHandler{
		Proxy:   "http://" + backendAddr,
		SvcAuth: &ipn.HTTPSvcAuth{SessionLifetime: *sessionTTL},
	}
	sc := new(ipn.ServeConfig)
	sc.SetWebHandler(h, svcName.String(), p16, "/", true /*useTLS*/, mds)
	sc.SetFunnel(fqdn, p16, true)

	// Use the current ETag to avoid clobbering concurrent updates.
	if cur, err := lc.GetServeConfig(ctx); err == nil && cur != nil {
		sc.ETag = cur.ETag
	}
	if err := lc.SetServeConfig(ctx, sc); err != nil {
		log.Fatalf("set serve config: %v", err)
	}
	log.Printf("serve config installed; svc-auth is ON for %s", fqdn)

	log.Printf("ready. relay Funnel traffic for %q here (e.g. cmd/tsingress --route=%s:%d=%s)",
		fqdn, fqdn, p16, *hostname)

	// Block forever; serve runs inside tailscaled's embedded backend.
	select {}
}

func cmp(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
