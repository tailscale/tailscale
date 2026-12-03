// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
)

func TestHostNetworkServeSelf(t *testing.T) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" {
		t.Skip("requires isolated host test wrapper")
	}
	binary := os.Getenv("HOST_TEST_DAEMON")
	if binary == "" {
		t.Skip("requires a daemon binary with Serve and ACME")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	homeURL, home := startControl(t)
	home.MagicDNSDomain = "home.ts.net"
	home.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true})
	workURL, _ := startControl(t)
	homePeer, _, _ := startServer(t, ctx, homeURL, "peer")
	workPeer, _, _ := startServer(t, ctx, workURL, "peer")
	primary, homeID, workID, _, workKey, state := savedNetworkFixture(t, ctx, homeURL, workURL)
	v4, v6 := primary.TailscaleIPs()
	status := primary.lb.StatusWithoutPeers()
	host := strings.TrimSuffix(status.Self.DNSName, ".")
	if err := primary.Close(); err != nil {
		t.Fatal(err)
	}

	// Use a cached cert from a fixture CA. No ACME or external DNS is needed.
	issuer := newCertIssuer()
	pair, err := issuer.getCert(host)
	if err != nil {
		t.Fatal(err)
	}
	certs := filepath.Join(primary.Dir, "certs")
	if err := os.Mkdir(certs, 0700); err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(certs, "ca.pem")
	for path, data := range map[string][]byte{
		caFile:                            pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.root.Raw}),
		filepath.Join(certs, host+".crt"): pair.CertPEM,
		filepath.Join(certs, host+".key"): pair.KeyPEM,
	} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.URL.Path)
	}))
	defer backend.Close()

	// Start with saved Serve settings, as in an in-place daemon upgrade.
	conf := new(ipn.ServeConfig)
	conf.SetWebHandler(&ipn.HTTPHandler{Proxy: backend.URL}, host, 443, "/", true, "")
	conf.SetWebHandler(&ipn.HTTPHandler{Proxy: backend.URL + "/sessions"}, host, 443, "/sessions", true, "")
	configJSON, err := json.Marshal(conf)
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.Store.WriteState(ipn.ServeConfigKey(homeID), configJSON); err != nil {
		t.Fatal(err)
	}

	socket := filepath.Join(t.TempDir(), "daemon.sock")
	cmd := exec.CommandContext(ctx, binary, "--experimental-multi-profile", "--encrypt-state=false",
		"--state="+state, "--statedir="+primary.Dir, "--socket="+socket, "--tun=tsserve0",
		"--port=0", "--no-logs-no-support")
	cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+caFile, "TS_CERT_SHARE_MODE=ro")
	log := filepath.Join(t.TempDir(), "daemon.log")
	out, err := os.Create(log)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	cmd.Stdout, cmd.Stderr = out, out
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Signal(os.Interrupt)
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
		if t.Failed() {
			if b, err := os.ReadFile(log); err == nil {
				t.Log(string(b))
			}
		}
	}()

	lc := &local.Client{Socket: socket, UseSocketOnly: true}
	if err := tstest.WaitFor(10*time.Second, func() error {
		st, err := lc.StatusWithoutPeers(ctx)
		if err != nil {
			return err
		}
		if st.BackendState != ipn.Running.String() {
			return fmt.Errorf("backend state is %s", st.BackendState)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cli := exec.CommandContext(ctx, os.Getenv("HOST_TEST_CLI"), "--socket="+socket, "network", "connect", string(workID))
	if b, err := cli.CombinedOutput(); err != nil {
		t.Fatalf("attach work: %v: %s", err, b)
	}
	// The secondary uses the same node addresses in this fixture. A peer
	// dialing those addresses on work must not reach home's Serve listener.
	for _, ip := range []netip.Addr{v4, v6} {
		if err := tstest.WaitFor(5*time.Second, func() error {
			peer, ok := workPeer.lb.PeerForIP(ip)
			if !ok || peer.Node.Key() != workKey {
				return fmt.Errorf("work client does not own overlapping address %v", ip)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	dial := func(peer *Server, ip netip.Addr, path string) error {
		dialContext := (&net.Dialer{}).DialContext
		if peer != nil {
			dialContext = peer.Dial
		}
		tr := &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialContext(ctx, network, netip.AddrPortFrom(ip, 443).String())
			},
			TLSClientConfig: &tls.Config{RootCAs: issuer.Pool()},
		}
		defer tr.CloseIdleConnections()
		c := &http.Client{Transport: tr, Timeout: 2 * time.Second}
		resp, err := c.Get("https://" + host + path)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK || string(body) != path {
			return fmt.Errorf("got %s %q, want 200 %q", resp.Status, body, path)
		}
		return nil
	}
	// Check the encrypted peer path first to distinguish a missing local
	// listener from a proxy, certificate, or Serve configuration failure.
	for _, ip := range []netip.Addr{v4, v6} {
		if err := tstest.WaitFor(5*time.Second, func() error {
			return dial(homePeer, ip, "/sessions/")
		}); err != nil {
			t.Fatalf("peer Serve on %v: %v", ip, err)
		}
	}
	for _, ip := range []netip.Addr{v4, v6} {
		dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		conn, err := workPeer.Dial(dialCtx, "tcp", netip.AddrPortFrom(ip, 443).String())
		cancel()
		if conn != nil {
			conn.Close()
		}
		// gVisor's gonet dial reports rejection as a net.OpError with a
		// string error, rather than syscall.ECONNREFUSED.
		var opErr *net.OpError
		if !errors.As(err, &opErr) || opErr.Err.Error() != "connection was refused" {
			t.Errorf("secondary peer dialing %v: got %v, want connection refused", ip, err)
		}
		for _, path := range []string{"/", "/sessions/"} {
			if err := tstest.WaitFor(5*time.Second, func() error {
				return dial(nil, ip, path)
			}); err != nil {
				t.Errorf("self Serve on %v%s: %v", ip, path, err)
			}
		}
	}
}
