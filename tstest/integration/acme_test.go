// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package integration

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tstest"
	"tailscale.com/tstest/acmetest"
	"tailscale.com/tstest/integration/testcontrol"
)

// TestACMEDirectoryFromNodeAttr checks over the real control protocol that
// `tailscale cert` gets certs from the CA control names, follows changes
// to it, contacts no CA when the attribute is bad, and serves a cached
// cert from a CA without ARI.
func TestACMEDirectoryFromNodeAttr(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("trusting the test CAs via SSL_CERT_FILE is only verified on Linux")
	}
	const domain = "node.acme.test"

	// Each lookup consumes the records, so every validation needs a fresh
	// /machine/set-dns.
	var (
		mu  sync.Mutex
		txt = map[string][]string{}
	)
	lookupTXT := func(name string) []string {
		mu.Lock()
		defer mu.Unlock()
		v := txt[name]
		delete(txt, name)
		return v
	}
	cas := map[string]*acmetest.Server{"a": acmetest.StartTLS(t), "b": acmetest.StartTLS(t)}
	for _, ca := range cas {
		ca.LookupTXT = lookupTXT
	}

	env := NewTestEnv(t, ConfigureControl(func(s *testcontrol.Server) {
		s.DNSConfig = &tailcfg.DNSConfig{CertDomains: []string{domain}}
		s.OnSetDNS = func(req *tailcfg.SetDNSRequest) error {
			mu.Lock()
			defer mu.Unlock()
			txt[req.Name] = append(txt[req.Name], req.Value)
			return nil
		}
	}))

	// Set after NewTestEnv so the harness's own builds keep the host's roots.
	roots := filepath.Join(t.TempDir(), "roots.pem")
	if err := os.WriteFile(roots, append(cas["a"].RootPEM(), cas["b"].RootPEM()...), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", roots)
	t.Setenv("TS_DEBUG_ACME_DIRECTORY_URL", "")

	n := NewTestNode(t, env)
	n.StartDaemon()
	n.AwaitListening()
	n.MustUp()
	n.AwaitRunning()
	nodeKey := n.MustStatus().Self.PublicKey

	orders := func() map[string]int {
		m := map[string]int{}
		for name, ca := range cas {
			m[name] = ca.Requests("/new-order")
		}
		return m
	}

	steps := []struct {
		name      string
		dirURL    string
		fresh     bool   // force issuance despite a cached cert
		wantOrder string // CA expected to get one new order, or "" for none
		wantCA    string // CA that must have issued the returned cert
		wantErr   string // substring of the cert error
	}{
		{name: "a", dirURL: cas["a"].DirectoryURL(), fresh: true, wantOrder: "a", wantCA: "a"},
		{name: "changed_to_b", dirURL: cas["b"].DirectoryURL(), fresh: true, wantOrder: "b", wantCA: "b"},
		{name: "invalid", dirURL: "http" + strings.TrimPrefix(cas["a"].DirectoryURL(), "https"), fresh: true, wantErr: string(nodecap.ACMEDirectoryURL)},
		{name: "cached", dirURL: cas["b"].DirectoryURL(), wantCA: "b"},
	}
	// Steps depend on their predecessors, so they run as one scenario.
	for _, s := range steps {
		vals := []tailcfg.RawMessage{tailcfg.RawMessage(`"` + s.dirURL + `"`)}
		env.Control.SetNodeCapMap(nodeKey, tailcfg.NodeCapMap{nodecap.ACMEDirectoryURL: vals})
		if err := tstest.WaitFor(20*time.Second, func() error {
			if got := n.MustStatus().Self.CapMap[nodecap.ACMEDirectoryURL]; !slices.Equal(got, vals) {
				return fmt.Errorf("self %s = %q, want %q", nodecap.ACMEDirectoryURL, got, vals)
			}
			return nil
		}); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}

		before := orders()
		args := []string{"cert", "--cert-file=-", "--key-file=" + filepath.Join(t.TempDir(), "key.pem")}
		if s.fresh {
			// Beyond acmetest's 24h lifetime, so a cached cert won't do.
			args = append(args, "--min-validity=48h")
		}
		cmd := n.TailscaleForOutput(append(args, domain)...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()

		for name, got := range orders() {
			want := before[name]
			if name == s.wantOrder {
				want++
			}
			if got != want {
				t.Errorf("%s: CA %s got %d new orders, want %d", s.name, name, got-before[name], want-before[name])
			}
		}
		if s.wantErr != "" {
			if err == nil || !strings.Contains(stderr.String(), s.wantErr) {
				t.Fatalf("%s: tailscale cert = %v, %s; want error containing %q", s.name, err, stderr.Bytes(), s.wantErr)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: tailscale cert: %v: %s", s.name, err, stderr.Bytes())
		}
		block, _ := pem.Decode(out)
		if block == nil {
			t.Fatalf("%s: no certificate in tailscale cert output: %q", s.name, out)
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(cas[s.wantCA].Root())
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: domain}); err != nil {
			t.Errorf("%s: cert not issued by CA %s: %v", s.name, s.wantCA, err)
		}
	}
}
