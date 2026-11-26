// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tlsdial

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"tailscale.com/health"
	"tailscale.com/net/bakedroots"
	"tailscale.com/util/eventbus/eventbustest"
)

func TestFallbackRootWorks(t *testing.T) {
	defer bakedroots.ResetForTest(t, nil)

	const debug = false
	if runtime.GOOS != "linux" {
		t.Skip("test assumes Linux")
	}
	d := t.TempDir()
	crtFile := filepath.Join(d, "tlsdial.test.crt")
	keyFile := filepath.Join(d, "tlsdial.test.key")
	caFile := filepath.Join(d, "rootCA.pem")
	cmd := exec.Command("go",
		"run", "filippo.io/mkcert",
		"--cert-file="+crtFile,
		"--key-file="+keyFile,
		"tlsdial.test")
	cmd.Env = append(os.Environ(), "CAROOT="+d)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("mkcert: %v, %s", err, out)
	}
	if debug {
		t.Logf("Ran: %s", out)
		dents, err := os.ReadDir(d)
		if err != nil {
			t.Fatal(err)
		}
		for _, de := range dents {
			t.Logf(" - %v", de)
		}
	}

	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	bakedroots.ResetForTest(t, caPEM)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if debug {
		t.Logf("listener running at %v", ln.Addr())
	}
	done := make(chan struct{})
	defer close(done)

	errc := make(chan error, 1)
	go func() {
		err := http.ServeTLS(ln, http.HandlerFunc(sayHi), crtFile, keyFile)
		select {
		case <-done:
			return
		default:
			t.Logf("ServeTLS: %v", err)
			errc <- err
		}
	}()

	tr := &http.Transport{
		Dial: func(network, addr string) (net.Conn, error) {
			return net.Dial("tcp", ln.Addr().String())
		},
		DisableKeepAlives: true, // for test cleanup ease
	}
	ht := health.NewTracker(eventbustest.NewBus(t))
	tr.TLSClientConfig = Config(ht, tr.TLSClientConfig)
	c := &http.Client{Transport: tr}

	ctr0 := atomic.LoadInt32(&counterFallbackOK)

	res, err := c.Get("https://tlsdial.test/")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatal(res.Status)
	}

	ctrDelta := atomic.LoadInt32(&counterFallbackOK) - ctr0
	if ctrDelta != 1 {
		t.Errorf("fallback root success count = %d; want 1", ctrDelta)
	}
}

func sayHi(w http.ResponseWriter, r *http.Request) {
	io.WriteString(w, "hi")
}

// TestIPServerName tests that a ServerName that's an IP address literal
// is verified against the cert's IP SANs, even though crypto/tls sends
// no SNI for it and so leaves ConnectionState.ServerName empty.
func TestIPServerName(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(sayHi)) // cert for 127.0.0.1, ::1, example.com
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())

	// The wrong-IP cases only check for "certificate" in the error, as
	// the error text varies by platform: tlsdial returns the system
	// verifier's error, which on macOS and Windows is about the test
	// CA being unknown rather than about the name mismatch.
	for _, tt := range []struct {
		serverName string
		wantErr    string // or empty for success
	}{
		{"127.0.0.1", ""},
		{"::1", ""},
		{"example.com", ""},
		{"127.0.0.2", "certificate"},
		{"::2", "certificate"},
		{"", "no server name"},
	} {
		conf := Config(nil, &tls.Config{RootCAs: roots})
		conf.ServerName = tt.serverName
		err := handshake(t, srv, conf)
		if tt.wantErr == "" {
			if err != nil {
				t.Errorf("ServerName %q: %v", tt.serverName, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
			t.Errorf("ServerName %q: got error %v; want error containing %q", tt.serverName, err, tt.wantErr)
		}
	}

	// net/http clones the tls.Config before setting ServerName, so
	// tlsdial can't learn which IP was dialed and must fail.
	tr := &http.Transport{
		TLSClientConfig:   Config(nil, &tls.Config{RootCAs: roots}),
		DisableKeepAlives: true,
	}
	res, err := (&http.Client{Transport: tr}).Get(srv.URL)
	if err == nil {
		res.Body.Close()
		t.Fatal("net/http GET by IP succeeded; want error")
	}
	if !strings.Contains(err.Error(), "no server name") {
		t.Fatalf("net/http GET by IP: got %v; want no server name error", err)
	}
}

// TestSetConfigExpectedCertExtraRoots tests that SetConfigExpectedCert
// uses the extra roots passed to [Config].
func TestSetConfigExpectedCertExtraRoots(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(sayHi)) // cert for 127.0.0.1, ::1, example.com
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())

	for _, tt := range []struct {
		certName string
		wantErr  bool
	}{
		{"example.com", false},
		{"127.0.0.1", false},
		{"example.org", true},
		{"127.0.0.2", true},
	} {
		conf := Config(nil, &tls.Config{RootCAs: roots})
		conf.ServerName = "front.example"
		SetConfigExpectedCert(conf, tt.certName)
		if err := handshake(t, srv, conf); (err != nil) != tt.wantErr {
			t.Errorf("certName %q: err = %v; want error = %v", tt.certName, err, tt.wantErr)
		}
	}
}

// handshake does a TLS handshake with srv using conf.
func handshake(t *testing.T, srv *httptest.Server, conf *tls.Config) error {
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return tls.Client(c, conf).Handshake()
}
