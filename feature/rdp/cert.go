// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package rdp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/types/logger"
	"tailscale.com/util/mak"
)

// certManager provides TLS certificates for incoming RDP connections.
// It prefers a Tailscale ACME certificate from LocalBackend when HTTPS
// certificates are enabled on the tailnet, and falls back to a persisted
// self-signed certificate when ACME is unavailable or still issuing.
type certManager struct {
	logf    logger.Logf
	varRoot string
	wg      *sync.WaitGroup

	mu       sync.Mutex
	fallback *tls.Certificate
	cache    map[string]*tls.Certificate
	fetching map[string]chan struct{}
	fetchErr map[string]error
	lastErr  string
}

func newCertManager(logf logger.Logf, varRoot string, wg *sync.WaitGroup) *certManager {
	return &certManager{
		logf:    logf,
		varRoot: varRoot,
		wg:      wg,
	}
}

func (m *certManager) getCertificate(b *ipnlocal.LocalBackend, hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if cert, err := m.nodeCert(ctx, b, hi.ServerName); err == nil {
		return cert, nil
	} else {
		m.logErrOnce(fmt.Sprintf("using self-signed certificate: %v", err))
	}
	return m.fallbackCert()
}

func (m *certManager) logErrOnce(msg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if msg != m.lastErr {
		m.lastErr = msg
		m.logf("%s", msg)
	}
}

func (m *certManager) nodeCert(ctx context.Context, b *ipnlocal.LocalBackend, serverName string) (*tls.Certificate, error) {
	st := b.StatusWithoutPeers()
	if st == nil || len(st.CertDomains) == 0 {
		return nil, errors.New("HTTPS certificates are not enabled for this tailnet")
	}
	domain := st.CertDomains[0]
	lowerSNI := strings.ToLower(serverName)
	if lowerSNI != "" && slices.Contains(st.CertDomains, lowerSNI) {
		domain = lowerSNI
	}

	m.mu.Lock()
	cert := m.cache[domain]
	if cert != nil && cert.Leaf != nil && time.Until(cert.Leaf.NotAfter) > 14*24*time.Hour {
		m.mu.Unlock()
		return cert, nil
	}
	done, ok := m.fetching[domain]
	if !ok {
		done = make(chan struct{})
		mak.Set(&m.fetching, domain, done)
		m.wg.Go(func() {
			m.fetch(b, domain, done)
		})
	}
	m.mu.Unlock()

	select {
	case <-done:
	case <-ctx.Done():
		if cert != nil {
			return cert, nil
		}
		return nil, fmt.Errorf("certificate for %s not ready yet (fetching in background)", domain)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if c := m.cache[domain]; c != nil {
		return c, nil
	}
	return nil, fmt.Errorf("fetching certificate for %s: %v", domain, m.fetchErr[domain])
}

func (m *certManager) fetch(b *ipnlocal.LocalBackend, domain string, done chan struct{}) {
	defer close(done)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	start := time.Now()
	pair, err := b.GetCertPEM(ctx, domain)
	var cert *tls.Certificate
	if err == nil {
		var parsed tls.Certificate
		parsed, err = tls.X509KeyPair(pair.CertPEM, pair.KeyPEM)
		if err == nil {
			if parsed.Leaf == nil && len(parsed.Certificate) > 0 {
				parsed.Leaf, err = x509.ParseCertificate(parsed.Certificate[0])
			}
			if err == nil {
				cert = &parsed
			}
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.fetching, domain)
	mak.Set(&m.fetchErr, domain, err)
	if err == nil {
		mak.Set(&m.cache, domain, cert)
		m.logf("fetched TLS certificate for %s in %v (expires %v)", domain, time.Since(start).Round(time.Millisecond), cert.Leaf.NotAfter.Format(time.DateOnly))
	} else {
		m.logf("fetching TLS certificate for %s: %v", domain, err)
	}
}

func (m *certManager) fallbackCert() (*tls.Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fallback != nil {
		return m.fallback, nil
	}
	cert, err := loadOrCreateSelfSignedCert(m.varRoot)
	if err != nil {
		return nil, err
	}
	m.fallback = cert
	return cert, nil
}

func loadOrCreateSelfSignedCert(varRoot string) (*tls.Certificate, error) {
	var certFile, keyFile string
	if varRoot != "" {
		dir := filepath.Join(varRoot, "rdp")
		certFile = filepath.Join(dir, "cert.pem")
		keyFile = filepath.Join(dir, "key.pem")
		if c, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
			if c.Leaf == nil && len(c.Certificate) > 0 {
				c.Leaf, _ = x509.ParseCertificate(c.Certificate[0])
			}
			return &c, nil
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "tailscale-rdp"
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
	if certFile != "" {
		if err := os.MkdirAll(filepath.Dir(certFile), 0o700); err == nil {
			_ = os.WriteFile(certFile, certPEM, 0o644)
			_ = os.WriteFile(keyFile, keyPEM, 0o600)
		}
	}
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	c.Leaf, _ = x509.ParseCertificate(der)
	return &c, nil
}
