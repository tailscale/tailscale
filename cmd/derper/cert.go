// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"golang.org/x/crypto/acme"
	"tailscale.com/tailcfg"
	"tailscale.com/tempfork/autocert"
)

var unsafeHostnameCharacters = regexp.MustCompile(`[^a-zA-Z0-9-\.]`)

type certProvider interface {
	// TLSConfig creates a new TLS config suitable for net/http.Server servers.
	//
	// The returned Config must have a GetCertificate function set. The
	// *tls.Certificate values it returns may be shared and cached, so
	// callers must not mutate them.
	TLSConfig() *tls.Config
	// HTTPHandler handle ACME related request, if any.
	HTTPHandler(fallback http.Handler) http.Handler
}

// certConfig configures a derper TLS certProvider.
type certConfig struct {
	Mode        string // "letsencrypt", "gcp", or "manual"
	Dir         string // --certdir
	Hostname    string // --hostname
	IPCerts     bool   // --acme-ip-certs
	EABKID      string // --acme-eab-kid
	EABKey      string // --acme-eab-key
	EABRollover bool   // --acme-eab-rollover
	Email       string // --acme-email
}

func newCertProvider(cfg certConfig) (certProvider, error) {
	if cfg.Dir == "" {
		return nil, errors.New("missing required --certdir flag")
	}
	if cfg.IPCerts && cfg.Mode != "letsencrypt" {
		return nil, errors.New("--acme-ip-certs requires --certmode=letsencrypt")
	}
	switch cfg.Mode {
	case "letsencrypt", "gcp":
		return newACMECertProvider(cfg)
	case "manual":
		return NewManualCertManager(cfg.Dir, cfg.Hostname)
	default:
		return nil, fmt.Errorf("unsupport cert mode: %q", cfg.Mode)
	}
}

func newACMECertProvider(cfg certConfig) (certProvider, error) {
	if net.ParseIP(cfg.Hostname) != nil {
		if cfg.Mode == "gcp" {
			return nil, errors.New("--certmode=gcp requires --hostname to be a DNS name, not an IP address")
		}
		if !cfg.IPCerts {
			return nil, errors.New("--hostname is an IP address; use --certmode=manual for a self-signed cert, or set --acme-ip-certs to get LetsEncrypt IP address certs")
		}
		// IP-only server: certs are issued on demand per
		// connection, so there is no hostname cert provider.
		return newIPCertManager(cfg.Dir, cfg.Email, "", nil)
	}
	certManager := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(cfg.Hostname),
		Cache:      autocert.DirCache(cfg.Dir),
	}
	if cfg.Mode == "gcp" {
		if cfg.EABKID == "" || cfg.EABKey == "" {
			return nil, errors.New("--certmode=gcp requires --acme-eab-kid and --acme-eab-key flags")
		}
		if cfg.Email == "" {
			return nil, errors.New("--certmode=gcp requires --acme-email flag")
		}
		keyBytes, err := decodeEABKey(cfg.EABKey)
		if err != nil {
			return nil, err
		}
		certManager.Client = &acme.Client{
			DirectoryURL: "https://dv.acme-v02.api.pki.goog/directory",
		}
		certManager.ExternalAccountBinding = &acme.ExternalAccountBinding{
			KID: cfg.EABKID,
			Key: keyBytes,
		}
		certManager.AllowEABAccountKeyRollover = cfg.EABRollover
	}
	if cfg.Hostname == "derp.tailscale.com" {
		certManager.HostPolicy = prodAutocertHostPolicy
	}
	if cfg.Email != "" {
		certManager.Email = cfg.Email
	} else if cfg.Hostname == "derp.tailscale.com" {
		certManager.Email = "security@tailscale.com"
	}
	if cfg.IPCerts {
		return newIPCertManager(cfg.Dir, cfg.Email, "", certManager)
	}
	return certManager, nil
}

type manualCertManager struct {
	cert       *tls.Certificate
	hostname   string // hostname or IP address of server
	noHostname bool   // whether hostname is an IP address
}

// NewManualCertManager returns a cert provider which read certificate by given hostname on create.
func NewManualCertManager(certdir, hostname string) (certProvider, error) {
	keyname := unsafeHostnameCharacters.ReplaceAllString(hostname, "")
	crtPath := filepath.Join(certdir, keyname+".crt")
	keyPath := filepath.Join(certdir, keyname+".key")
	cert, err := tls.LoadX509KeyPair(crtPath, keyPath)
	hostnameIP := net.ParseIP(hostname) // or nil if hostname isn't an IP address
	selfSigned := false
	if err != nil {
		// If the hostname is an IP address, automatically create a
		// self-signed certificate for it.
		var certp *tls.Certificate
		if os.IsNotExist(err) && hostnameIP != nil {
			certp, err = createSelfSignedIPCert(crtPath, keyPath, hostname)
			selfSigned = true
		}
		if err != nil {
			return nil, fmt.Errorf("can not load x509 key pair for hostname %q: %w", keyname, err)
		}
		cert = *certp
	}
	// ensure hostname matches with the certificate
	x509Cert, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("can not load cert: %w", err)
	}
	if err := x509Cert.VerifyHostname(hostname); err != nil {
		return nil, fmt.Errorf("cert invalid for hostname %q: %w", hostname, err)
	}
	if hostnameIP != nil && selfSigned {
		// If the hostname is an IP address and we generated a self-signed
		// certificate, print out information on how to configure this in the derpmap.
		dn := &tailcfg.DERPNode{
			Name:     "custom",
			RegionID: 900,
			HostName: hostname,
			CertName: fmt.Sprintf("sha256-raw:%-02x", sha256.Sum256(x509Cert.Raw)),
		}
		dnJSON, _ := json.Marshal(dn)
		log.Printf("Using self-signed certificate for IP address %q. Configure it in DERPMap using: (https://tailscale.com/s/custom-derp)\n  %s", hostname, dnJSON)
	}
	return &manualCertManager{
		cert:       &cert,
		hostname:   hostname,
		noHostname: net.ParseIP(hostname) != nil,
	}, nil
}

func (m *manualCertManager) TLSConfig() *tls.Config {
	return &tls.Config{
		Certificates: nil,
		NextProtos: []string{
			"http/1.1",
		},
		GetCertificate: m.getCertificate,
	}
}

func (m *manualCertManager) getCertificate(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hi.ServerName != m.hostname && !m.noHostname {
		return nil, fmt.Errorf("cert mismatch with hostname: %q", hi.ServerName)
	}

	// Return a shallow copy of the cert with a capacity-clamped chain
	// so callers can never mutate the manager's long-lived certificate.
	certCopy := *m.cert
	certCopy.Certificate = slices.Clip(certCopy.Certificate)
	return &certCopy, nil
}

func (m *manualCertManager) HTTPHandler(fallback http.Handler) http.Handler {
	return fallback
}

func createSelfSignedIPCert(crtPath, keyPath, ipStr string) (*tls.Certificate, error) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return nil, fmt.Errorf("invalid IP address: %s", ipStr)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate EC private key: %v", err)
	}

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, fmt.Errorf("failed to generate serial number: %v", err)
	}

	now := time.Now()
	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: ipStr,
		},
		NotBefore: now,
		NotAfter:  now.AddDate(1, 0, 0), // expires in 1 year; a bit over that is rejected by macOS etc

		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	// Set the IP as a SAN.
	template.IPAddresses = []net.IP{ip}

	// Create the self-signed certificate.
	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})

	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("unable to marshal EC private key: %v", err)
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	if err := os.MkdirAll(filepath.Dir(crtPath), 0700); err != nil {
		return nil, fmt.Errorf("failed to create directory for certificate: %v", err)
	}
	if err := os.WriteFile(crtPath, certPEM, 0644); err != nil {
		return nil, fmt.Errorf("failed to write certificate to %s: %v", crtPath, err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return nil, fmt.Errorf("failed to write key to %s: %v", keyPath, err)
	}

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to create tls.Certificate: %v", err)
	}
	return &tlsCert, nil
}

// decodeEABKey decodes a base64-encoded EAB key.
// It accepts both standard base64 (with padding) and base64url (without padding).
func decodeEABKey(s string) ([]byte, error) {
	// Try base64url first (no padding), then standard base64 (with padding).
	// This handles both ACME spec format and gcloud output format.
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return nil, errors.New("invalid base64 encoding for EAB key")
}
