// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build go1.27 && !fips140v1.0

package ssh

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh/testdata"
)

var mldsaAlgorithms = []string{KeyAlgoMLDSA44, KeyAlgoMLDSA65, KeyAlgoMLDSA87}

func mldsaTestKey(t *testing.T, algo string) *mldsa.PrivateKey {
	t.Helper()
	params, err := mldsaParameters(algo)
	if err != nil {
		t.Fatalf("mldsaParameters(%q): %v", algo, err)
	}
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatalf("GenerateKey(%s): %v", params, err)
	}
	return key
}

func mldsaTestSigner(t *testing.T, algo string) Signer {
	t.Helper()
	signer, err := NewSignerFromKey(mldsaTestKey(t, algo))
	if err != nil {
		t.Fatalf("NewSignerFromKey(%s): %v", algo, err)
	}
	return signer
}

func TestMLDSAPublicKeyRoundTrip(t *testing.T) {
	for _, algo := range mldsaAlgorithms {
		t.Run(algo, func(t *testing.T) {
			params, err := mldsaParameters(algo)
			if err != nil {
				t.Fatal(err)
			}
			signer := mldsaTestSigner(t, algo)
			pub := signer.PublicKey()
			if pub.Type() != algo {
				t.Errorf("Type() = %q, want %q", pub.Type(), algo)
			}

			blob := pub.Marshal()
			// string algo || string key, as per [SSH-MLDSA], Section 4.
			if want := 4 + len(algo) + 4 + params.PublicKeySize(); len(blob) != want {
				t.Errorf("marshaled key is %d bytes, want %d", len(blob), want)
			}

			parsed, err := ParsePublicKey(blob)
			if err != nil {
				t.Fatalf("ParsePublicKey: %v", err)
			}
			if parsed.Type() != algo {
				t.Errorf("parsed Type() = %q, want %q", parsed.Type(), algo)
			}
			if !bytes.Equal(parsed.Marshal(), blob) {
				t.Error("marshaled parsed key differs from the original")
			}

			authorized := MarshalAuthorizedKey(pub)
			parsed, _, _, _, err = ParseAuthorizedKey(authorized)
			if err != nil {
				t.Fatalf("ParseAuthorizedKey: %v", err)
			}
			if !bytes.Equal(parsed.Marshal(), blob) {
				t.Error("authorized_keys round trip changed the key")
			}

			cryptoPub, ok := pub.(CryptoPublicKey)
			if !ok {
				t.Fatal("public key doesn't implement CryptoPublicKey")
			}
			mldsaPub, ok := cryptoPub.CryptoPublicKey().(*mldsa.PublicKey)
			if !ok {
				t.Fatalf("CryptoPublicKey returned %T, want *mldsa.PublicKey", cryptoPub.CryptoPublicKey())
			}
			// A crypto/mldsa key must round trip back to the same ssh.PublicKey.
			sshPub, err := NewPublicKey(mldsaPub)
			if err != nil {
				t.Fatalf("NewPublicKey: %v", err)
			}
			if !bytes.Equal(sshPub.Marshal(), blob) {
				t.Error("NewPublicKey round trip changed the key")
			}

			if algos := signer.(MultiAlgorithmSigner).Algorithms(); !slices.Equal(algos, []string{algo}) {
				t.Errorf("Algorithms() = %v, want [%s]", algos, algo)
			}
		})
	}
}

func TestMLDSASignAndVerify(t *testing.T) {
	for _, algo := range mldsaAlgorithms {
		t.Run(algo, func(t *testing.T) {
			params, err := mldsaParameters(algo)
			if err != nil {
				t.Fatal(err)
			}
			signer := mldsaTestSigner(t, algo)
			data := []byte("sign me")

			sig, err := signer.Sign(rand.Reader, data)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if sig.Format != algo {
				t.Errorf("signature format = %q, want %q", sig.Format, algo)
			}
			if len(sig.Blob) != params.SignatureSize() {
				t.Errorf("signature is %d bytes, want %d", len(sig.Blob), params.SignatureSize())
			}
			if err := signer.PublicKey().Verify(data, sig); err != nil {
				t.Errorf("Verify: %v", err)
			}

			// The wire format must be verifiable after a full round trip.
			pub, err := ParsePublicKey(signer.PublicKey().Marshal())
			if err != nil {
				t.Fatal(err)
			}
			if err := pub.Verify(data, sig); err != nil {
				t.Errorf("Verify after round trip: %v", err)
			}
		})
	}
}

func TestMLDSAVerifyRejectsBadSignatures(t *testing.T) {
	const algo = KeyAlgoMLDSA65
	signer := mldsaTestSigner(t, algo)
	pub := signer.PublicKey()
	data := []byte("sign me")
	sig, err := signer.Sign(rand.Reader, data)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	shortSig := slices.Clone(sig.Blob)[:len(sig.Blob)-1]
	longSig := append(slices.Clone(sig.Blob), 0)

	// A valid ML-DSA-44 signature must not be accepted by an ML-DSA-65 key.
	smallerSig, err := mldsaTestSigner(t, KeyAlgoMLDSA44).Sign(rand.Reader, data)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	for _, tt := range []struct {
		name    string
		sig     *Signature
		wantErr string
	}{
		{"wrong format", &Signature{Format: KeyAlgoED25519, Blob: sig.Blob}, "signature type"},
		{"other parameter set format", &Signature{Format: KeyAlgoMLDSA44, Blob: sig.Blob}, "signature type"},
		{"signature from another parameter set", smallerSig, "signature type"},
		{"control characters in format", &Signature{Format: "evil\x1b[31m\r\n", Blob: sig.Blob}, `"evil\x1b[31m\r\n"`},
		{"truncated signature", &Signature{Format: algo, Blob: shortSig}, "did not verify"},
		{"extended signature", &Signature{Format: algo, Blob: longSig}, "did not verify"},
		{"empty signature", &Signature{Format: algo, Blob: nil}, "did not verify"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := pub.Verify(data, tt.sig)
			if err == nil {
				t.Fatal("Verify accepted an invalid signature")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Verify: %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestMLDSAParsePublicKeyRejectsInvalid(t *testing.T) {
	const algo = KeyAlgoMLDSA65
	params, err := mldsaParameters(algo)
	if err != nil {
		t.Fatal(err)
	}
	key := mldsaTestKey(t, algo)
	pub := key.PublicKey().Bytes()

	marshal := func(algo string, key []byte) []byte {
		return Marshal(struct {
			Name     string
			KeyBytes []byte
		}{algo, key})
	}

	for _, tt := range []struct {
		name    string
		blob    []byte
		wantErr string
	}{
		{"truncated key", marshal(algo, pub[:len(pub)-1]), "invalid ML-DSA"},
		{"extended key", marshal(algo, append(slices.Clone(pub), 0)), "invalid ML-DSA"},
		{"empty key", marshal(algo, nil), "invalid ML-DSA"},
		{"key of another parameter set", marshal(KeyAlgoMLDSA87, pub), "invalid ML-DSA"},
		{"trailing junk", append(marshal(algo, pub), 'x'), "trailing junk"},
		{"truncated blob", marshal(algo, pub)[:len(marshal(algo, pub))-1], ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParsePublicKey(tt.blob)
			if err == nil {
				t.Fatal("ParsePublicKey accepted an invalid key")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("ParsePublicKey: %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}

	// A well-formed key must parse, to be sure the cases above fail for the
	// right reason.
	if _, err := ParsePublicKey(marshal(algo, pub)); err != nil {
		t.Errorf("ParsePublicKey rejected a valid %s key: %v", params, err)
	}
}

func TestMLDSAClientServer(t *testing.T) {
	for _, algo := range []string{KeyAlgoMLDSA65} {
		t.Run(algo, func(t *testing.T) {
			hostSigner := mldsaTestSigner(t, algo)
			clientSigner := mldsaTestSigner(t, algo)

			c1, c2, err := netPipe()
			if err != nil {
				t.Fatalf("netPipe: %v", err)
			}
			defer c1.Close()
			defer c2.Close()

			serverConf := &ServerConfig{
				PublicKeyAuthAlgorithms: []string{algo},
				PublicKeyCallback: func(conn ConnMetadata, key PublicKey) (*Permissions, error) {
					if key.Type() != algo {
						return nil, errors.New("unexpected key type")
					}
					if !bytes.Equal(key.Marshal(), clientSigner.PublicKey().Marshal()) {
						return nil, errors.New("unknown public key")
					}
					return nil, nil
				},
			}
			serverConf.AddHostKey(hostSigner)
			serverErr := make(chan error, 1)
			go func() {
				_, _, _, err := NewServerConn(c1, serverConf)
				serverErr <- err
			}()

			clientConf := &ClientConfig{
				User:              "testuser",
				Auth:              []AuthMethod{PublicKeys(clientSigner)},
				HostKeyAlgorithms: []string{algo},
				HostKeyCallback:   FixedHostKey(hostSigner.PublicKey()),
			}
			conn, _, _, err := NewClientConn(c2, "", clientConf)
			if err != nil {
				t.Fatalf("client handshake: %v (server: %v)", err, <-serverErr)
			}
			defer conn.Close()
			if err := <-serverErr; err != nil {
				t.Errorf("server handshake: %v", err)
			}
		})
	}
}

func TestMLDSAInvalidKeyValues(t *testing.T) {
	for _, tt := range []struct {
		name string
		fn   func() error
	}{
		{"NewPublicKey zero", func() error {
			_, err := NewPublicKey(&mldsa.PublicKey{})
			return err
		}},
		{"NewPublicKey nil", func() error {
			_, err := NewPublicKey((*mldsa.PublicKey)(nil))
			return err
		}},
		{"NewSignerFromKey zero", func() error {
			_, err := NewSignerFromKey(&mldsa.PrivateKey{})
			return err
		}},
		{"NewPublicKey composite zero", func() error {
			_, err := NewPublicKey(&CompositePublicKey{})
			return err
		}},
		{"NewPublicKey composite nil", func() error {
			_, err := NewPublicKey((*CompositePublicKey)(nil))
			return err
		}},
		{"NewSignerFromKey composite zero", func() error {
			_, err := NewSignerFromKey(&CompositePrivateKey{})
			return err
		}},
		{"MarshalPrivateKey composite zero", func() error {
			_, err := MarshalPrivateKey(&CompositePrivateKey{}, "")
			return err
		}},
		{"MarshalPrivateKey composite nil", func() error {
			_, err := MarshalPrivateKey((*CompositePrivateKey)(nil), "")
			return err
		}},
		{"Sign composite zero", func() error {
			_, err := (&CompositePrivateKey{}).Sign(nil, []byte("data"), nil)
			return err
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panicked instead of returning an error: %v", r)
				}
			}()
			if err := tt.fn(); err == nil {
				t.Error("accepted an invalid ML-DSA key")
			}
		})
	}

	// Keys of other types must still get the generic error, not an ML-DSA one.
	if _, err := NewPublicKey("not a key"); err == nil || !strings.Contains(err.Error(), "unsupported key type") {
		t.Errorf("NewPublicKey of an unsupported type: %v", err)
	}
	if _, err := MarshalPrivateKey("not a key", "comment"); err == nil || !strings.Contains(err.Error(), "unsupported key type") {
		t.Errorf("MarshalPrivateKey of an unsupported type: %v", err)
	}
	if _, err := MarshalPrivateKey(mldsaTestKey(t, KeyAlgoMLDSA65), "comment"); err == nil ||
		!strings.Contains(err.Error(), "unsupported key type") {
		t.Errorf("MarshalPrivateKey of an ML-DSA key: %v", err)
	}
}

func TestMLDSADefault(t *testing.T) {
	// The ML-DSA algorithms are negotiated without any configuration on either
	// side. As in OpenSSH, the ML-DSA certificates come after the other
	// certificates and the ML-DSA keys come last, so that adding an ML-DSA
	// host key to a server doesn't change the key its clients already know.
	for _, tt := range []struct {
		name  string
		algos []string
	}{
		{"supportedHostKeyAlgos", supportedHostKeyAlgos},
		{"defaultHostKeyAlgos", defaultHostKeyAlgos},
	} {
		certs := slices.IndexFunc(tt.algos, func(algo string) bool {
			_, isCert := certKeyAlgoNames[algo]
			return !isCert
		})
		if got := tt.algos[certs-len(mldsaCertAlgos) : certs]; !slices.Equal(got, mldsaCertAlgos) {
			t.Errorf("%s: the last certificate algorithms are %v, want %v", tt.name, got, mldsaCertAlgos)
		}
		if tail := tt.algos[len(tt.algos)-len(mldsaKeyAlgos):]; !slices.Equal(tail, mldsaKeyAlgos) {
			t.Errorf("%s ends with %v, want %v", tt.name, tail, mldsaKeyAlgos)
		}
	}
	for _, tt := range []struct {
		name  string
		algos []string
	}{
		{"supportedPubKeyAuthAlgos", supportedPubKeyAuthAlgos},
		{"defaultPubKeyAuthAlgos", defaultPubKeyAuthAlgos},
	} {
		if tail := tt.algos[len(tt.algos)-len(mldsaKeyAlgos):]; !slices.Equal(tail, mldsaKeyAlgos) {
			t.Errorf("%s ends with %v, want %v", tt.name, tail, mldsaKeyAlgos)
		}
	}

	t.Run("host key", func(t *testing.T) {
		c1, c2, err := netPipe()
		if err != nil {
			t.Fatalf("netPipe: %v", err)
		}
		defer c1.Close()
		defer c2.Close()

		hostSigner := mldsaTestSigner(t, KeyAlgoMLDSA65)
		serverConf := &ServerConfig{NoClientAuth: true}
		serverConf.AddHostKey(hostSigner)
		go NewServerConn(c1, serverConf)

		var hostKey PublicKey
		conn, _, _, err := NewClientConn(c2, "", &ClientConfig{
			User: "testuser",
			HostKeyCallback: func(_ string, _ net.Addr, key PublicKey) error {
				hostKey = key
				return nil
			},
		})
		if err != nil {
			t.Fatalf("client handshake: %v", err)
		}
		defer conn.Close()
		if hostKey.Type() != KeyAlgoMLDSA65 {
			t.Errorf("negotiated host key type %q, want %q", hostKey.Type(), KeyAlgoMLDSA65)
		}
	})

	t.Run("public key auth", func(t *testing.T) {
		c1, c2, err := netPipe()
		if err != nil {
			t.Fatalf("netPipe: %v", err)
		}
		defer c1.Close()
		defer c2.Close()

		clientSigner := mldsaTestSigner(t, KeyAlgoMLDSA65)
		serverConf := &ServerConfig{
			PublicKeyCallback: func(conn ConnMetadata, key PublicKey) (*Permissions, error) {
				if key.Type() != KeyAlgoMLDSA65 {
					return nil, errors.New("unexpected key type")
				}
				return nil, nil
			},
		}
		serverConf.AddHostKey(testSigners["ed25519"])
		serverErr := make(chan error, 1)
		go func() {
			_, _, _, err := NewServerConn(c1, serverConf)
			serverErr <- err
		}()

		conn, _, _, err := NewClientConn(c2, "", &ClientConfig{
			User:            "testuser",
			Auth:            []AuthMethod{PublicKeys(clientSigner)},
			HostKeyCallback: InsecureIgnoreHostKey(),
		})
		if err != nil {
			t.Fatalf("client handshake: %v (server: %v)", err, <-serverErr)
		}
		defer conn.Close()
		if err := <-serverErr; err != nil {
			t.Errorf("server handshake: %v", err)
		}
	})
}
func TestMLDSACertificateAuthority(t *testing.T) {
	authority := mldsaTestSigner(t, KeyAlgoMLDSA65)
	subject, err := NewSignerFromKey(testPrivateKeys["ed25519"])
	if err != nil {
		t.Fatal(err)
	}

	cert := &Certificate{
		Key:             subject.PublicKey(),
		CertType:        UserCert,
		KeyId:           "testuser",
		ValidPrincipals: []string{"testuser"},
		ValidBefore:     CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, authority); err != nil {
		t.Fatalf("SignCert with an ML-DSA authority: %v", err)
	}
	if cert.Signature.Format != KeyAlgoMLDSA65 {
		t.Errorf("certificate signature format = %q, want %q", cert.Signature.Format, KeyAlgoMLDSA65)
	}

	checker := &CertChecker{IsUserAuthority: func(k PublicKey) bool {
		return bytes.Equal(k.Marshal(), authority.PublicKey().Marshal())
	}}
	if err := checker.CheckCert("testuser", cert); err != nil {
		t.Errorf("CheckCert: %v", err)
	}

	// The signature must not verify once the authority's key is tampered with,
	// so that the check above can't pass vacuously.
	cert.Signature.Blob[0] ^= 0x01
	if err := checker.CheckCert("testuser", cert); err == nil {
		t.Error("CheckCert accepted a certificate with a corrupted signature")
	}
}

// The ML-DSA-65 test key of PKIX-SSH, generated with OpenSSL, and its
// fingerprint as printed by its ssh-keygen.
const (
	pkixsshMLDSA65PublicKey   = "ssh-mldsa-65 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"
	pkixsshMLDSA65Fingerprint = "SHA256:c3jQNlq1/hwElvQy4QnJom72rW3rRoUSU97F0d2tvyw"
)

func TestMLDSAPKIXSSHPublicKey(t *testing.T) {
	pub, _, _, _, err := ParseAuthorizedKey([]byte(pkixsshMLDSA65PublicKey))
	if err != nil {
		t.Fatalf("ParseAuthorizedKey: %v", err)
	}
	if pub.Type() != KeyAlgoMLDSA65 {
		t.Errorf("Type() = %q, want %q", pub.Type(), KeyAlgoMLDSA65)
	}
	if got := string(MarshalAuthorizedKey(pub)); got != pkixsshMLDSA65PublicKey+"\n" {
		t.Error("MarshalAuthorizedKey differs from the original")
	}
	if got := FingerprintSHA256(pub); got != pkixsshMLDSA65Fingerprint {
		t.Errorf("FingerprintSHA256 = %q, want %q", got, pkixsshMLDSA65Fingerprint)
	}
}

func TestMLDSAPKCS8PrivateKey(t *testing.T) {
	for _, algo := range mldsaAlgorithms {
		t.Run(algo, func(t *testing.T) {
			key := mldsaTestKey(t, algo)
			der, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
			}
			pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

			raw, err := ParseRawPrivateKey(pemBytes)
			if err != nil {
				t.Fatalf("ParseRawPrivateKey: %v", err)
			}
			parsed, ok := raw.(*mldsa.PrivateKey)
			if !ok {
				t.Fatalf("ParseRawPrivateKey returned %T, want *mldsa.PrivateKey", raw)
			}
			if !parsed.Equal(key) {
				t.Error("parsed private key differs from the original")
			}

			signer, err := ParsePrivateKey(pemBytes)
			if err != nil {
				t.Fatalf("ParsePrivateKey: %v", err)
			}
			if signer.PublicKey().Type() != algo {
				t.Errorf("signer key type = %q, want %q", signer.PublicKey().Type(), algo)
			}
			data := []byte("sign me")
			sig, err := signer.Sign(rand.Reader, data)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			pub, err := NewPublicKey(key.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			if err := pub.Verify(data, sig); err != nil {
				t.Errorf("Verify: %v", err)
			}
		})
	}
}

func TestMLDSACertificate(t *testing.T) {
	authority, err := NewSignerFromKey(testPrivateKeys["ed25519"])
	if err != nil {
		t.Fatal(err)
	}
	for _, algo := range mldsaAlgorithms {
		t.Run(algo, func(t *testing.T) {
			certAlgo, ok := certificateAlgo(algo)
			if !ok {
				t.Fatalf("no certificate algorithm for %s", algo)
			}
			if !slices.Contains(mldsaCertAlgos, certAlgo) {
				t.Errorf("%s is not in mldsaCertAlgos", certAlgo)
			}
			if supported := SupportedAlgorithms(); !slices.Contains(supported.HostKeys, certAlgo) ||
				slices.Contains(supported.PublicKeyAuths, certAlgo) {
				t.Errorf("%s misplaced in SupportedAlgorithms", certAlgo)
			}
			subject := mldsaTestSigner(t, algo)
			cert := &Certificate{
				Key:             subject.PublicKey(),
				CertType:        UserCert,
				KeyId:           "testuser",
				ValidPrincipals: []string{"testuser"},
				ValidBefore:     CertTimeInfinity,
			}
			if err := cert.SignCert(rand.Reader, authority); err != nil {
				t.Fatalf("SignCert: %v", err)
			}
			if cert.Type() != certAlgo {
				t.Errorf("Type() = %q, want %q", cert.Type(), certAlgo)
			}

			// The public key fields must be the plain key blob without its
			// name: string name, string nonce, string key, uint64 serial.
			blob := cert.Marshal()
			name, rest, _ := parseString(blob)
			_, rest, _ = parseString(rest)
			keyBytes, rest, ok := parseString(rest)
			if !ok {
				t.Fatal("malformed certificate")
			}
			_, plain, _ := parseString(subject.PublicKey().Marshal())
			wantKey, _, _ := parseString(plain)
			if string(name) != certAlgo || !bytes.Equal(keyBytes, wantKey) {
				t.Error("unexpected certificate public key fields")
			}
			if len(rest) < 8 || binary.BigEndian.Uint64(rest) != cert.Serial {
				t.Error("serial number doesn't follow the public key")
			}

			parsed, err := ParsePublicKey(blob)
			if err != nil {
				t.Fatalf("ParsePublicKey: %v", err)
			}
			parsedCert, ok := parsed.(*Certificate)
			if !ok {
				t.Fatalf("ParsePublicKey returned %T, want *Certificate", parsed)
			}
			if parsedCert.Key.Type() != algo || !bytes.Equal(parsedCert.Marshal(), blob) {
				t.Error("certificate round trip changed the certificate")
			}
			authorized := MarshalAuthorizedKey(cert)
			if parsed, _, _, _, err = ParseAuthorizedKey(authorized); err != nil {
				t.Fatalf("ParseAuthorizedKey: %v", err)
			}
			if !bytes.Equal(parsed.Marshal(), blob) {
				t.Error("authorized_keys round trip changed the certificate")
			}

			checker := &CertChecker{IsUserAuthority: func(k PublicKey) bool {
				return bytes.Equal(k.Marshal(), authority.PublicKey().Marshal())
			}}
			if err := checker.CheckCert("testuser", parsedCert); err != nil {
				t.Errorf("CheckCert: %v", err)
			}

			certSigner, err := NewCertSigner(cert, subject)
			if err != nil {
				t.Fatalf("NewCertSigner: %v", err)
			}
			if certSigner.PublicKey().Type() != certAlgo {
				t.Errorf("cert signer type = %q, want %q", certSigner.PublicKey().Type(), certAlgo)
			}
			data := []byte("sign me")
			sig, err := certSigner.Sign(rand.Reader, data)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if sig.Format != algo {
				t.Errorf("signature format = %q, want %q", sig.Format, algo)
			}
			if err := parsedCert.Verify(data, sig); err != nil {
				t.Errorf("Verify: %v", err)
			}
		})
	}
}

func TestMLDSACertificateClientServer(t *testing.T) {
	const algo, certAlgo = KeyAlgoMLDSA65, CertAlgoMLDSA65v01Go
	authority := mldsaTestSigner(t, algo)
	isAuthority := func(k PublicKey) bool {
		return bytes.Equal(k.Marshal(), authority.PublicKey().Marshal())
	}

	certSigner := func(certType uint32, principal string) Signer {
		key := mldsaTestSigner(t, algo)
		cert := &Certificate{
			Key:             key.PublicKey(),
			CertType:        certType,
			ValidPrincipals: []string{principal},
			ValidBefore:     CertTimeInfinity,
		}
		if err := cert.SignCert(rand.Reader, authority); err != nil {
			t.Fatalf("SignCert: %v", err)
		}
		signer, err := NewCertSigner(cert, key)
		if err != nil {
			t.Fatalf("NewCertSigner: %v", err)
		}
		return signer
	}
	hostSigner := certSigner(HostCert, "hostname")
	userSigner := certSigner(UserCert, "testuser")

	c1, c2, err := netPipe()
	if err != nil {
		t.Fatalf("netPipe: %v", err)
	}
	defer c1.Close()
	defer c2.Close()

	checker := &CertChecker{
		IsUserAuthority: isAuthority,
		IsHostAuthority: func(k PublicKey, addr string) bool { return isAuthority(k) },
	}
	serverConf := &ServerConfig{
		PublicKeyAuthAlgorithms: []string{algo},
		PublicKeyCallback:       checker.Authenticate,
	}
	serverConf.AddHostKey(hostSigner)
	serverErr := make(chan error, 1)
	go func() {
		_, _, _, err := NewServerConn(c1, serverConf)
		serverErr <- err
	}()

	clientConf := &ClientConfig{
		User:              "testuser",
		Auth:              []AuthMethod{PublicKeys(userSigner)},
		HostKeyAlgorithms: []string{certAlgo},
		HostKeyCallback:   checker.CheckHostKey,
	}
	conn, _, _, err := NewClientConn(c2, "hostname:22", clientConf)
	if err != nil {
		t.Fatalf("client handshake: %v (server: %v)", err, <-serverErr)
	}
	defer conn.Close()
	if err := <-serverErr; err != nil {
		t.Errorf("server handshake: %v", err)
	}
}

var mldsa44Ed25519Params = compositeAlgos[KeyAlgoMLDSA44Ed25519]

func compositeTestSigner(t *testing.T) Signer {
	t.Helper()
	key, err := GenerateCompositeKey(KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatalf("GenerateCompositeKey: %v", err)
	}
	signer, err := NewSignerFromKey(key)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	return signer
}

func decodeTestVector(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCompositeTestVector(t *testing.T) {
	tv := testdata.MLDSA44Ed25519TestVector
	m := decodeTestVector(t, tv.M)
	ctx := decodeTestVector(t, tv.Ctx)
	pk := decodeTestVector(t, tv.PK)
	sk := decodeTestVector(t, tv.SK)
	s := decodeTestVector(t, tv.S)
	sWithContext := decodeTestVector(t, tv.SWithContext)

	priv, err := NewCompositePrivateKey(KeyAlgoMLDSA44Ed25519, sk)
	if err != nil {
		t.Fatalf("NewCompositePrivateKey: %v", err)
	}
	if !bytes.Equal(priv.Bytes(), sk) {
		t.Error("Bytes() differs from the seed")
	}
	if !bytes.Equal(priv.publicKey().bytes(), pk) {
		t.Error("derived public key differs from the test vector")
	}
	pub, err := newCompositePublicKey(KeyAlgoMLDSA44Ed25519, pk)
	if err != nil {
		t.Fatalf("newCompositePublicKey: %v", err)
	}
	if !pub.Equal(priv.Public()) {
		t.Error("public keys are not Equal")
	}

	if err := pub.verify(m, nil, s); err != nil {
		t.Errorf("verify(s): %v", err)
	}
	if err := pub.verify(m, ctx, sWithContext); err != nil {
		t.Errorf("verify(sWithContext): %v", err)
	}
	if err := pub.verify(m, nil, sWithContext); err == nil {
		t.Error("sWithContext verified without the context")
	}
	if err := pub.verify(m, ctx, s); err == nil {
		t.Error("s verified with a context")
	}

	for _, c := range [][]byte{nil, ctx} {
		sig, err := priv.sign(m, c)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		if len(sig) != mldsa44Ed25519Params.signatureSize() {
			t.Errorf("signature is %d bytes, want %d", len(sig), mldsa44Ed25519Params.signatureSize())
		}
		if err := pub.verify(m, c, sig); err != nil {
			t.Errorf("verify: %v", err)
		}
	}

	// Corrupt the ML-DSA and the Ed25519 signature in turn.
	for _, i := range []int{0, mldsa44Ed25519Params.signatureSize() - 1} {
		bad := bytes.Clone(s)
		bad[i] ^= 1
		if err := pub.verify(m, nil, bad); err == nil {
			t.Errorf("signature with byte %d modified verified", i)
		}
	}
	if err := pub.verify(m, nil, s[:len(s)-1]); err == nil {
		t.Error("truncated signature verified")
	}
	if _, err := priv.sign(m, make([]byte, 256)); err == nil {
		t.Error("sign accepted a context longer than 255 bytes")
	}
}

func TestCompositeSignAndVerify(t *testing.T) {
	signer := compositeTestSigner(t)
	pub := signer.PublicKey()
	if pub.Type() != KeyAlgoMLDSA44Ed25519 {
		t.Errorf("Type() = %q, want %q", pub.Type(), KeyAlgoMLDSA44Ed25519)
	}
	if algos := signer.(AlgorithmSigner).(MultiAlgorithmSigner).Algorithms(); !slices.Equal(algos, []string{KeyAlgoMLDSA44Ed25519}) {
		t.Errorf("Algorithms() = %v", algos)
	}

	blob := pub.Marshal()
	if want := 4 + len(KeyAlgoMLDSA44Ed25519) + 4 + mldsa44Ed25519Params.publicKeySize(); len(blob) != want {
		t.Errorf("marshaled key is %d bytes, want %d", len(blob), want)
	}
	parsed, err := ParsePublicKey(blob)
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}
	if !bytes.Equal(parsed.Marshal(), blob) {
		t.Error("marshaled parsed key differs from the original")
	}

	data := []byte("sign me")
	sig, err := signer.Sign(rand.Reader, data)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if sig.Format != KeyAlgoMLDSA44Ed25519 || len(sig.Blob) != mldsa44Ed25519Params.signatureSize() {
		t.Errorf("signature format %q, %d bytes", sig.Format, len(sig.Blob))
	}
	if err := parsed.Verify(data, sig); err != nil {
		t.Errorf("Verify: %v", err)
	}
	if err := parsed.Verify([]byte("other data"), sig); err == nil {
		t.Error("Verify accepted a signature of different data")
	}
	if err := parsed.Verify(data, &Signature{Format: KeyAlgoED25519, Blob: sig.Blob}); err == nil {
		t.Error("Verify accepted a signature with a different format")
	}
	if _, err := signer.(AlgorithmSigner).SignWithAlgorithm(rand.Reader, data, KeyAlgoMLDSA44); err == nil {
		t.Error("SignWithAlgorithm accepted an ML-DSA-44 signature")
	}

	key := parsed.(CryptoPublicKey).CryptoPublicKey()
	if _, ok := key.(*CompositePublicKey); !ok {
		t.Fatalf("CryptoPublicKey returned %T", key)
	}
	if pub2, err := NewPublicKey(key); err != nil || !bytes.Equal(pub2.Marshal(), blob) {
		t.Errorf("NewPublicKey: %v", err)
	}

	priv, err := GenerateCompositeKey(KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := priv.Sign(rand.Reader, data, crypto.SHA512); err == nil {
		t.Error("Sign accepted a hashed message")
	}
	if _, err := priv.Sign(rand.Reader, data, &mldsa.Options{Context: "context"}); err == nil {
		t.Error("Sign accepted an ML-DSA context")
	}
	if _, err := priv.Sign(rand.Reader, data, &ed25519.Options{Context: "context"}); err == nil {
		t.Error("Sign accepted an Ed25519 context")
	}
	if _, err := priv.Sign(rand.Reader, data, &mldsa.Options{}); err != nil {
		t.Errorf("Sign with empty options: %v", err)
	}
	if !priv.Equal(priv) || priv.Equal(key) || priv.Equal((*CompositePrivateKey)(nil)) ||
		priv.Equal(&CompositePrivateKey{}) {
		t.Error("unexpected private key Equal result")
	}
	if !priv.publicKey().Equal(priv.Public()) || priv.publicKey().Equal((*CompositePublicKey)(nil)) ||
		priv.publicKey().Equal(&CompositePublicKey{}) {
		t.Error("unexpected public key Equal result")
	}
}

func TestCompositeAlgorithm(t *testing.T) {
	priv, err := GenerateCompositeKey(KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	if got := priv.Algorithm(); got != KeyAlgoMLDSA44Ed25519 {
		t.Errorf("private key Algorithm() = %q, want %q", got, KeyAlgoMLDSA44Ed25519)
	}
	if got := priv.Public().(*CompositePublicKey).Algorithm(); got != KeyAlgoMLDSA44Ed25519 {
		t.Errorf("public key Algorithm() = %q, want %q", got, KeyAlgoMLDSA44Ed25519)
	}
	if got := (&CompositePrivateKey{}).Algorithm(); got != "" {
		t.Errorf("zero private key Algorithm() = %q", got)
	}
	if got := (&CompositePublicKey{}).Algorithm(); got != "" {
		t.Errorf("zero public key Algorithm() = %q", got)
	}

	for _, algo := range []string{"", KeyAlgoED25519, KeyAlgoMLDSA44, CertAlgoMLDSA44Ed25519} {
		if _, err := GenerateCompositeKey(algo); !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("GenerateCompositeKey(%q): got %v, want %v", algo, err, errors.ErrUnsupported)
		}
		if _, err := NewCompositePrivateKey(algo, priv.Bytes()); !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("NewCompositePrivateKey(%q): got %v, want %v", algo, err, errors.ErrUnsupported)
		}
	}
}

func TestCompositeParsePublicKeyRejectsInvalid(t *testing.T) {
	for _, n := range []int{0, mldsa44Ed25519Params.publicKeySize() - 1, mldsa44Ed25519Params.publicKeySize() + 1} {
		blob := Marshal(struct {
			Name     string
			KeyBytes []byte
		}{KeyAlgoMLDSA44Ed25519, make([]byte, n)})
		if _, err := ParsePublicKey(blob); err == nil {
			t.Errorf("ParsePublicKey accepted a %d bytes key", n)
		}
	}
	if _, err := NewCompositePrivateKey(KeyAlgoMLDSA44Ed25519, make([]byte, mldsa44Ed25519Params.privateKeySize()-1)); err == nil {
		t.Error("NewCompositePrivateKey accepted a short key")
	}
}

func TestCompositeOpenSSHKeys(t *testing.T) {
	pub, comment, _, _, err := ParseAuthorizedKey([]byte(testdata.MLDSA44Ed25519OpenSSHKey.PublicKey))
	if err != nil {
		t.Fatalf("ParseAuthorizedKey: %v", err)
	}
	if pub.Type() != KeyAlgoMLDSA44Ed25519 || comment != "MLDSA44-ED25519 test key #1" {
		t.Errorf("unexpected key type %q or comment %q", pub.Type(), comment)
	}
	if got := FingerprintSHA256(pub); got != testdata.MLDSA44Ed25519OpenSSHKey.Fingerprint {
		t.Errorf("FingerprintSHA256 = %q, want %q", got, testdata.MLDSA44Ed25519OpenSSHKey.Fingerprint)
	}
	if got, want := string(MarshalAuthorizedKey(pub)), strings.Join(strings.Fields(testdata.MLDSA44Ed25519OpenSSHKey.PublicKey)[:2], " ")+"\n"; got != want {
		t.Error("MarshalAuthorizedKey differs from the original")
	}

	check := func(t *testing.T, raw interface{}) *CompositePrivateKey {
		t.Helper()
		key, ok := raw.(*CompositePrivateKey)
		if !ok {
			t.Fatalf("got %T, want *CompositePrivateKey", raw)
		}
		signer, err := NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(signer.PublicKey().Marshal(), pub.Marshal()) {
			t.Fatal("private key doesn't match the public key")
		}
		data := []byte("sign me")
		sig, err := signer.Sign(rand.Reader, data)
		if err != nil {
			t.Fatal(err)
		}
		if err := pub.Verify(data, sig); err != nil {
			t.Errorf("Verify: %v", err)
		}
		return key
	}

	raw, err := ParseRawPrivateKey([]byte(testdata.MLDSA44Ed25519OpenSSHKey.PrivateKey))
	if err != nil {
		t.Fatalf("ParseRawPrivateKey: %v", err)
	}
	key := check(t, raw)

	if _, err := ParseRawPrivateKey([]byte(testdata.MLDSA44Ed25519OpenSSHKey.EncryptedPrivateKey)); !errors.As(err, new(*PassphraseMissingError)) {
		t.Errorf("ParseRawPrivateKey of an encrypted key: %v", err)
	}

	block, err := MarshalPrivateKey(key, "MLDSA44-ED25519 test key #1")
	if err != nil {
		t.Fatalf("MarshalPrivateKey: %v", err)
	}
	raw, err = ParseRawPrivateKey(pem.EncodeToMemory(block))
	if err != nil {
		t.Fatalf("ParseRawPrivateKey: %v", err)
	}
	if !check(t, raw).Equal(key) {
		t.Error("MarshalPrivateKey round trip changed the key")
	}
	// The original file only differs in the random check bytes.
	orig, _ := pem.Decode([]byte(testdata.MLDSA44Ed25519OpenSSHKey.PrivateKey))
	if len(orig.Bytes) != len(block.Bytes) {
		t.Errorf("marshaled key is %d bytes, want %d", len(block.Bytes), len(orig.Bytes))
	}

	// A public key that doesn't match the seed must be rejected.
	other, err := GenerateCompositeKey(KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	_, _, rest, err := marshalOpenSSHCompositePrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	var fields openSSHCompositePrivateKey
	if err := Unmarshal(rest, &fields); err != nil {
		t.Fatal(err)
	}
	fields.Pub = other.publicKey().bytes()
	if _, err := parseOpenSSHCompositePrivateKey(KeyAlgoMLDSA44Ed25519, Marshal(fields)); err == nil {
		t.Error("parsed a private key with a mismatched public key")
	}
}

func TestCompositeOpenSSHCertificate(t *testing.T) {
	pub, _, _, _, err := ParseAuthorizedKey([]byte(testdata.MLDSA44Ed25519OpenSSHKey.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	parsed, _, _, _, err := ParseAuthorizedKey([]byte(testdata.MLDSA44Ed25519OpenSSHKey.Certificate))
	if err != nil {
		t.Fatalf("ParseAuthorizedKey: %v", err)
	}
	cert, ok := parsed.(*Certificate)
	if !ok {
		t.Fatalf("got %T, want *Certificate", parsed)
	}
	if cert.Type() != CertAlgoMLDSA44Ed25519 {
		t.Errorf("Type() = %q, want %q", cert.Type(), CertAlgoMLDSA44Ed25519)
	}
	if !bytes.Equal(cert.Key.Marshal(), pub.Marshal()) {
		t.Error("certified key differs from the public key")
	}
	if cert.CertType != HostCert || cert.KeyId != "julius" || cert.Serial != 8 ||
		!slices.Equal(cert.ValidPrincipals, []string{"host1", "host2"}) {
		t.Errorf("unexpected certificate fields: %+v", cert)
	}
	if got, want := strings.Fields(string(MarshalAuthorizedKey(cert)))[1], strings.Fields(testdata.MLDSA44Ed25519OpenSSHKey.Certificate)[1]; got != want {
		t.Error("MarshalAuthorizedKey changed the certificate")
	}

	checker := &CertChecker{
		IsHostAuthority: func(k PublicKey, _ string) bool {
			return bytes.Equal(k.Marshal(), cert.SignatureKey.Marshal())
		},
		Clock: func() time.Time { return time.Date(2005, 1, 1, 0, 0, 0, 0, time.UTC) },
	}
	if err := checker.CheckCert("host1", cert); err != nil {
		t.Errorf("CheckCert: %v", err)
	}
	cert.Serial++
	if err := checker.CheckCert("host1", cert); err == nil {
		t.Error("CheckCert accepted a modified certificate")
	}
}

func TestCompositeCertificate(t *testing.T) {
	if certAlgo, ok := certificateAlgo(KeyAlgoMLDSA44Ed25519); !ok || certAlgo != CertAlgoMLDSA44Ed25519 {
		t.Errorf("certificateAlgo = %q, %v", certAlgo, ok)
	}
	authority := compositeTestSigner(t)
	subject := compositeTestSigner(t)
	cert := &Certificate{
		Key:             subject.PublicKey(),
		CertType:        UserCert,
		KeyId:           "testuser",
		ValidPrincipals: []string{"testuser"},
		ValidBefore:     CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, authority); err != nil {
		t.Fatalf("SignCert: %v", err)
	}
	if cert.Type() != CertAlgoMLDSA44Ed25519 || cert.Signature.Format != KeyAlgoMLDSA44Ed25519 {
		t.Errorf("Type() = %q, signature format %q", cert.Type(), cert.Signature.Format)
	}
	parsed, err := ParsePublicKey(cert.Marshal())
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}
	if !bytes.Equal(parsed.Marshal(), cert.Marshal()) {
		t.Error("certificate round trip changed the certificate")
	}
	checker := &CertChecker{IsUserAuthority: func(k PublicKey) bool {
		return bytes.Equal(k.Marshal(), authority.PublicKey().Marshal())
	}}
	if err := checker.CheckCert("testuser", parsed.(*Certificate)); err != nil {
		t.Errorf("CheckCert: %v", err)
	}
}

func TestCompositeClientServer(t *testing.T) {
	authority := compositeTestSigner(t)
	isAuthority := func(k PublicKey) bool {
		return bytes.Equal(k.Marshal(), authority.PublicKey().Marshal())
	}
	certSigner := func(certType uint32, principal string) Signer {
		key := compositeTestSigner(t)
		cert := &Certificate{
			Key:             key.PublicKey(),
			CertType:        certType,
			ValidPrincipals: []string{principal},
			ValidBefore:     CertTimeInfinity,
		}
		if err := cert.SignCert(rand.Reader, authority); err != nil {
			t.Fatalf("SignCert: %v", err)
		}
		signer, err := NewCertSigner(cert, key)
		if err != nil {
			t.Fatalf("NewCertSigner: %v", err)
		}
		return signer
	}

	// The server also has an Ed25519 host key: the client asks for the raw
	// composite key explicitly, and gets the composite certificate by default.
	for _, tt := range []struct {
		name         string
		hostSigner   Signer
		userSigner   Signer
		hostKeyAlgos []string
		hostAlgo     string
	}{
		{"plain", compositeTestSigner(t), compositeTestSigner(t), []string{KeyAlgoMLDSA44Ed25519}, KeyAlgoMLDSA44Ed25519},
		{"certificate", certSigner(HostCert, "hostname"), certSigner(UserCert, "testuser"), nil, CertAlgoMLDSA44Ed25519},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c1, c2, err := netPipe()
			if err != nil {
				t.Fatalf("netPipe: %v", err)
			}
			defer c1.Close()
			defer c2.Close()

			checker := &CertChecker{
				IsUserAuthority: isAuthority,
				IsHostAuthority: func(k PublicKey, addr string) bool { return isAuthority(k) },
				UserKeyFallback: func(conn ConnMetadata, key PublicKey) (*Permissions, error) {
					if !bytes.Equal(key.Marshal(), tt.userSigner.PublicKey().Marshal()) {
						return nil, errors.New("unknown key")
					}
					return nil, nil
				},
				HostKeyFallback: func(_ string, _ net.Addr, key PublicKey) error {
					if !bytes.Equal(key.Marshal(), tt.hostSigner.PublicKey().Marshal()) {
						return errors.New("unknown host key")
					}
					return nil
				},
			}
			serverConf := &ServerConfig{PublicKeyCallback: checker.Authenticate}
			serverConf.AddHostKey(testSigners["ed25519"])
			serverConf.AddHostKey(tt.hostSigner)
			serverErr := make(chan error, 1)
			go func() {
				_, _, _, err := NewServerConn(c1, serverConf)
				serverErr <- err
			}()

			var hostKey PublicKey
			conn, _, _, err := NewClientConn(c2, "hostname:22", &ClientConfig{
				User:              "testuser",
				Auth:              []AuthMethod{PublicKeys(tt.userSigner)},
				HostKeyAlgorithms: tt.hostKeyAlgos,
				HostKeyCallback: func(hostname string, remote net.Addr, key PublicKey) error {
					hostKey = key
					return checker.CheckHostKey(hostname, remote, key)
				},
			})
			if err != nil {
				t.Fatalf("client handshake: %v (server: %v)", err, <-serverErr)
			}
			defer conn.Close()
			if err := <-serverErr; err != nil {
				t.Errorf("server handshake: %v", err)
			}
			if hostKey.Type() != tt.hostAlgo {
				t.Errorf("host key type %q, want %q", hostKey.Type(), tt.hostAlgo)
			}
		})
	}
}
