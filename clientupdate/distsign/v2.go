// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package distsign

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"path"
	"strings"
)

const (
	pemTypeMLDSA87RootPrivate    = "ML-DSA-87 ROOT PRIVATE KEY"
	pemTypeMLDSA87RootPublic     = "ML-DSA-87 ROOT PUBLIC KEY"
	pemTypeMLDSA87SigningPrivate = "ML-DSA-87 SIGNING PRIVATE KEY"
	pemTypeMLDSA87SigningPublic  = "ML-DSA-87 SIGNING PUBLIC KEY"
	pemTypeMLDSA87Signature      = "ML-DSA-87 SIGNATURE"

	contextV2Keys = "tailscale-distsign-v2-keys"
	contextV2Pkg  = "tailscale-distsign-v2-pkg"

	signatureV2SizeLimit = 128 << 10 // 128 KiB
	maxRootKeysV2        = 32
	maxSigningKeysV2     = 32
	maxSignaturesV2      = 16
	maxPackageNameLen    = 255
)

// PublicKeyV2 is a v2 public key used to verify distsign v2 signatures.
type PublicKeyV2 struct {
	mldsa *mldsa.PublicKey
}

// RootKeyV2 is a v2 root key used to sign v2 signing key bundles.
type RootKeyV2 struct {
	k *mldsa.PrivateKey
}

// GenerateRootKeyV2 generates a new ML-DSA-87 root key pair and encodes it as PEM.
func GenerateRootKeyV2() (priv, pub []byte, err error) {
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{
			Type:  pemTypeMLDSA87RootPrivate,
			Bytes: k.Bytes(),
		}), pem.EncodeToMemory(&pem.Block{
			Type:  pemTypeMLDSA87RootPublic,
			Bytes: k.PublicKey().Bytes(),
		}), nil
}

// ParseRootKeyV2 parses a PEM-encoded ML-DSA-87 private root key.
// It requires a single PEM block with no PEM headers or surrounding non-whitespace data.
func ParseRootKeyV2(privKey []byte) (*RootKeyV2, error) {
	k, err := parsePrivateKeyV2(privKey, pemTypeMLDSA87RootPrivate)
	if err != nil {
		return nil, fmt.Errorf("failed to parse v2 root key: %w", err)
	}
	return &RootKeyV2{k: k}, nil
}

// SignSigningKeys signs a v2 public signing key bundle and returns a PEM-encoded
// ML-DSA-87 signature block over the canonical key list. The signature block can
// be appended to the public signing key bundle to form a self-contained
// distsign.v2.pub file.
func (r *RootKeyV2) SignSigningKeys(pubBundle []byte) ([]byte, error) {
	if r == nil || r.k == nil {
		return nil, errors.New("nil v2 root key")
	}
	keys, err := ParseSigningKeyBundleV2(pubBundle)
	if err != nil {
		return nil, err
	}
	msg := signingKeyBundleMessageV2(keys)
	sig, err := r.k.Sign(rand.Reader, msg, &mldsa.Options{Context: contextV2Keys})
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  pemTypeMLDSA87Signature,
		Bytes: sig,
	}), nil
}

// SigningKeyV2 is a v2 signing key used to sign packages.
type SigningKeyV2 struct {
	k *mldsa.PrivateKey
}

// GenerateSigningKeyV2 generates a new ML-DSA-87 signing key pair and encodes it as PEM.
func GenerateSigningKeyV2() (priv, pub []byte, err error) {
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{
			Type:  pemTypeMLDSA87SigningPrivate,
			Bytes: k.Bytes(),
		}), pem.EncodeToMemory(&pem.Block{
			Type:  pemTypeMLDSA87SigningPublic,
			Bytes: k.PublicKey().Bytes(),
		}), nil
}

// ParseSigningKeyV2 parses a PEM-encoded ML-DSA-87 private signing key.
// It requires a single PEM block with no PEM headers or surrounding non-whitespace data.
func ParseSigningKeyV2(privKey []byte) (*SigningKeyV2, error) {
	k, err := parsePrivateKeyV2(privKey, pemTypeMLDSA87SigningPrivate)
	if err != nil {
		return nil, fmt.Errorf("failed to parse v2 signing key: %w", err)
	}
	return &SigningKeyV2{k: k}, nil
}

// SignPackageHash signs the canonical package name (basename), SHA-512 hash,
// and length of a package and returns a PEM-encoded ML-DSA-87 signature block.
// Use NewPackageHashV2 to compute the hash and length inputs.
func (s *SigningKeyV2) SignPackageHash(name string, hash []byte, length int64) ([]byte, error) {
	if s == nil || s.k == nil {
		return nil, errors.New("nil v2 signing key")
	}
	msg, err := packageMessageV2(name, hash, length)
	if err != nil {
		return nil, err
	}
	sig, err := s.k.Sign(rand.Reader, msg, &mldsa.Options{Context: contextV2Pkg})
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  pemTypeMLDSA87Signature,
		Bytes: sig,
	}), nil
}

// NewPackageHashV2 returns an initialized PackageHash using SHA-512.
func NewPackageHashV2() *PackageHash {
	return &PackageHash{Hash: sha512.New()}
}

// ParseSigningKeyBundleV2 parses a bundle of PEM-encoded v2 public signing keys.
func ParseSigningKeyBundleV2(bundle []byte) ([]PublicKeyV2, error) {
	return parsePublicKeyBundleV2(bundle, pemTypeMLDSA87SigningPublic, maxSigningKeysV2)
}

// ParseRootKeyBundleV2 parses a bundle of PEM-encoded v2 public root keys.
func ParseRootKeyBundleV2(bundle []byte) ([]PublicKeyV2, error) {
	return parsePublicKeyBundleV2(bundle, pemTypeMLDSA87RootPublic, maxRootKeysV2)
}

// ValidatePackageName validates a canonical artifact basename bound into v2
// package signatures.
func ValidatePackageName(name string) error {
	if len(name) == 0 || len(name) > maxPackageNameLen {
		return fmt.Errorf("package name length must be in 1..%d, got %d", maxPackageNameLen, len(name))
	}
	if name == "." || name == ".." {
		return fmt.Errorf("invalid package name %q", name)
	}
	for i := range len(name) {
		c := name[i]
		if c == '/' || c == '\\' || c < 0x20 || c == 0x7f {
			return fmt.Errorf("invalid character in package name %q", name)
		}
	}
	return nil
}

func packageNameFromURLPath(srcPath string) (string, error) {
	if srcPath == "" || strings.HasSuffix(srcPath, "/") {
		return "", fmt.Errorf("invalid package path %q", srcPath)
	}
	name := path.Base(srcPath)
	if err := ValidatePackageName(name); err != nil {
		return "", err
	}
	return name, nil
}

func packageMessageV2(name string, hash []byte, length int64) ([]byte, error) {
	if err := ValidatePackageName(name); err != nil {
		return nil, err
	}
	if length <= 0 {
		return nil, fmt.Errorf("package length must be positive, got %d", length)
	}
	if len(hash) != sha512.Size {
		return nil, fmt.Errorf("package hash length must be %d, got %d", sha512.Size, len(hash))
	}
	msg := make([]byte, 0, sha512.Size+8+4+len(name))
	msg = append(msg, hash...)
	msg = binary.LittleEndian.AppendUint64(msg, uint64(length))
	msg = binary.LittleEndian.AppendUint32(msg, uint32(len(name)))
	msg = append(msg, name...)
	return msg, nil
}

func signingKeyBundleMessageV2(keys []PublicKeyV2) []byte {
	msg := make([]byte, 4, 4+len(keys)*mldsa.MLDSA87PublicKeySize)
	binary.LittleEndian.PutUint32(msg, uint32(len(keys)))
	for _, k := range keys {
		msg = append(msg, k.mldsa.Bytes()...)
	}
	return msg
}

// decodePEMBlocksStrict decodes all PEM blocks in data without permitting any
// non-whitespace bytes before, between, or after PEM blocks, and rejecting any
// PEM headers.
func decodePEMBlocksStrict(data []byte) ([]*pem.Block, error) {
	var blocks []*pem.Block
	rest := bytes.TrimSpace(data)
	for len(rest) > 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return nil, errors.New("unexpected non-PEM data")
		}
		b, next := pem.Decode(rest)
		if b == nil {
			return nil, errors.New("failed to decode PEM data")
		}
		if len(b.Headers) > 0 {
			return nil, fmt.Errorf("unexpected PEM headers in %q block", b.Type)
		}
		prefix := "-----BEGIN " + b.Type + "-----"
		if !bytes.HasPrefix(rest, []byte(prefix)) {
			return nil, errors.New("unexpected non-PEM data")
		}
		afterPrefix := rest[len(prefix):]
		if len(afterPrefix) == 0 || (afterPrefix[0] != '\n' && !(afterPrefix[0] == '\r' && len(afterPrefix) > 1 && afterPrefix[1] == '\n')) {
			return nil, errors.New("malformed PEM header line")
		}
		endMarker := []byte("\n-----END " + b.Type + "-----")
		endIdx := bytes.Index(rest, endMarker)
		if endIdx < len(prefix) || bytes.Contains(rest[len(prefix):endIdx], []byte("\n-----BEGIN ")) {
			return nil, errors.New("unexpected non-PEM data")
		}
		blocks = append(blocks, b)
		rest = bytes.TrimSpace(next)
	}
	return blocks, nil
}

func parsePrivateKeyV2(data []byte, typeTag string) (*mldsa.PrivateKey, error) {
	blocks, err := decodePEMBlocksStrict(data)
	if err != nil {
		return nil, err
	}
	if len(blocks) == 0 {
		return nil, errors.New("failed to decode PEM data")
	}
	if len(blocks) > 1 {
		return nil, errors.New("trailing PEM data")
	}
	if blocks[0].Type != typeTag {
		return nil, fmt.Errorf("PEM type is %q, want %q", blocks[0].Type, typeTag)
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA87(), blocks[0].Bytes)
}

func parsePublicKeyBundleV2(bundle []byte, wantType string, maxKeys int) ([]PublicKeyV2, error) {
	blocks, err := decodePEMBlocksStrict(bundle)
	if err != nil {
		return nil, err
	}
	if len(blocks) == 0 {
		return nil, fmt.Errorf("no %s keys found in the bundle", wantType)
	}
	if len(blocks) > maxKeys {
		return nil, fmt.Errorf("too many %s keys in bundle (%d > %d)", wantType, len(blocks), maxKeys)
	}
	keys := make([]PublicKeyV2, 0, len(blocks))
	for _, b := range blocks {
		if b.Type != wantType {
			return nil, fmt.Errorf("unexpected PEM type %q in %s bundle", b.Type, wantType)
		}
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), b.Bytes)
		if err != nil {
			return nil, err
		}
		keys = append(keys, PublicKeyV2{mldsa: pk})
	}
	return keys, nil
}

func parseSignatureBundleV2(sigPEM []byte) ([][]byte, error) {
	blocks, err := decodePEMBlocksStrict(sigPEM)
	if err != nil {
		return nil, err
	}
	if len(blocks) == 0 {
		return nil, errors.New("no ML-DSA-87 signatures found")
	}
	if len(blocks) > maxSignaturesV2 {
		return nil, fmt.Errorf("too many ML-DSA-87 signatures (%d > %d)", len(blocks), maxSignaturesV2)
	}
	sigs := make([][]byte, 0, len(blocks))
	for _, b := range blocks {
		if b.Type != pemTypeMLDSA87Signature {
			return nil, fmt.Errorf("unexpected PEM type %q in signature bundle", b.Type)
		}
		if len(b.Bytes) != mldsa.MLDSA87SignatureSize {
			return nil, fmt.Errorf("ML-DSA-87 signature length is %d, want %d", len(b.Bytes), mldsa.MLDSA87SignatureSize)
		}
		sigs = append(sigs, b.Bytes)
	}
	return sigs, nil
}

// VerifySigningKeysV2 verifies whether sigPEM contains a valid signature over
// the canonical key list in pubBundle made by any root key in roots using the
// v2 keys domain separation context.
func VerifySigningKeysV2(roots []PublicKeyV2, pubBundle, sigPEM []byte) bool {
	keys, err := ParseSigningKeyBundleV2(pubBundle)
	if err != nil {
		return false
	}
	sigs, err := parseSignatureBundleV2(sigPEM)
	if err != nil {
		return false
	}
	return verifyAnyV2(roots, signingKeyBundleMessageV2(keys), sigs, contextV2Keys)
}

// VerifySignedSigningKeyBundleV2 parses and verifies a self-contained v2
// signing key bundle (distsign.v2.pub) consisting of one or more ML-DSA-87
// signing public key PEM blocks followed by one or more ML-DSA-87 root
// signature PEM blocks.
func VerifySignedSigningKeyBundleV2(roots []PublicKeyV2, signedBundle []byte) ([]PublicKeyV2, error) {
	if len(roots) == 0 {
		return nil, errors.New("no v2 root keys provided")
	}
	blocks, err := decodePEMBlocksStrict(signedBundle)
	if err != nil {
		return nil, err
	}
	if len(blocks) == 0 {
		return nil, errors.New("empty v2 signing key bundle")
	}
	var (
		keys    []PublicKeyV2
		sigs    [][]byte
		seenSig bool
	)
	for _, b := range blocks {
		switch b.Type {
		case pemTypeMLDSA87SigningPublic:
			if seenSig {
				return nil, errors.New("signing public key block appears after signature block")
			}
			if len(keys) >= maxSigningKeysV2 {
				return nil, fmt.Errorf("too many %s keys in bundle (max %d)", pemTypeMLDSA87SigningPublic, maxSigningKeysV2)
			}
			pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), b.Bytes)
			if err != nil {
				return nil, err
			}
			keys = append(keys, PublicKeyV2{mldsa: pk})
		case pemTypeMLDSA87Signature:
			seenSig = true
			if len(sigs) >= maxSignaturesV2 {
				return nil, fmt.Errorf("too many ML-DSA-87 signatures (max %d)", maxSignaturesV2)
			}
			if len(b.Bytes) != mldsa.MLDSA87SignatureSize {
				return nil, fmt.Errorf("ML-DSA-87 signature length is %d, want %d", len(b.Bytes), mldsa.MLDSA87SignatureSize)
			}
			sigs = append(sigs, b.Bytes)
		default:
			return nil, fmt.Errorf("unexpected PEM type %q in signed v2 signing key bundle", b.Type)
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no %s keys found in signed bundle", pemTypeMLDSA87SigningPublic)
	}
	if len(sigs) == 0 {
		return nil, errors.New("no ML-DSA-87 signatures found in signed bundle")
	}
	if !verifyAnyV2(roots, signingKeyBundleMessageV2(keys), sigs, contextV2Keys) {
		return nil, errors.New("signature over v2 signing key bundle does not validate with any known v2 root key")
	}
	return keys, nil
}

// VerifyPackageHashV2 verifies whether sigPEM contains a valid signature over
// the canonical package name, SHA-512 hash, and length made by any key in keys
// using the v2 package domain separation context.
func VerifyPackageHashV2(keys []PublicKeyV2, name string, hash []byte, length int64, sigPEM []byte) bool {
	msg, err := packageMessageV2(name, hash, length)
	if err != nil {
		return false
	}
	sigs, err := parseSignatureBundleV2(sigPEM)
	if err != nil {
		return false
	}
	return verifyAnyV2(keys, msg, sigs, contextV2Pkg)
}

func verifyAnyV2(keys []PublicKeyV2, msg []byte, sigs [][]byte, ctx string) bool {
	if len(keys) == 0 || len(sigs) == 0 {
		return false
	}
	opts := &mldsa.Options{Context: ctx}
	for _, sig := range sigs {
		for _, k := range keys {
			if k.mldsa == nil {
				continue
			}
			if mldsa.Verify(k.mldsa, msg, sig, opts) == nil {
				return true
			}
		}
	}
	return false
}
