// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package key

import (
	"crypto/ecdh"
	"crypto/mldsa"
	"crypto/mlkem"
	crand "crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
)

// Type names a public key algorithm in a [SetPrivate] and in its
// public form, as sent to the control plane in
// [tailscale.com/tailcfg.RegisterRequest.MachineKeySet].
type Type string

const (
	// TypeP521 is a NIST P-521 elliptic curve key.
	//
	// The public key is the SEC 1 uncompressed point encoding
	// (133 bytes), as returned by [ecdh.PublicKey.Bytes]. The private
	// key is the 66-byte big-endian scalar, which is usable with both
	// ECDH and ECDSA.
	TypeP521 Type = "p521"

	// TypeMLKEM1024 is an ML-KEM-1024 key, as specified in FIPS 203.
	//
	// The public key is the 1568-byte encapsulation key, as returned
	// by [mlkem.EncapsulationKey1024.Bytes]. The private key is
	// stored as its 64-byte seed.
	TypeMLKEM1024 Type = "mlkem1024"

	// TypeMLDSA44 is an ML-DSA-44 key, as specified in FIPS 204.
	//
	// The public key is the 1312-byte encoding returned by
	// [mldsa.PublicKey.Bytes]. The private key is stored as its
	// 32-byte seed.
	TypeMLDSA44 Type = "mldsa44"

	// TypeMLDSA65 is an ML-DSA-65 key, as specified in FIPS 204.
	//
	// The public key is the 1952-byte encoding returned by
	// [mldsa.PublicKey.Bytes]. The private key is stored as its
	// 32-byte seed.
	TypeMLDSA65 Type = "mldsa65"
)

// setKey is a private key of some [Type] held in a [SetPrivate].
type setKey interface {
	privateBytes() []byte // the stored form of the private key
	publicBytes() []byte  // the canonical public key encoding
}

type p521Key struct{ k *ecdh.PrivateKey }

func (k p521Key) privateBytes() []byte { return k.k.Bytes() }
func (k p521Key) publicBytes() []byte  { return k.k.PublicKey().Bytes() }

type mlkem1024Key struct{ k *mlkem.DecapsulationKey1024 }

func (k mlkem1024Key) privateBytes() []byte { return k.k.Bytes() }
func (k mlkem1024Key) publicBytes() []byte  { return k.k.EncapsulationKey().Bytes() }

type mldsaKey struct{ k *mldsa.PrivateKey }

func (k mldsaKey) privateBytes() []byte { return k.k.Bytes() }
func (k mldsaKey) publicBytes() []byte  { return k.k.PublicKey().Bytes() }

// setKeyTypes is the list of known key types in a [SetPrivate], with
// funcs to generate new keys and parse stored ones.
var setKeyTypes = []struct {
	typ      Type
	generate func() (setKey, error)
	parse    func(priv []byte) (setKey, error)
}{
	{
		typ: TypeP521,
		generate: func() (setKey, error) {
			k, err := ecdh.P521().GenerateKey(crand.Reader)
			return p521Key{k}, err
		},
		parse: func(b []byte) (setKey, error) {
			k, err := ecdh.P521().NewPrivateKey(b)
			return p521Key{k}, err
		},
	},
	{
		typ: TypeMLKEM1024,
		generate: func() (setKey, error) {
			k, err := mlkem.GenerateKey1024()
			return mlkem1024Key{k}, err
		},
		parse: func(b []byte) (setKey, error) {
			k, err := mlkem.NewDecapsulationKey1024(b)
			return mlkem1024Key{k}, err
		},
	},
	{
		typ: TypeMLDSA44,
		generate: func() (setKey, error) {
			k, err := mldsa.GenerateKey(mldsa.MLDSA44())
			return mldsaKey{k}, err
		},
		parse: func(b []byte) (setKey, error) {
			k, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), b)
			return mldsaKey{k}, err
		},
	},
	{
		typ: TypeMLDSA65,
		generate: func() (setKey, error) {
			k, err := mldsa.GenerateKey(mldsa.MLDSA65())
			return mldsaKey{k}, err
		},
		parse: func(b []byte) (setKey, error) {
			k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), b)
			return mldsaKey{k}, err
		},
	},
}

// isFIPS140v1 is set by set_fips140v1.go when built with GOFIPS140=v1.0.0.
var isFIPS140v1 bool

// SetPrivate is a set of private keys of different [Type]s that are
// advertised to the control plane alongside an existing key (such as a
// machine key) so that the control plane can bind them together.
//
// The zero value is an empty set. Use [NewSetPrivate] to create a set
// with all known key types.
type SetPrivate struct {
	keys    map[Type]setKey          // never mutated once populated
	unknown map[Type]json.RawMessage // preserved across JSON round-trips; never mutated once populated
}

// NewSetPrivate returns a new SetPrivate with a newly generated key of
// every known [Type].
func NewSetPrivate() SetPrivate {
	s, _ := SetPrivate{}.WithMissingGenerated()
	return s
}

// IsZero reports whether s contains no known keys.
func (s SetPrivate) IsZero() bool {
	return len(s.keys) == 0
}

// WithMissingGenerated returns a new set containing the keys of s plus
// newly generated keys for any known [Type] not in s. It reports whether
// any keys were generated. s itself is not modified.
func (s SetPrivate) WithMissingGenerated() (_ SetPrivate, changed bool) {
	var m map[Type]setKey // copy of s.keys, made on first missing type
	for _, kt := range setKeyTypes {
		if _, ok := s.keys[kt.typ]; ok {
			continue
		}
		k, err := kt.generate()
		if err != nil {
			if isFIPS140v1 {
				panic(fmt.Sprintf("generating %s key: %v; please build with GOFIPS140=v1.26.0 or later", kt.typ, err))
			}
			panic(fmt.Sprintf("generating %s key: %v", kt.typ, err))
		}
		if m == nil {
			m = make(map[Type]setKey, len(setKeyTypes))
			maps.Copy(m, s.keys)
		}
		m[kt.typ] = k
	}
	if m == nil {
		return s, false
	}
	return SetPrivate{keys: m, unknown: s.unknown}, true
}

// Public returns the public halves of the keys in s, keyed by type.
// Each value is the standard padded base64 encoding of the public key's
// canonical byte representation, as documented on each [Type] constant.
//
// It returns nil if s is empty.
func (s SetPrivate) Public() map[Type]string {
	if s.IsZero() {
		return nil
	}
	m := make(map[Type]string, len(s.keys))
	for t, k := range s.keys {
		m[t] = base64.StdEncoding.EncodeToString(k.publicBytes())
	}
	return m
}

// MarshalJSON implements [json.Marshaler]. The private keys are
// encoded as a JSON object mapping each [Type] to the standard base64
// encoding of its stored private key bytes, along with any unknown key
// types preserved from [SetPrivate.UnmarshalJSON].
func (s SetPrivate) MarshalJSON() ([]byte, error) {
	m := make(map[Type]any, len(s.keys)+len(s.unknown))
	for t, raw := range s.unknown {
		m[t] = raw
	}
	for t, k := range s.keys {
		m[t] = k.privateBytes()
	}
	return json.Marshal(m)
}

// UnmarshalJSON implements [json.Unmarshaler].
//
// Keys of unknown types are preserved across JSON round-trips, so a set
// written by a newer version can be read and re-saved by an older one
// without losing future keys.
func (s *SetPrivate) UnmarshalJSON(b []byte) error {
	var m map[Type]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	var keys map[Type]setKey
	for _, kt := range setKeyTypes {
		raw, ok := m[kt.typ]
		if !ok {
			continue
		}
		var priv []byte
		if err := json.Unmarshal(raw, &priv); err != nil {
			return fmt.Errorf("invalid %s key: %w", kt.typ, err)
		}
		k, err := kt.parse(priv)
		if err != nil {
			return fmt.Errorf("invalid %s key: %w", kt.typ, err)
		}
		if keys == nil {
			keys = make(map[Type]setKey, len(setKeyTypes))
		}
		keys[kt.typ] = k
		delete(m, kt.typ)
	}
	s.keys = keys
	if len(m) > 0 {
		s.unknown = m
	} else {
		s.unknown = nil
	}
	return nil
}
