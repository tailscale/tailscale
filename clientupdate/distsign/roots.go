// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package distsign

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"sync"
)

//go:embed roots
var rootsFS embed.FS

type embeddedRoots struct {
	v1 []ed25519.PublicKey
	v2 []PublicKeyV2
}

var roots = sync.OnceValue(func() embeddedRoots {
	roots, err := parseRoots()
	if err != nil {
		panic(err)
	}
	return roots
})

func parseRoots() (embeddedRoots, error) {
	return parseRootsFromFS(rootsFS)
}

func parseRootsFromFS(fsys fs.FS) (embeddedRoots, error) {
	files, err := fs.ReadDir(fsys, "roots")
	if err != nil {
		return embeddedRoots{}, err
	}
	var res embeddedRoots
	for _, f := range files {
		if !f.Type().IsRegular() {
			continue
		}
		if filepath.Ext(f.Name()) != ".pem" {
			continue
		}
		raw, err := fs.ReadFile(fsys, path.Join("roots", f.Name()))
		if err != nil {
			return embeddedRoots{}, err
		}
		blocks, err := decodePEMBlocksStrict(raw)
		if err != nil {
			return embeddedRoots{}, fmt.Errorf("parsing root key %q: %w", f.Name(), err)
		}
		if len(blocks) == 0 {
			return embeddedRoots{}, fmt.Errorf("parsing root key %q: failed to decode PEM data", f.Name())
		}
		if len(blocks) > 1 {
			return embeddedRoots{}, fmt.Errorf("parsing root key %q: trailing PEM data", f.Name())
		}
		b := blocks[0]
		switch b.Type {
		case pemTypeRootPublic:
			if len(b.Bytes) != ed25519.PublicKeySize {
				return embeddedRoots{}, fmt.Errorf("parsing root key %q: public key has incorrect length for an Ed25519 public key", f.Name())
			}
			res.v1 = append(res.v1, ed25519.PublicKey(b.Bytes))
		case pemTypeMLDSA87RootPublic:
			pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), b.Bytes)
			if err != nil {
				return embeddedRoots{}, fmt.Errorf("parsing root key %q: %w", f.Name(), err)
			}
			res.v2 = append(res.v2, PublicKeyV2{mldsa: pk})
		default:
			return embeddedRoots{}, fmt.Errorf("parsing root key %q: PEM type is %q, want %q or %q", f.Name(), b.Type, pemTypeRootPublic, pemTypeMLDSA87RootPublic)
		}
	}
	if len(res.v1) == 0 && len(res.v2) == 0 {
		return embeddedRoots{}, errors.New("no embedded root keys, please check clientupdate/distsign/roots/")
	}
	return res, nil
}
