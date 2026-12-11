// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package key

import (
	"bytes"
	"runtime/debug"
	"testing"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/mod/semver"
)

func TestRand(t *testing.T) {
	var bs [32]byte
	rand(bs[:])
	if bs == [32]byte{} {
		t.Fatal("rand didn't provide randomness")
	}
	var bs2 [32]byte
	rand(bs2[:])
	if bytes.Equal(bs[:], bs2[:]) {
		t.Fatal("rand returned the same data twice")
	}
}

func TestClamp25519Private(t *testing.T) {
	for range 100 {
		var k [32]byte
		rand(k[:])
		clamp25519Private(k[:])
		if k[0]&0b111 != 0 {
			t.Fatalf("Bogus clamping in first byte: %#08b", k[0])
			return
		}
		if k[31]>>6 != 1 {
			t.Fatalf("Bogus clamping in last byte: %#08b", k[0])
		}
	}
}

func xCryptoAtLeast(t *testing.T, want string) bool {
	t.Helper()
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("debug.ReadBuildInfo failed")
	}
	for _, dep := range bi.Deps {
		if dep.Path == "golang.org/x/crypto" {
			ver := dep.Version
			if dep.Replace != nil && dep.Replace.Version != "" {
				ver = dep.Replace.Version
			}
			return semver.Compare(ver, want) >= 0
		}
	}
	t.Fatal("golang.org/x/crypto not found in build info")
	return false
}

func TestIsLowOrder25519Point(t *testing.T) {
	priv := NewDisco()
	nodePriv := NewNode()
	machPriv := NewMachine()
	boxPanicsOnLowOrder := xCryptoAtLeast(t, "v0.60.0")

	mustPanic := func(t *testing.T, name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Errorf("%s did not panic", name)
			}
		}()
		fn()
	}

	// All 7 canonical/non-canonical low-order points, with bit 255 both clear
	// and set (14 encodings total), must be detected as low-order and rejected
	// by X25519. On x/crypto v0.60.0+, nacl/box also panics on them.
	for _, base := range lowOrder25519Points {
		for _, msb := range []byte{0x00, 0x80} {
			pt := base
			pt[31] |= msb
			if !isLowOrder25519Point(pt) {
				t.Errorf("isLowOrder25519Point(%x) = false, want true", pt)
			}
			if !(DiscoPublic{k: pt}).IsLowOrder() {
				t.Errorf("DiscoPublic(%x).IsLowOrder() = false, want true", pt)
			}
			if !(NodePublic{k: pt}).IsLowOrder() {
				t.Errorf("NodePublic(%x).IsLowOrder() = false, want true", pt)
			}
			if !(MachinePublic{k: pt}).IsLowOrder() {
				t.Errorf("MachinePublic(%x).IsLowOrder() = false, want true", pt)
			}
			if !(ChallengePublic{k: pt}).IsLowOrder() {
				t.Errorf("ChallengePublic(%x).IsLowOrder() = false, want true", pt)
			}
			if _, err := curve25519.X25519(priv.k[:], pt[:]); err == nil {
				t.Errorf("X25519 unexpectedly succeeded on low-order point %x", pt)
			}
			if boxPanicsOnLowOrder {
				mustPanic(t, "DiscoPrivate.Shared", func() {
					priv.Shared(DiscoPublic{k: pt})
				})
				mustPanic(t, "NodePrivate.SealTo", func() {
					nodePriv.SealTo(NodePublic{k: pt}, []byte("hi"))
				})
				mustPanic(t, "NodePrivate.SealToChallenge", func() {
					nodePriv.SealToChallenge(ChallengePublic{k: pt}, []byte("hi"))
				})
				mustPanic(t, "MachinePrivate.SealTo", func() {
					machPriv.SealTo(MachinePublic{k: pt}, []byte("hi"))
				})
				mustPanic(t, "MachinePrivate.SharedKey", func() {
					machPriv.SharedKey(MachinePublic{k: pt})
				})
			}

			// Flipping any bit other than bit 255 (except where that lands on
			// another low-order point, such as flipping bit 0 between 0 and 1,
			// or between p and p+1, or between p-1 and p) must produce a
			// non-low-order point that X25519 accepts.
			for byteIdx := range 32 {
				for bit := range uint(8) {
					if byteIdx == 31 && bit == 7 {
						continue
					}
					other := pt
					other[byteIdx] ^= 1 << bit
					wantLow := isLowOrder25519Point(other)
					_, err := curve25519.X25519(priv.k[:], other[:])
					if gotLow := err != nil; gotLow != wantLow {
						t.Errorf("point %x: isLowOrder25519Point=%v, X25519 err=%v", other, wantLow, err)
					}
				}
			}
		}
	}

	// Freshly generated public keys must never be low-order.
	for range 32 {
		if NewDisco().Public().IsLowOrder() {
			t.Fatal("fresh DiscoPublic reported as low-order")
		}
		if NewNode().Public().IsLowOrder() {
			t.Fatal("fresh NodePublic reported as low-order")
		}
		if NewMachine().Public().IsLowOrder() {
			t.Fatal("fresh MachinePublic reported as low-order")
		}
		if NewChallenge().Public().IsLowOrder() {
			t.Fatal("fresh ChallengePublic reported as low-order")
		}
	}
}
