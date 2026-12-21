// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package key

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"testing"
)

func TestSetPrivate(t *testing.T) {
	var zero SetPrivate
	if !zero.IsZero() {
		t.Fatal("zero SetPrivate not IsZero")
	}
	if got := zero.Public(); got != nil {
		t.Fatalf("zero Public = %v; want nil", got)
	}

	s := NewSetPrivate()
	if s.IsZero() {
		t.Fatal("NewSetPrivate is zero")
	}
	if _, changed := s.WithMissingGenerated(); changed {
		t.Error("WithMissingGenerated on full set reported changes")
	}
	if n := testing.AllocsPerRun(100, func() { s.WithMissingGenerated() }); n != 0 {
		t.Errorf("WithMissingGenerated on full set did %v allocs; want 0", n)
	}

	wantSize := map[Type]int{
		TypeP521:      133,
		TypeMLKEM1024: 1568,
		TypeMLDSA44:   1312,
		TypeMLDSA65:   1952,
	}
	pub := s.Public()
	if len(pub) != len(wantSize) {
		t.Errorf("Public has %d keys; want %d", len(pub), len(wantSize))
	}
	for typ, size := range wantSize {
		b, err := base64.StdEncoding.DecodeString(pub[typ])
		if err != nil {
			t.Errorf("%s: %v", typ, err)
			continue
		}
		if len(b) != size {
			t.Errorf("%s public key is %d bytes; want %d", typ, len(b), size)
		}
	}

	// Round-trip through JSON.
	j, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var s2 SetPrivate
	if err := json.Unmarshal(j, &s2); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(s2.Public(), pub) {
		t.Error("public keys changed after JSON round trip")
	}

	// Unknown types are ignored, and missing ones are generated
	// without changing existing keys.
	var m map[Type]json.RawMessage
	if err := json.Unmarshal(j, &m); err != nil {
		t.Fatal(err)
	}
	delete(m, TypeMLDSA65)
	m["future"] = json.RawMessage(`"AAAA"`)
	j, _ = json.Marshal(m)
	var s3 SetPrivate
	if err := json.Unmarshal(j, &s3); err != nil {
		t.Fatal(err)
	}
	if _, ok := s3.Public()[TypeMLDSA65]; ok {
		t.Fatal("deleted type still present")
	}
	full, changed := s3.WithMissingGenerated()
	if !changed {
		t.Fatal("WithMissingGenerated reported no changes")
	}
	if _, ok := s3.Public()[TypeMLDSA65]; ok {
		t.Error("WithMissingGenerated modified its receiver")
	}
	pub3 := full.Public()
	for typ, v := range pub {
		if typ == TypeMLDSA65 {
			if pub3[typ] == "" || pub3[typ] == v {
				t.Errorf("%s not newly generated", typ)
			}
		} else if pub3[typ] != v {
			t.Errorf("%s key changed by WithMissingGenerated", typ)
		}
	}

	if err := json.Unmarshal([]byte(`{"p521":"AAAA"}`), new(SetPrivate)); err == nil {
		t.Error("expected error for invalid p521 key")
	}
}
