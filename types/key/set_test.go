// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package key

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"
)

func TestSetPrivate(t *testing.T) {
	if isFIPS140v1 {
		defer func() {
			r := recover()
			if r == nil {
				t.Fatal("expected NewSetPrivate to panic under GOFIPS140=v1.0.0")
			}
			if got := fmt.Sprint(r); !strings.Contains(got, "GOFIPS140=v1.26.0") {
				t.Fatalf("panic = %q; want mention of GOFIPS140=v1.26.0", got)
			}
		}()
		NewSetPrivate()
		return
	}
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

	// Unknown types (including non-base64 JSON values) are preserved across
	// UnmarshalJSON, WithMissingGenerated, and MarshalJSON, while missing
	// known types are generated without changing existing keys.
	var m map[Type]json.RawMessage
	if err := json.Unmarshal(j, &m); err != nil {
		t.Fatal(err)
	}
	delete(m, TypeMLDSA65)
	m["future"] = json.RawMessage(`"AAAA"`)
	m["future_obj"] = json.RawMessage(`{"v":2}`)
	j, _ = json.Marshal(m)
	var s3 SetPrivate
	if err := json.Unmarshal(j, &s3); err != nil {
		t.Fatal(err)
	}
	if _, ok := s3.Public()[TypeMLDSA65]; ok {
		t.Fatal("deleted type still present")
	}
	if _, ok := s3.Public()["future"]; ok {
		t.Error("unknown type leaked into Public")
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

	// Unknown entries survive MarshalJSON after WithMissingGenerated.
	jFull, err := json.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	var mFull map[Type]json.RawMessage
	if err := json.Unmarshal(jFull, &mFull); err != nil {
		t.Fatal(err)
	}
	if got := string(mFull["future"]); got != `"AAAA"` {
		t.Errorf("future key = %s; want %q", got, "AAAA")
	}
	if got := string(mFull["future_obj"]); got != `{"v":2}` {
		t.Errorf("future_obj key = %s; want %s", got, `{"v":2}`)
	}

	// Re-unmarshaling without unknown keys clears previously stored unknowns.
	if err := json.Unmarshal(j, &s3); err != nil {
		t.Fatal(err)
	}
	jClean, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(jClean, &s3); err != nil {
		t.Fatal(err)
	}
	jAfter, err := json.Marshal(s3)
	if err != nil {
		t.Fatal(err)
	}
	var mAfter map[Type]json.RawMessage
	if err := json.Unmarshal(jAfter, &mAfter); err != nil {
		t.Fatal(err)
	}
	if _, ok := mAfter["future"]; ok {
		t.Error("stale unknown key survived UnmarshalJSON overwrite")
	}

	// A set containing only unknown keys is zero (no known keys), has nil
	// Public(), and preserves the unknown keys when missing ones are generated.
	var onlyUnknown SetPrivate
	if err := json.Unmarshal([]byte(`{"future":"AAAA"}`), &onlyUnknown); err != nil {
		t.Fatal(err)
	}
	if !onlyUnknown.IsZero() {
		t.Error("unknown-only SetPrivate should be IsZero")
	}
	if got := onlyUnknown.Public(); got != nil {
		t.Errorf("unknown-only Public() = %v; want nil", got)
	}
	filled, changed := onlyUnknown.WithMissingGenerated()
	if !changed || filled.IsZero() {
		t.Fatalf("WithMissingGenerated on unknown-only: changed=%v isZero=%v", changed, filled.IsZero())
	}
	jFilled, err := json.Marshal(filled)
	if err != nil {
		t.Fatal(err)
	}
	var mFilled map[Type]json.RawMessage
	if err := json.Unmarshal(jFilled, &mFilled); err != nil {
		t.Fatal(err)
	}
	if got := string(mFilled["future"]); got != `"AAAA"` {
		t.Errorf("future key after filling unknown-only = %s; want %q", got, "AAAA")
	}

	if err := json.Unmarshal([]byte(`{"p521":"AAAA"}`), new(SetPrivate)); err == nil {
		t.Error("expected error for invalid p521 key")
	}
	if err := json.Unmarshal([]byte(`{"p521":123}`), new(SetPrivate)); err == nil {
		t.Error("expected error for non-string p521 key")
	}
}
