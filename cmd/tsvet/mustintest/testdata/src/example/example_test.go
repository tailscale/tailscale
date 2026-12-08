// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package example

import (
	"strconv"
	"testing"

	"tailscale.com/util/must"
)

// Package-level initializers have no test to fail, so they may panic.
var m = must.Get(strconv.Atoi("1"))

func TestBad(t *testing.T) {
	must.Do(nil)                // want `use must.ForTest\(t\).Do instead of must.Do in tests`
	_ = must.Get(1, nil)        // want `use must.ForTest\(t\).Get instead of must.Get in tests`
	_, _ = must.Get2(1, 2, nil) // want `use must.ForTest\(t\).Get2 instead of must.Get2 in tests`
	f := must.Get[int]          // want `use must.ForTest\(t\).Get instead of must.Get in tests`
	_ = f
}

func TestGood(t *testing.T) {
	mt := must.ForTest(t)
	mt.Do(nil)
	_ = mt.Get(1, nil)
	_, _ = mt.Get2(1, 2, nil)
	must.ForTest(t).Do(nil)
}

func BenchmarkGood(b *testing.B) {
	must.Do(nil)
}

func FuzzBad(f *testing.F) {
	must.Do(nil) // want `use must.ForTest\(f\).Do instead of must.Do in tests`
	f.Fuzz(func(t *testing.T, s string) {
		must.Do(nil) // want `use must.ForTest\(t\).Do instead of must.Do in tests`
	})
}

func helperTB(tb testing.TB) {
	must.Do(nil) // want `use must.ForTest\(tb\).Do instead of must.Do in tests`
}

func TestSubtest(outer *testing.T) {
	outer.Run("sub", func(inner *testing.T) {
		must.Do(nil) // want `use must.ForTest\(inner\).Do instead of must.Do in tests`
	})
	go func() {
		must.Do(nil) // want `use must.ForTest\(outer\).Do instead of must.Do in tests`
	}()
}

// Helpers with no testing.TB in scope may panic.
func helperNoTB() {
	must.Do(nil)
}

func ExampleGet() {
	_ = must.Get(strconv.Atoi("1"))
}

func BenchmarkShadowed(b *testing.B) {
	{
		b := []byte{}
		must.Do(nil)
		_ = b
	}
	must.Do(nil)
}

func TestShadowed(t *testing.T) {
	{
		t := 1
		must.Do(nil) // want `use must.ForTest\(t\).Do instead of must.Do in tests \(t is shadowed here\)`
		_ = t
	}
	must.Do(nil) // want `use must.ForTest\(t\).Do instead of must.Do in tests$`
}

func TestShadowedInner(t *testing.T) {
	t.Run("x", func(tt *testing.T) {
		{
			tt := 1
			_ = tt
			must.Do(nil) // want `use must.ForTest\(t\).Do instead of must.Do in tests$`
		}
	})
}
