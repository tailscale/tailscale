// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package eventbuscheck

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"tailscale.com/version"
)

// skipIfRace skips the test in race builds, where concurrent type-checking
// trips a data race in go/types. See golang/go#81122.
func skipIfRace(t *testing.T) {
	if version.IsRace() {
		t.Skip("skipping in race builds; see golang/go#81122")
	}
}

// TestNoPointerValueMismatch checks that no event type in this module is used
// with the eventbus both by value and by pointer.
func TestNoPointerValueMismatch(t *testing.T) {
	skipIfRace(t)

	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	ms, err := Check(root, []string{"linux", "windows", "darwin"}, "./...")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		t.Error(m)
	}
}

func TestCheckTestdata(t *testing.T) {
	skipIfRace(t)
	ms, err := Check(".", []string{"linux"}, "./testdata/mixed")
	if err != nil {
		t.Fatal(err)
	}
	const pkg = "tailscale.com/util/eventbus/eventbuscheck/testdata/mixed."
	var got []string
	for _, m := range ms {
		got = append(got, m.Type)
		t.Logf("%v", m)
	}
	want := []string{
		pkg + "ExpectPtr",
		pkg + "InjectPtr",
		pkg + "PubBoth",
		pkg + "PubValueSubPtr",
	}
	if !slices.Equal(got, want) {
		t.Errorf("mismatched types:\n got %q\nwant %q", got, want)
	}
}

func TestStripFuncBodies(t *testing.T) {
	const src = `package p

type T struct {
	F func() int
}

var (
	v1 = func() int { return 1 }()
)

var v2 = func() int { return 2 }()

func bodyless(x int) int

func simple(x int) int {
	s := "{ not a brace }"
	_ = s
	return x + 1
} // trailing comment

func (T) method() struct {
	a int
} {
	return struct{ a int }{a: 1}
}

func ifaceRet() interface {
	M(struct{ x int })
} {
	return nil
}

func funcRet() func() struct{ a int } {
	return func() struct{ a int } { return struct{ a int }{} }
}

func generic[E interface{ ~int | ~string }](x E) E {
	return x
}

func init() {
	_ = v1
	_ = v2
}
`
	for _, repl := range []string{"", "{for{}}"} {
		got := string(stripFuncBodies([]byte(src), repl))
		fset := token.NewFileSet()
		if _, err := parser.ParseFile(fset, "test.go", got, 0); err != nil {
			t.Errorf("repl=%q: ParseFile failed: %v\noutput:\n%s", repl, err, got)
		}
		if strings.Contains(got, "not a brace") {
			t.Errorf("repl=%q: function body was not stripped:\n%s", repl, got)
		}
		if !strings.Contains(got, "return 1") || !strings.Contains(got, "return 2") {
			t.Errorf("repl=%q: var func literal was wrongly stripped:\n%s", repl, got)
		}
	}
}
