// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

func TestBasePkgPath(t *testing.T) {
	tests := []struct {
		id      string
		pkgPath string
		want    string
	}{
		{
			id:      "example.com/foo",
			pkgPath: "example.com/foo",
			want:    "example.com/foo",
		},
		{
			id:      "example.com/foo [example.com/foo.test]",
			pkgPath: "example.com/foo",
			want:    "example.com/foo",
		},
		{
			id:      "example.com/foo_test [example.com/foo.test]",
			pkgPath: "example.com/foo_test",
			want:    "example.com/foo",
		},
		{
			id:      "example.com/foo.test",
			pkgPath: "example.com/foo.test",
			want:    "example.com/foo",
		},
		{
			id:      "example.com/foo_test",
			pkgPath: "example.com/foo_test",
			want:    "example.com/foo_test",
		},
		{
			id:      "example.com/foo_test_test [example.com/foo_test.test]",
			pkgPath: "example.com/foo_test_test",
			want:    "example.com/foo_test",
		},
		{
			id:      "example.com/helper [example.com/foo.test]",
			pkgPath: "example.com/helper",
			want:    "example.com/foo",
		},
	}
	for _, tc := range tests {
		pkg := &packages.Package{ID: tc.id, PkgPath: tc.pkgPath}
		if got := basePkgPath(pkg); got != tc.want {
			t.Errorf("basePkgPath(ID=%q, PkgPath=%q) = %q, want %q", tc.id, tc.pkgPath, got, tc.want)
		}
	}
}

func TestAffectedByTag(t *testing.T) {
	modDir := t.TempDir()
	files := map[string]string{
		"go.mod": "module example.com/mod\n\ngo 1.24\n",

		// leaf is directly tagged with mytag.
		"leaf/leaf_tagged.go":   "//go:build mytag\n\npackage leaf\n\nfunc Value() int { return 1 }\n",
		"leaf/leaf_untagged.go": "//go:build !mytag\n\npackage leaf\n\nfunc Value() int { return 0 }\n",

		// leaf2 is directly tagged with othertag for comma-separated tag tests.
		"leaf2/leaf2_tagged.go":   "//go:build othertag\n\npackage leaf2\n\nfunc Value() int { return 2 }\n",
		"leaf2/leaf2_untagged.go": "//go:build !othertag\n\npackage leaf2\n\nfunc Value() int { return 0 }\n",

		// direct imports leaf from non-test code.
		"direct/direct.go": "package direct\n\nimport \"example.com/mod/leaf\"\n\nfunc F() int { return leaf.Value() }\n",

		// inttest imports leaf only from an internal test file.
		"inttest/inttest.go":      "package inttest\n\nfunc F() int { return 1 }\n",
		"inttest/inttest_test.go": "package inttest\n\nimport (\n\t\"testing\"\n\t\"example.com/mod/leaf\"\n)\n\nfunc TestF(t *testing.T) { _ = leaf.Value() }\n",

		// exttest imports leaf only from an external test package.
		"exttest/exttest.go":      "package exttest\n\nfunc F() int { return 1 }\n",
		"exttest/exttest_test.go": "package exttest_test\n\nimport (\n\t\"testing\"\n\t\"example.com/mod/exttest\"\n\t\"example.com/mod/leaf\"\n)\n\nfunc TestF(t *testing.T) { _ = exttest.F() + leaf.Value() }\n",

		// transext imports direct (a transitive dep on leaf) only from an external test package.
		"transext/transext.go":      "package transext\n\nfunc F() int { return 1 }\n",
		"transext/transext_test.go": "package transext_test\n\nimport (\n\t\"testing\"\n\t\"example.com/mod/direct\"\n)\n\nfunc TestF(t *testing.T) { _ = direct.F() }\n",

		// onlyext has only an external test file (no non-test Go files) importing leaf.
		"onlyext/onlyext_test.go": "package onlyext_test\n\nimport (\n\t\"testing\"\n\t\"example.com/mod/leaf\"\n)\n\nfunc TestF(t *testing.T) { _ = leaf.Value() }\n",

		// cmdext is a main package whose package main_test imports leaf.
		"cmdext/main.go":      "package main\n\nfunc main() {}\n",
		"cmdext/main_test.go": "package main_test\n\nimport (\n\t\"testing\"\n\t\"example.com/mod/leaf\"\n)\n\nfunc TestMain(t *testing.T) { _ = leaf.Value() }\n",

		// taggedext has an external test file directly tagged with mytag and no other tests.
		"taggedext/taggedext.go":      "package taggedext\n\nfunc F() int { return 1 }\n",
		"taggedext/taggedext_test.go": "//go:build mytag\n\npackage taggedext_test\n\nimport \"testing\"\n\nfunc TestTagged(t *testing.T) {}\n",

		// taggedextboth has a mytag-constrained external test alongside an untagged external test.
		"taggedextboth/taggedextboth.go":        "package taggedextboth\n\nfunc F() int { return 1 }\n",
		"taggedextboth/taggedextboth_test.go":   "package taggedextboth_test\n\nimport \"testing\"\n\nfunc TestUntagged(t *testing.T) {}\n",
		"taggedextboth/taggedextboth_m_test.go": "//go:build mytag\n\npackage taggedextboth_test\n\nimport \"testing\"\n\nfunc TestTagged(t *testing.T) {}\n",

		// taggedextneg has an external test file directly tagged with !mytag.
		"taggedextneg/taggedextneg.go":      "package taggedextneg\n\nfunc F() int { return 1 }\n",
		"taggedextneg/taggedextneg_test.go": "//go:build !mytag\n\npackage taggedextneg_test\n\nimport \"testing\"\n\nfunc TestNeg(t *testing.T) {}\n",

		// exttest2 imports leaf2 from an external test package, so it is affected only by othertag.
		"exttest2/exttest2.go":      "package exttest2\n\nfunc F() int { return 2 }\n",
		"exttest2/exttest2_test.go": "package exttest2_test\n\nimport (\n\t\"testing\"\n\t\"example.com/mod/leaf2\"\n)\n\nfunc TestF(t *testing.T) { _ = leaf2.Value() }\n",

		// cyclepkg and cyclehelper form an external-test cycle where only cyclepkg's internal test imports leaf.
		"cyclepkg/cyclepkg.go":          "package cyclepkg\n\nfunc F() int { return 1 }\n",
		"cyclepkg/cyclepkg_int_test.go": "package cyclepkg\n\nimport \"example.com/mod/leaf\"\n\nvar _ = leaf.Value\n",
		"cyclepkg/cyclepkg_ext_test.go": "package cyclepkg_test\n\nimport (\n\t\"testing\"\n\t\"example.com/mod/cyclehelper\"\n)\n\nfunc TestCycle(t *testing.T) { _ = cyclehelper.G() }\n",
		"cyclehelper/cyclehelper.go":    "package cyclehelper\n\nimport \"example.com/mod/cyclepkg\"\n\nfunc G() int { return cyclepkg.F() }\n",

		// real_test is a normal package whose import path legitimately ends in _test.
		"real_test/real.go": "package real_test\n\nimport \"example.com/mod/leaf\"\n\nfunc F() int { return leaf.Value() }\n",

		// real_ext_test is a normal _test-suffixed package affected only via its external test.
		"real_ext_test/real.go":          "package real_ext_test\n\nfunc F() int { return 1 }\n",
		"real_ext_test/real_ext_test.go": "package real_ext_test_test\n\nimport (\n\t\"testing\"\n\t\"example.com/mod/leaf\"\n)\n\nfunc TestF(t *testing.T) { _ = leaf.Value() }\n",

		// cgopkg uses import "C" in a mytag-gated file (ignored under default
		// tags), and cgoactive uses import "C" in an active !mytag-gated file
		// (selected under default tags). Together with CC=/nonexistent-cc below,
		// these verify that both ignored and active cgo files are detected
		// without NeedCompiledGoFiles invoking cgo/gcc.
		"cgopkg/cgo.go":              "//go:build mytag\n\npackage cgopkg\n\n/*\nint fortytwo(void) { return 42; }\n*/\nimport \"C\"\n\nfunc Value() int { return int(C.fortytwo()) }\n",
		"cgopkg/nocgo.go":            "//go:build !mytag\n\npackage cgopkg\n\nfunc Value() int { return 0 }\n",
		"depofcgo/depofcgo.go":       "package depofcgo\n\nimport \"example.com/mod/cgopkg\"\n\nfunc F() int { return cgopkg.Value() }\n",
		"cgoactive/cgo.go":           "//go:build !mytag\n\npackage cgoactive\n\n/*\nint seven(void) { return 7; }\n*/\nimport \"C\"\n\nfunc Value() int { return int(C.seven()) }\n",
		"depofcgoact/depofcgoact.go": "package depofcgoact\n\nimport \"example.com/mod/cgoactive\"\n\nfunc F() int { return cgoactive.Value() }\n",

		// These packages are unrelated or depend only on packages whose tests (not library code) are affected.
		"unrelated/unrelated.go":           "package unrelated\n\nfunc F() int { return 1 }\n",
		"unrelated/huge.txt":               strings.Repeat("x", 100<<10) + "\n",
		"depofinttest/depofinttest.go":     "package depofinttest\n\nimport \"example.com/mod/inttest\"\n\nfunc F() int { return inttest.F() }\n",
		"depofexttest/depofexttest.go":     "package depofexttest\n\nimport \"example.com/mod/exttest\"\n\nfunc F() int { return exttest.F() }\n",
		"depoftaggedext/depoftaggedext.go": "package depoftaggedext\n\nimport \"example.com/mod/taggedext\"\n\nfunc F() int { return taggedext.F() }\n",
	}

	for rel, content := range files {
		full := filepath.Join(modDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	bin := filepath.Join(t.TempDir(), "listpkgs")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	buildCmd := exec.Command("go", "build", "-o", bin, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build listpkgs: %v\n%s", err, out)
	}

	fakeCC := filepath.Join(modDir, "nonexistent-cc-must-not-run")
	runListPkgs := func(t *testing.T, tags string) []string {
		t.Helper()
		cmd := exec.Command(bin, "--affected-by-tag="+tags, "./...")
		cmd.Dir = modDir
		// Force CC to a nonexistent absolute path so any regression that
		// re-enables go list -compiled=true (NeedCompiledGoFiles) fails.
		cmd.Env = append(os.Environ(), "CGO_ENABLED=1", "CC="+fakeCC)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("listpkgs --affected-by-tag=%s: %v\n%s", tags, err, out)
		}
		var got []string
		for line := range strings.SplitSeq(string(out), "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				got = append(got, line)
			}
		}
		slices.Sort(got)
		return got
	}

	t.Run("single_tag", func(t *testing.T) {
		got := runListPkgs(t, "mytag")
		want := []string{
			"example.com/mod/cgoactive",
			"example.com/mod/cgopkg",
			"example.com/mod/cmdext",
			"example.com/mod/cyclepkg",
			"example.com/mod/depofcgo",
			"example.com/mod/depofcgoact",
			"example.com/mod/direct",
			"example.com/mod/exttest",
			"example.com/mod/inttest",
			"example.com/mod/leaf",
			"example.com/mod/onlyext",
			"example.com/mod/real_ext_test",
			"example.com/mod/real_test",
			"example.com/mod/taggedext",
			"example.com/mod/taggedextboth",
			"example.com/mod/taggedextneg",
			"example.com/mod/transext",
		}
		if !slices.Equal(got, want) {
			t.Errorf("got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
		}
	})

	t.Run("comma_separated_tags", func(t *testing.T) {
		got := runListPkgs(t, "mytag,othertag")
		want := []string{
			"example.com/mod/cgoactive",
			"example.com/mod/cgopkg",
			"example.com/mod/cmdext",
			"example.com/mod/cyclepkg",
			"example.com/mod/depofcgo",
			"example.com/mod/depofcgoact",
			"example.com/mod/direct",
			"example.com/mod/exttest",
			"example.com/mod/exttest2",
			"example.com/mod/inttest",
			"example.com/mod/leaf",
			"example.com/mod/leaf2",
			"example.com/mod/onlyext",
			"example.com/mod/real_ext_test",
			"example.com/mod/real_test",
			"example.com/mod/taggedext",
			"example.com/mod/taggedextboth",
			"example.com/mod/taggedextneg",
			"example.com/mod/transext",
		}
		if !slices.Equal(got, want) {
			t.Errorf("got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
		}
	})
}
