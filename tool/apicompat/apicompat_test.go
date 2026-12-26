package main

import (
	"go/types"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

func TestCollectImportPaths(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"go.mod":  "module example.com/m\n",
		"root.go": "package m\n",
		// Documented form: package doc, blank comment line, then the marker.
		"stable/a.go": "// Package stable is stable.\n//\n//apicompat:stable\npackage stable\n",
		// A space after // makes it an ordinary comment, not a directive.
		"spaced/a.go": "// apicompat:stable\npackage spaced\n",
		// Test files are not part of the package's API.
		"testonly/a.go":      "package testonly\n",
		"testonly/a_test.go": "//apicompat:stable\npackage testonly\n",
		// A blank line detaches the comment from the package clause.
		"detached/a.go": "//apicompat:stable\n\npackage detached\n",
		// Marker in one of several files is enough.
		"multi/a.go": "package multi\n",
		"multi/b.go": "//apicompat:stable\npackage multi\n",
		// Skipped trees.
		"internal/x/a.go": "//apicompat:stable\npackage x\n",
		"vendor/v/a.go":   "//apicompat:stable\npackage v\n",
		"testdata/t/a.go": "//apicompat:stable\npackage t\n",
		"nested/go.mod":   "module example.com/m/nested\n",
		"nested/a.go":     "//apicompat:stable\npackage nested\n",
	}
	for name, content := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o666); err != nil {
			t.Fatal(err)
		}
	}

	got, err := collectImportPaths(root)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"":         false,
		"stable":   true,
		"spaced":   false,
		"testonly": false,
		"detached": false,
		"multi":    true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("collectImportPaths:\n got %v\nwant %v", got, want)
	}
}

func TestNoLongerMarked(t *testing.T) {
	pkg := func() *packages.Package {
		return &packages.Package{PkgPath: "example.com/m/a", Name: "a", Types: types.NewPackage("example.com/m/a", "a")}
	}
	base := moduleInfo{modPath: "example.com/m", pkgPaths: map[string]bool{"a": true}, pkgs: []*packages.Package{pkg()}}
	release := moduleInfo{modPath: "example.com/m", pkgPaths: map[string]bool{"a": false}, pkgs: []*packages.Package{pkg()}}

	r := makeReleaseReport(base, release)
	if !r.haveIncompatibleChanges || r.isSuccessful() {
		t.Errorf("removing the marker should be an incompatible change; report:\n%s", r.String())
	}

	release.pkgPaths["a"] = true
	if r := makeReleaseReport(base, release); !r.isSuccessful() {
		t.Errorf("unchanged marked package should pass; report:\n%s", r.String())
	}
}

func TestDeletedPackage(t *testing.T) {
	base := moduleInfo{modPath: "example.com/m", pkgPaths: map[string]bool{"a": true}, pkgs: []*packages.Package{
		{PkgPath: "example.com/m/a", Name: "a", Types: types.NewPackage("example.com/m/a", "a")},
	}}
	release := moduleInfo{modPath: "example.com/m", pkgPaths: map[string]bool{}}

	r := makeReleaseReport(base, release)
	if !r.isSuccessful() || !strings.Contains(r.String(), "package deleted") {
		t.Errorf("deleting a marked package should pass with a note; report:\n%s", r.String())
	}
}
