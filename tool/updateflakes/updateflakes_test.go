// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRunUpdatesVendorAfterImportChange(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a shell wrapper for the Go command")
	}
	t.Setenv("GOROOT", runtime.GOROOT())
	t.Setenv("GOTOOLCHAIN", "local")
	t.Chdir(t.TempDir())

	write := func(name, contents string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(contents), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("tool/go", "#!/bin/sh\nexec \"$GOROOT/bin/go\" \"$@\"\n", 0755)
	write("go.mod", "module example.com/main\n\ngo 1.23\n\nrequire example.com/dep v0.0.0\nreplace example.com/dep => ./dep\n", 0644)
	write("go.sum", "", 0644)
	write("go.toolchain.rev", "rev\n", 0644)
	write("dep/go.mod", "module example.com/dep\n\ngo 1.23\n", 0644)
	write("dep/one/one.go", "package one\n", 0644)
	write("dep/two/two.go", "package two\n", 0644)
	write("main.go", "package main\nimport _ \"example.com/dep/one\"\nfunc main() {}\n", 0644)
	for _, name := range []string{flakeNixFile, shellNixFile} {
		write(name, cacheBustPrefix+" old\n", 0644)
	}
	if err := writeHashes(FlakeHashes{Toolchain: ToolchainHash{Rev: "rev", SRI: "unchanged"}}); err != nil {
		t.Fatal(err)
	}

	if err := run(); err != nil {
		t.Fatal(err)
	}
	before, err := loadHashes()
	if err != nil {
		t.Fatal(err)
	}

	write("main_test.go", "package main\nimport _ \"example.com/dep/two\"\n", 0644)
	if err := run(); err != nil {
		t.Fatal(err)
	}
	after, err := loadHashes()
	if err != nil {
		t.Fatal(err)
	}
	if after.Vendor.GoModSum != before.Vendor.GoModSum {
		t.Fatal("module fingerprint changed without changes to go.mod or go.sum")
	}
	if after.Vendor.SRI == before.Vendor.SRI {
		t.Fatal("vendor hash did not change after adding an import")
	}
	if after.Toolchain != before.Toolchain {
		t.Fatal("toolchain hash changed unexpectedly")
	}
	for _, name := range []string{flakeNixFile, shellNixFile} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), cacheBustPrefix+" "+after.Vendor.SRI) {
			t.Errorf("%s does not contain the new vendor hash", name)
		}
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	again, err := loadHashes()
	if err != nil {
		t.Fatal(err)
	}
	if again != after {
		t.Fatal("hashes changed on a repeat run with unchanged inputs")
	}
}
