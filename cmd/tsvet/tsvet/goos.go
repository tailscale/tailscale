// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsvet

import (
	"bufio"
	"bytes"
	"go/build"
	"go/build/constraint"
	"path/filepath"
	"strings"

	"golang.org/x/tools/go/analysis"
)

// mainGOOSes are the GOOS values whose code is checked separately from
// "portable" code, which is code with no files specific to any of them.
var mainGOOSes = []string{"linux", "windows", "darwin"}

// isHome reports whether goos is a home GOOS for a package, where mentions
// reports whether any of the package's files (for any platform) is
// constrained by a build tag, either in its file name or in a //go:build
// line.
//
// A package's home GOOSes are those that its files mention. Packages
// mentioning none of [mainGOOSes] are portable and their home is linux.
func isHome(goos string, mentions func(tag string) bool) bool {
	if mentions(goos) {
		return true
	}
	if goos != "linux" {
		return false
	}
	for _, g := range mainGOOSes {
		if mentions(g) {
			return false
		}
	}
	return true
}

// isHomeGOOS reports whether the GOOS being analyzed is a home GOOS (see
// [isHome]) of the package being analyzed.
func isHomeGOOS(pass *analysis.Pass) bool {
	var names []string
	for _, f := range pass.Files {
		names = append(names, pass.Fset.Position(f.Pos()).Filename)
	}
	names = append(names, pass.OtherFiles...)
	names = append(names, pass.IgnoredFiles...)
	tags := map[string]bool{}
	for _, name := range names {
		if !strings.HasSuffix(name, ".go") {
			continue
		}
		src, err := pass.ReadFile(name)
		if err != nil {
			continue
		}
		addFileTags(tags, name, src)
	}
	return isHome(build.Default.GOOS, func(tag string) bool { return tags[tag] })
}

// addFileTags adds to tags the build tags that the Go file with the given
// name and contents mentions in its name or //go:build line.
func addFileTags(tags map[string]bool, name string, src []byte) {
	base := strings.TrimSuffix(filepath.Base(name), ".go")
	base = strings.TrimSuffix(base, "_test")
	if parts := strings.Split(base, "_"); len(parts) > 1 {
		n := len(parts)
		if knownOS[parts[n-1]] || knownArch[parts[n-1]] {
			tags[parts[n-1]] = true
			if n > 2 && knownArch[parts[n-1]] && knownOS[parts[n-2]] {
				tags[parts[n-2]] = true
			}
		}
	}
	s := bufio.NewScanner(bytes.NewReader(src))
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "//") {
			break // end of the header comments
		}
		if !constraint.IsGoBuild(line) {
			continue
		}
		expr, err := constraint.Parse(line)
		if err != nil {
			continue
		}
		expr.Eval(func(tag string) bool {
			tags[tag] = true
			return true
		})
	}
}

// knownOS and knownArch are the GOOS and GOARCH values recognized in file
// names, from go/build.
var (
	knownOS = set(
		"aix", "android", "darwin", "dragonfly", "freebsd", "hurd", "illumos",
		"ios", "js", "linux", "nacl", "netbsd", "openbsd", "plan9", "solaris",
		"wasip1", "windows", "zos",
	)
	knownArch = set(
		"386", "amd64", "amd64p32", "arm", "armbe", "arm64", "arm64be",
		"loong64", "mips", "mipsle", "mips64", "mips64le", "mips64p32",
		"mips64p32le", "ppc", "ppc64", "ppc64le", "riscv", "riscv64", "s390",
		"s390x", "sparc", "sparc64", "wasm",
	)
)

func set(vals ...string) map[string]bool {
	m := make(map[string]bool, len(vals))
	for _, v := range vals {
		m[v] = true
	}
	return m
}
