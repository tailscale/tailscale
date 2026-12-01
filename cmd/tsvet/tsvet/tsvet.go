// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package tsvet implements the tsvet static analysis tool: the go vet
// analyzers, staticcheck, checklocks, and our own analyzers, run as a
// "go vet" vettool once per GOOS.
//
// It's a package so that other repos can build their own tool with the same
// policy plus their own analyzers, by calling [Main] from a main package.
// Each repo needs its own binary because "go vet" caches results by the
// vettool's build ID.
package tsvet

import (
	"os"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/unitchecker"
)

// Main runs tsvet with [Analyzers] plus the given extra analyzers.
//
// With no arguments, or with flags and package patterns, it checks the
// packages matching the patterns (default ./...) of the module in the
// current directory for each platform named by --goos, by running "go vet"
// with the current executable as the vettool, and checks that all Go files
// are formatted.
//
// When "go vet" invokes it as a vettool, it analyzes a single package.
//
// Main doesn't return.
func Main(extra ...*analysis.Analyzer) {
	if isVetTool(os.Args[1:]) {
		as := append(Analyzers(), extra...)
		for i, a := range as {
			as[i] = withIgnores(a)
		}
		unitchecker.Main(as...)
		os.Exit(0) // not reached
	}
	runDriver()
	os.Exit(0)
}

// isVetTool reports whether args are those of a "go vet" vettool
// invocation, which [unitchecker.Main] handles.
func isVetTool(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if args[0] == "-V=full" || args[0] == "-flags" {
		return true
	}
	return strings.HasSuffix(args[len(args)-1], ".cfg")
}
