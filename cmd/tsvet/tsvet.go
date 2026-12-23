// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// The tsvet command runs Tailscale's static analysis checks: the go vet
// analyzers, staticcheck, checklocks, and our own analyzers.
//
// Run with no arguments from the root of the tailscale.com module, it checks
// the whole tree for linux, windows, and darwin by running "go vet" with
// itself as the vettool once per GOOS, and checks that all Go files are
// formatted. Use --goos to pick platforms:
//
//	./tool/go run ./cmd/tsvet --goos=windows
//
// It's much faster with TS_GO_NEXT=1 (as "make vet" and CI use) while the
// next toolchain is Go 1.28, whose "go vet" type checks dependencies instead
// of compiling them.
//
// See package [tailscale.com/cmd/tsvet/tsvet] for details.
package main

import (
	_ "embed"

	"tailscale.com/cmd/tsvet/jsontags"
	"tailscale.com/cmd/tsvet/tsvet"
)

//go:embed jsontags_allowlist
var jsontagsAllowlistSource string

func main() {
	jsontags.RegisterAllowlist(jsontags.ParseAllowlist(jsontagsAllowlistSource))
	jsontags.RegisterPureIsZeroMethods(jsontags.PureIsZeroMethodsInTailscaleModule)
	tsvet.Main()
}
