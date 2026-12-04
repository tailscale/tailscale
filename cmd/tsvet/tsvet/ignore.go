// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsvet

import (
	"go/token"
	"path/filepath"
	"strings"

	"golang.org/x/tools/go/analysis"
	"honnef.co/go/tools/analysis/facts/directives"
	"honnef.co/go/tools/analysis/lint"
)

// withIgnores returns a copy of a that drops diagnostics suppressed by
// lint:ignore and lint:file-ignore directives, as used by staticcheck. They
// work for all tsvet analyzers, named by their analyzer names:
//
//	//lint:ignore unsafeptr Windows handles aren't Go pointers.
func withIgnores(a *analysis.Analyzer) *analysis.Analyzer {
	b := *a
	b.Requires = append(append([]*analysis.Analyzer(nil), a.Requires...), directives.Analyzer)
	b.Run = func(pass *analysis.Pass) (any, error) {
		ignored := ignoredFunc(pass, a.Name)
		p := *pass
		p.Report = func(d analysis.Diagnostic) {
			if !ignored(d.Pos) {
				pass.Report(d)
			}
		}
		return a.Run(&p)
	}
	return &b
}

// ignoredFunc returns a func that reports whether a diagnostic from the
// named check at a position is suppressed by a lint directive. A
// lint:ignore directive applies to the line of the node it's attached to.
func ignoredFunc(pass *analysis.Pass, check string) func(token.Pos) bool {
	type fileLine struct {
		file string
		line int // or 0 for the whole file
	}
	ignored := map[fileLine]bool{}
	for _, d := range pass.ResultOf[directives.Analyzer].([]lint.Directive) {
		if (d.Command != "ignore" && d.Command != "file-ignore") || len(d.Arguments) < 2 {
			continue
		}
		if !matchesCheck(d.Arguments[0], check) {
			continue
		}
		p := pass.Fset.Position(d.Node.Pos())
		if d.Command == "file-ignore" {
			p.Line = 0
		}
		ignored[fileLine{p.Filename, p.Line}] = true
	}
	return func(pos token.Pos) bool {
		if len(ignored) == 0 {
			return false
		}
		p := pass.Fset.Position(pos)
		return ignored[fileLine{p.Filename, 0}] || ignored[fileLine{p.Filename, p.Line}]
	}
}

// matchesCheck reports whether the comma-separated list of check name
// patterns (such as "SA1000,ST*") matches check.
func matchesCheck(patterns, check string) bool {
	for pat := range strings.SplitSeq(patterns, ",") {
		if ok, _ := filepath.Match(strings.ToLower(pat), strings.ToLower(check)); ok {
			return true
		}
	}
	return false
}
