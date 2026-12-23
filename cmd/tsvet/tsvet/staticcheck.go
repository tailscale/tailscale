// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsvet

import (
	"go/ast"
	"go/token"
	"strings"

	"golang.org/x/tools/go/analysis"
	"honnef.co/go/tools/analysis/lint"
	"honnef.co/go/tools/quickfix"
	"honnef.co/go/tools/simple"
	"honnef.co/go/tools/staticcheck"
	"honnef.co/go/tools/stylecheck"
	"honnef.co/go/tools/unused"
)

// staticcheckEnabled reports whether the staticcheck check with the given
// name (such as "SA1000") is enabled.
func staticcheckEnabled(name string) bool {
	switch name {
	case "SA1019", // using deprecated identifiers
		"SA2001", // empty critical section
		"SA9003", // empty if/else branch
		// SA4023 (comparison always/never true) misfires on cross-platform
		// code: per-GOOS stub functions that always return an error on the
		// GOOS being analyzed make correct nil checks look constant.
		"SA4023":
		return false
	case "S1028", // errors.New(fmt.Sprintf(...))
		"ST1000", // missing package docs
		"ST1001", // dot imports
		"ST1019", // duplicate imports
		"QF1004", // strings.Replace with n == -1
		"QF1006": // lift if+break into loop condition
		return true
	}
	return strings.HasPrefix(name, "SA") // SA checks are mostly real bugs
}

// staticcheckAnalyzers returns the enabled staticcheck analyzers.
func staticcheckAnalyzers() []*analysis.Analyzer {
	var as []*analysis.Analyzer
	for _, set := range [][]*lint.Analyzer{
		staticcheck.Analyzers,
		simple.Analyzers,
		stylecheck.Analyzers,
		quickfix.Analyzers,
	} {
		for _, a := range set {
			if staticcheckEnabled(a.Analyzer.Name) {
				as = append(as, a.Analyzer)
			}
		}
	}
	return append(as, u1000)
}

// u1000 reports the unused code found by [unused.Analyzer], which returns
// its results instead of reporting them.
//
// Code can be used only by files for other platforms, so U1000 runs on a
// package only for its home GOOS. See [isHomeGOOS].
var u1000 = &analysis.Analyzer{
	Name:     "U1000",
	Doc:      "report unused code",
	Requires: []*analysis.Analyzer{unused.Analyzer.Analyzer},
	Run: func(pass *analysis.Pass) (any, error) {
		if !isHomeGOOS(pass) {
			return nil, nil
		}
		files := map[string]*ast.File{}
		for _, f := range pass.Files {
			files[pass.Fset.Position(f.Pos()).Filename] = f
		}
		res := pass.ResultOf[unused.Analyzer.Analyzer].(unused.Result)
		for _, obj := range res.Unused {
			dp := obj.DisplayPosition
			f, ok := files[dp.Filename]
			if !ok {
				continue
			}
			tf := pass.Fset.File(f.Pos())
			pos := tf.LineStart(dp.Line) + token.Pos(dp.Column-1)
			pass.Reportf(pos, "%s %s is unused", obj.Kind, obj.Name)
		}
		return nil, nil
	},
}
