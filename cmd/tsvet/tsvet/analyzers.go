// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsvet

import (
	"slices"
	"strings"

	"github.com/breml/bidichk/pkg/bidichk"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/composite"
	"golang.org/x/tools/go/analysis/passes/deepequalerrors"
	"golang.org/x/tools/go/analysis/passes/modernize"
	"golang.org/x/tools/go/analysis/passes/nilness"
	"golang.org/x/tools/go/analysis/passes/reflectvaluecompare"
	"golang.org/x/tools/go/analysis/passes/scannererr"
	"golang.org/x/tools/go/analysis/passes/sortslice"
	"golang.org/x/tools/go/analysis/suite/vet"
	"gvisor.dev/gvisor/tools/checklocks"
	"tailscale.com/cmd/tsvet/deferrecover"
	"tailscale.com/cmd/tsvet/importalias"
	"tailscale.com/cmd/tsvet/jsonduration"
	"tailscale.com/cmd/tsvet/jsontags"
	"tailscale.com/cmd/tsvet/lowerell"
	"tailscale.com/cmd/tsvet/misspell"
	"tailscale.com/cmd/tsvet/mustintest"
	"tailscale.com/cmd/tsvet/subtestnames"
	"tailscale.com/cmd/tsvet/timeequal"
)

// Analyzers returns the analyzers that tsvet runs.
//
// The jsontags analyzer uses the allowlist and pure IsZero methods
// registered with that package.
func Analyzers() []*analysis.Analyzer {
	// Everything in the standard go vet suite except composites, which
	// objects to unkeyed literals of types like windows.TRUSTEE that are
	// clearer unkeyed, and scannererr, which has many existing reports
	// whose fixes would change error handling behavior.
	as := slices.DeleteFunc(slices.Clone(vet.Suite), func(a *analysis.Analyzer) bool {
		return a == composite.Analyzer || a == scannererr.Analyzer
	})
	as = append(as,
		deepequalerrors.Analyzer,
		modernize.AnyAnalyzer, // interface{} → any
		nilness.Analyzer,
		reflectvaluecompare.Analyzer,
		sortslice.Analyzer,

		bidichk.NewAnalyzer(),
		deferrecover.Analyzer,
		importalias.Analyzer,
		jsonduration.Analyzer,
		jsontags.Analyzer,
		lowerell.Analyzer,
		misspell.Analyzer,
		mustintest.Analyzer,
		subtestnames.Analyzer,
		timeequal.Analyzer,

		onlyAnnotated(checklocks.Analyzer),
	)
	return append(as, staticcheckAnalyzers()...)
}

// onlyAnnotated wraps the checklocks analyzer to report problems only in
// packages that have checklocks annotations. Other packages are still
// analyzed for the facts that annotated packages depend on.
func onlyAnnotated(a *analysis.Analyzer) *analysis.Analyzer {
	b := *a
	b.Run = func(pass *analysis.Pass) (any, error) {
		if !hasChecklocksAnnotation(pass) {
			p := *pass
			p.Report = func(analysis.Diagnostic) {}
			pass = &p
		}
		return a.Run(pass)
	}
	return &b
}

func hasChecklocksAnnotation(pass *analysis.Pass) bool {
	for _, f := range pass.Files {
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				if strings.Contains(c.Text, "+checklocks") {
					return true
				}
			}
		}
	}
	return false
}
