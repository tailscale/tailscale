// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package timeequal defines an analyzer that reports == and != comparisons
// of [time.Time] values, which compare the location and monotonic clock
// reading in addition to the instant. Use [time.Time.Equal] instead.
package timeequal

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/ast/inspector"
)

// Analyzer reports == and != comparisons of time.Time values.
var Analyzer = &analysis.Analyzer{
	Name:     "timeequal",
	Doc:      "report == and != comparisons of time.Time values; use Time.Equal",
	Requires: []*analysis.Analyzer{inspect.Analyzer},
	Run:      run,
}

func run(pass *analysis.Pass) (any, error) {
	insp := pass.ResultOf[inspect.Analyzer].(*inspector.Inspector)
	insp.Preorder([]ast.Node{(*ast.BinaryExpr)(nil)}, func(n ast.Node) {
		be := n.(*ast.BinaryExpr)
		if be.Op != token.EQL && be.Op != token.NEQ {
			return
		}
		if !isTime(pass.TypesInfo.TypeOf(be.X)) || !isTime(pass.TypesInfo.TypeOf(be.Y)) {
			return
		}
		neg := ""
		if be.Op == token.NEQ {
			neg = "!"
		}
		pass.Reportf(be.OpPos, "use %sa.Equal(b) instead of %s to compare time.Time values", neg, be.Op)
	})
	return nil, nil
}

func isTime(t types.Type) bool {
	named, ok := t.(*types.Named)
	if !ok {
		return false
	}
	obj := named.Obj()
	return obj.Pkg() != nil && obj.Pkg().Path() == "time" && obj.Name() == "Time"
}
