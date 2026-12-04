// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package deferrecover defines an analyzer that reports misuse of recover
// and of deferred function literals:
//
//   - "defer recover()", which doesn't stop a panic.
//   - recover called in a function literal that isn't deferred, where it
//     has no effect.
//   - deferred function literals that return values, which are discarded.
package deferrecover

import (
	"go/ast"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/ast/inspector"
)

// Analyzer reports misuse of recover and deferred function literals.
var Analyzer = &analysis.Analyzer{
	Name:     "deferrecover",
	Doc:      "report ineffective recover calls and deferred function literals with results",
	Requires: []*analysis.Analyzer{inspect.Analyzer},
	Run:      run,
}

func run(pass *analysis.Pass) (any, error) {
	insp := pass.ResultOf[inspect.Analyzer].(*inspector.Inspector)

	// deferred is the set of function literals that are called directly
	// by a defer statement.
	deferred := map[*ast.FuncLit]bool{}
	insp.Preorder([]ast.Node{(*ast.DeferStmt)(nil)}, func(n ast.Node) {
		call := n.(*ast.DeferStmt).Call
		if isRecover(pass, call) {
			pass.Reportf(call.Pos(), "defer recover() does not stop a panic; call recover inside a deferred function")
			return
		}
		lit, ok := ast.Unparen(call.Fun).(*ast.FuncLit)
		if !ok {
			return
		}
		deferred[lit] = true
		if lit.Type.Results == nil {
			return
		}
		ast.Inspect(lit.Body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.FuncLit:
				return false
			case *ast.ReturnStmt:
				if len(n.Results) > 0 {
					pass.Reportf(n.Pos(), "return values of a deferred function are discarded")
				}
			}
			return true
		})
	})

	insp.WithStack([]ast.Node{(*ast.CallExpr)(nil)}, func(n ast.Node, push bool, stack []ast.Node) bool {
		if !push || !isRecover(pass, n.(*ast.CallExpr)) {
			return true
		}
		// Find the innermost enclosing function. A recover in a named
		// function may be fine, as that function may itself be deferred.
		for i := len(stack) - 2; i >= 0; i-- {
			switch f := stack[i].(type) {
			case *ast.FuncDecl:
				return true
			case *ast.FuncLit:
				if !deferred[f] {
					pass.Reportf(n.Pos(), "recover has no effect outside a deferred function")
				}
				return true
			}
		}
		return true
	})
	return nil, nil
}

func isRecover(pass *analysis.Pass, call *ast.CallExpr) bool {
	id, ok := ast.Unparen(call.Fun).(*ast.Ident)
	if !ok {
		return false
	}
	b, ok := pass.TypesInfo.Uses[id].(*types.Builtin)
	return ok && b.Name() == "recover"
}
