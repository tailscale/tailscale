// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package deferrecover defines an analyzer that reports misuse of recover
// and of deferred function literals:
//
//   - "defer recover()", which doesn't stop a panic.
//   - recover called in a function literal that isn't deferred, where it
//     has no effect.
//   - deferred function literals that return values, which are discarded.
//
// A function literal assigned to a variable counts as deferred if the
// variable is ever deferred or is used other than by calling it (for
// example, returned), as it may then be deferred elsewhere.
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

	maybeDeferred := maybeDeferredVars(pass, insp)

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
				if !deferred[f] && !maybeDeferred[f] {
					pass.Reportf(n.Pos(), "recover has no effect outside a deferred function")
				}
				return true
			}
		}
		return true
	})
	return nil, nil
}

// maybeDeferredVars returns the set of function literals assigned to
// variables that might be deferred: variables that are deferred, or used
// other than by calling them, or not local variables, whose uses can't all
// be seen.
func maybeDeferredVars(pass *analysis.Pass, insp *inspector.Inspector) map[*ast.FuncLit]bool {
	lits := map[*types.Var][]*ast.FuncLit{} // variable → literals assigned to it
	binding := map[*ast.Ident]bool{}        // identifiers being assigned a literal
	bind := func(id *ast.Ident, rhs ast.Expr) {
		lit, ok := ast.Unparen(rhs).(*ast.FuncLit)
		if !ok {
			return
		}
		if v, ok := pass.TypesInfo.ObjectOf(id).(*types.Var); ok {
			lits[v] = append(lits[v], lit)
			binding[id] = true
		}
	}
	insp.Preorder([]ast.Node{(*ast.AssignStmt)(nil), (*ast.ValueSpec)(nil)}, func(n ast.Node) {
		switch n := n.(type) {
		case *ast.AssignStmt:
			if len(n.Lhs) != len(n.Rhs) {
				return
			}
			for i, lhs := range n.Lhs {
				if id, ok := lhs.(*ast.Ident); ok {
					bind(id, n.Rhs[i])
				}
			}
		case *ast.ValueSpec:
			if len(n.Names) != len(n.Values) {
				return
			}
			for i, id := range n.Names {
				bind(id, n.Values[i])
			}
		}
	})
	if len(lits) == 0 {
		return nil
	}

	// Uses of package-level variables, parameters, and results (which bare
	// returns use implicitly) can't all be seen.
	maybe := map[*types.Var]bool{}
	for v := range lits {
		if v.Parent() == nil || v.Parent() == v.Pkg().Scope() {
			maybe[v] = true
		}
	}
	insp.Preorder([]ast.Node{(*ast.FuncType)(nil)}, func(n ast.Node) {
		ft := n.(*ast.FuncType)
		for _, fl := range []*ast.FieldList{ft.Params, ft.Results} {
			if fl == nil {
				continue
			}
			for _, field := range fl.List {
				for _, name := range field.Names {
					if v, ok := pass.TypesInfo.Defs[name].(*types.Var); ok && lits[v] != nil {
						maybe[v] = true
					}
				}
			}
		}
	})
	insp.WithStack([]ast.Node{(*ast.Ident)(nil)}, func(n ast.Node, push bool, stack []ast.Node) bool {
		id := n.(*ast.Ident)
		if !push || binding[id] {
			return true
		}
		v, ok := pass.TypesInfo.Uses[id].(*types.Var)
		if !ok || lits[v] == nil {
			return true
		}
		call, ok := stack[len(stack)-2].(*ast.CallExpr)
		if !ok || call.Fun != id {
			maybe[v] = true // escapes
			return true
		}
		if d, ok := stack[len(stack)-3].(*ast.DeferStmt); ok && d.Call == call {
			maybe[v] = true
		}
		return true
	})

	ret := map[*ast.FuncLit]bool{}
	for v := range maybe {
		for _, lit := range lits[v] {
			ret[lit] = true
		}
	}
	return ret
}

func isRecover(pass *analysis.Pass, call *ast.CallExpr) bool {
	id, ok := ast.Unparen(call.Fun).(*ast.Ident)
	if !ok {
		return false
	}
	b, ok := pass.TypesInfo.Uses[id].(*types.Builtin)
	return ok && b.Name() == "recover"
}
