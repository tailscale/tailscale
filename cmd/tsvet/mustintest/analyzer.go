// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package mustintest checks that test code uses must.ForTest instead of the
// package-level must.Do, must.Get, and must.Get2 functions.
//
// The package-level functions in tailscale.com/util/must panic on error,
// which aborts the whole test binary. must.ForTest(t) returns equivalents
// that call t.Fatal instead, so only the failing test is affected.
//
// Only files whose names end in "_test.go" are checked, and only calls made
// inside a function that has a testing.TB-like parameter (a *testing.T,
// *testing.F, testing.TB, or testenv.TB) in scope (excludes `testing.B`).
// Package-level initializers, Example functions, and helpers without such a
// parameter are not reported, since there is no test to fail instead.
package mustintest

import (
	"fmt"
	"go/ast"
	"go/types"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/ast/inspector"
)

// Analyzer reports uses of must.Do, must.Get, and must.Get2 in test files.
var Analyzer = &analysis.Analyzer{
	Name:     "mustintest",
	Doc:      "check that test code uses must.ForTest instead of must.Do, must.Get, or must.Get2",
	Requires: []*analysis.Analyzer{inspect.Analyzer},
	Run:      run,
}

const mustPkgPath = "tailscale.com/util/must"

func run(pass *analysis.Pass) (any, error) {
	insp := pass.ResultOf[inspect.Analyzer].(*inspector.Inspector)
	for cur := range insp.Root().Preorder((*ast.File)(nil)) {
		f := cur.Node().(*ast.File)
		if !strings.HasSuffix(pass.Fset.File(f.Pos()).Name(), "_test.go") {
			continue
		}
		// Check identifiers rather than selector expressions so that
		// dot-imports and function values (e.g. f := must.Get) are caught too.
		for c := range cur.Preorder((*ast.Ident)(nil)) {
			id := c.Node().(*ast.Ident)
			if !isDisallowed(pass.TypesInfo.Uses[id]) {
				continue
			}
			tb, shadowed := enclosingTB(pass, c, id)
			if tb == "" {
				continue
			}
			msg := ""
			if shadowed {
				msg = fmt.Sprintf(" (%s is shadowed here)", tb)
			}
			pass.Reportf(id.Pos(), "use must.ForTest(%s).%s instead of must.%s in tests%s", tb, id.Name, id.Name, msg)
		}
	}
	return nil, nil
}

// enclosingTB returns the name of the innermost testing.TB-like parameter of
// a function enclosing c that is visible at id, or "" if there is none.
// If every such parameter is shadowed at id, it returns the innermost one's
// name and shadowed=true.
func enclosingTB(pass *analysis.Pass, c inspector.Cursor, id *ast.Ident) (name string, shadowed bool) {
	info := pass.TypesInfo
	scope := pass.Pkg.Scope().Innermost(id.Pos())
	for fc := range c.Enclosing((*ast.FuncDecl)(nil), (*ast.FuncLit)(nil)) {
		var ft *ast.FuncType
		switch n := fc.Node().(type) {
		case *ast.FuncDecl:
			ft = n.Type
		case *ast.FuncLit:
			ft = n.Type
		}
		for _, field := range ft.Params.List {
			if !isTB(info.TypeOf(field.Type)) {
				continue
			}
			for _, pn := range field.Names {
				if pn.Name == "_" {
					continue
				}
				if scope != nil {
					if _, obj := scope.LookupParent(pn.Name, id.Pos()); obj == info.Defs[pn] {
						return pn.Name, false
					}
				}
				if name == "" {
					name = pn.Name
				}
			}
		}
	}
	return name, name != ""
}

// isTB reports whether t is *testing.T, *testing.F, testing.TB,
// or testenv.TB.
func isTB(t types.Type) bool {
	if p, ok := t.(*types.Pointer); ok {
		n, ok := p.Elem().(*types.Named)
		if !ok || n.Obj().Pkg() == nil || n.Obj().Pkg().Path() != "testing" {
			return false
		}
		switch n.Obj().Name() {
		case "T", "F":
			return true
		}
		return false
	}
	n, ok := t.(*types.Named)
	if !ok || n.Obj().Pkg() == nil || n.Obj().Name() != "TB" {
		return false
	}
	switch n.Obj().Pkg().Path() {
	case "testing", "tailscale.com/util/testenv":
		return true
	}
	return false
}

// isDisallowed reports whether obj is a disallowed call to a package-level
// function in tailscale.com/util/must. The only allowed package-level function
// in tailscale.com/util/must is "ForTest".
func isDisallowed(obj types.Object) bool {
	fn, ok := obj.(*types.Func)
	if !ok {
		return false
	}
	fn = fn.Origin()
	if fn.Pkg() == nil || fn.Pkg().Path() != mustPkgPath {
		return false
	}
	if fn.Signature().Recv() != nil {
		return false // a method, e.g. must.ForTest(t).Get
	}
	return fn.Name() != "ForTest"
}
