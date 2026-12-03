// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package jsonduration reports JSON-tagged time.Duration struct fields.
//
// Go 1.27's encoding/json/v2 rejects the `format` tag option that json/v2
// previously used for durations, so JSON durations must instead use a
// tailscale.com/types/jsonformat wrapper type, or be declared as
// jsonformat.DurationAsIntegerNanos (an alias for time.Duration) if they're
// only encoded by v1 encoding/json, as nanoseconds. See
// https://go.dev/issue/71631 and
// https://github.com/tailscale/tailscale/issues/20528.
package jsonduration

import (
	"go/ast"
	"go/types"
	"reflect"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/ast/inspector"
)

var Analyzer = &analysis.Analyzer{
	Name:     "jsonduration",
	Doc:      "report JSON-tagged time.Duration struct fields",
	Requires: []*analysis.Analyzer{inspect.Analyzer},
	Run:      run,
}

func run(pass *analysis.Pass) (any, error) {
	inspect := pass.ResultOf[inspect.Analyzer].(*inspector.Inspector)
	inspect.Preorder([]ast.Node{(*ast.StructType)(nil)}, func(n ast.Node) {
		st, ok := pass.TypesInfo.Types[n.(*ast.StructType)].Type.(*types.Struct)
		if !ok {
			return // type information may be incomplete
		}
		for i := range st.NumFields() {
			tag := reflect.StructTag(st.Tag(i)).Get("json")
			if tag == "" || tag == "-" {
				continue
			}
			f := st.Field(i)
			if isDuration(f.Type()) {
				pass.Reportf(f.Pos(), "field %q must use a tailscale.com/types/jsonformat wrapper type (e.g., jsonformat.DurationNano) instead of time.Duration, or jsonformat.DurationAsIntegerNanos if only encoded by v1 encoding/json; see https://go.dev/issue/71631 and tailscale/tailscale#20528", f.Name())
			}
		}
	})
	return nil, nil
}

// isDuration reports whether t is time.Duration or *time.Duration, other
// than as declared with the jsonformat.DurationAsIntegerNanos alias.
func isDuration(t types.Type) bool {
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	if a, ok := t.(*types.Alias); ok {
		obj := a.Obj()
		if obj.Pkg() != nil && obj.Pkg().Path() == "tailscale.com/types/jsonformat" && obj.Name() == "DurationAsIntegerNanos" {
			return false
		}
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok {
		return false
	}
	obj := named.Obj()
	return obj.Pkg() != nil && obj.Pkg().Path() == "time" && obj.Name() == "Duration"
}
