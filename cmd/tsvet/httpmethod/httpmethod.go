// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package httpmethod defines an analyzer that reports uses of net/http's
// MethodFoo constants, which should be the shorter names in
// [tailscale.com/util/httpm] instead. Each diagnostic suggests a fix that
// replaces the constant, and the first one in a file also adds the httpm
// import. The fix application machinery ("go vet -vettool -fix", and an
// editor's organize-imports) drops a net/http import that a fix strands.
package httpmethod

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"strconv"
	"strings"

	"golang.org/x/tools/go/analysis"
)

// httpmPath is the import path of the package whose constants should be
// used in place of net/http's.
const httpmPath = "tailscale.com/util/httpm"

// Analyzer reports uses of net/http's method constants.
var Analyzer = &analysis.Analyzer{
	Name: "httpmethod",
	Doc:  "report uses of net/http method constants; use tailscale.com/util/httpm instead",
	Run:  run,
}

func run(pass *analysis.Pass) (any, error) {
	for _, file := range pass.Files {
		// qual qualifies httpm constants in a fix: the name the file
		// imports httpm under (such as "httpm." or "alias."), "httpm."
		// for the import the fix adds, or "" for a dot import.
		httpmName := importName(file, httpmPath)
		qual := "httpm."
		switch httpmName {
		case ".":
			qual = ""
		case "":
			// Not imported. The first fix in the file adds the import.
		default:
			qual = httpmName + "."
		}

		var importAdded bool
		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			method, ok := strings.CutPrefix(sel.Sel.Name, "Method")
			if !ok || method == "" {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			pkgName, ok := pass.TypesInfo.Uses[id].(*types.PkgName)
			if !ok || pkgName.Imported().Path() != "net/http" {
				return true
			}
			name := strings.ToUpper(method)
			msg := fmt.Sprintf("use httpm.%s instead of %s.%s", name, id.Name, sel.Sel.Name)

			edits := []analysis.TextEdit{{
				Pos:     sel.Pos(),
				End:     sel.End(),
				NewText: []byte(qual + name),
			}}
			// Only the first fix in the file adds the import, so that
			// applying every fix together doesn't add it twice.
			if httpmName == "" && !importAdded {
				importAdded = true
				edits = append(edits, addImport(file)...)
			}
			pass.Report(analysis.Diagnostic{
				Pos:            sel.Pos(),
				End:            sel.End(),
				Message:        msg,
				SuggestedFixes: []analysis.SuggestedFix{{Message: msg, TextEdits: edits}},
			})
			return true
		})
	}
	return nil, nil
}

// importName returns the name the file imports path under: the alias if it
// has one, the package's own name otherwise. It returns "" if the file
// doesn't import path, or imports it blank.
func importName(file *ast.File, path string) string {
	for _, spec := range file.Imports {
		if p, err := strconv.Unquote(spec.Path.Value); err == nil && p == path {
			if spec.Name == nil {
				return "httpm"
			}
			if spec.Name.Name != "_" {
				return spec.Name.Name
			}
		}
	}
	return ""
}

// addImport returns an edit that adds an import of httpm to the file,
// inserted the way x/tools' modernize fixes insert imports: at the end of
// the file's grouped import declaration, or as a new import declaration
// before the first declaration when there is none. goimports regroups it
// if the file has no tailscale group.
func addImport(file *ast.File) []analysis.TextEdit {
	if len(file.Decls) > 0 {
		if gd, ok := file.Decls[0].(*ast.GenDecl); ok && gd.Tok == token.IMPORT && gd.Rparen.IsValid() {
			return []analysis.TextEdit{{
				Pos:     gd.Rparen,
				End:     gd.Rparen,
				NewText: []byte("\t" + strconv.Quote(httpmPath) + "\n"),
			}}
		}
	}
	return []analysis.TextEdit{{
		Pos:     insertPos(file),
		End:     insertPos(file),
		NewText: []byte("import " + strconv.Quote(httpmPath) + "\n\n"),
	}}
}

// insertPos returns the position before the first declaration of the
// file, including its doc comment, or the end of the file if it has none.
func insertPos(file *ast.File) token.Pos {
	if len(file.Decls) == 0 {
		return file.FileEnd
	}
	before := file.Decls[0].Pos()
	switch d := file.Decls[0].(type) {
	case *ast.GenDecl:
		if d.Doc != nil {
			before = d.Doc.Pos()
		}
	case *ast.FuncDecl:
		if d.Doc != nil {
			before = d.Doc.Pos()
		}
	}
	return before
}
