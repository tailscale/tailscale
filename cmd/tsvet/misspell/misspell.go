// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package misspell defines an analyzer that reports commonly misspelled
// English words in comments.
package misspell

import (
	"go/ast"
	"go/token"
	"sync"

	"github.com/golangci/misspell"
	"golang.org/x/tools/go/analysis"
)

// ignore is the list of words that misspell wrongly considers misspelled.
var ignore = []string{
	"hardlinked", // not "hardline"
}

// Analyzer reports misspelled words in comments.
var Analyzer = &analysis.Analyzer{
	Name: "misspell",
	Doc:  "report commonly misspelled English words in comments",
	Run:  run,
}

var replacer = sync.OnceValue(func() *misspell.Replacer {
	r := misspell.New()
	r.RemoveRule(ignore)
	r.Compile()
	return r
})

func run(pass *analysis.Pass) (any, error) {
	r := replacer()
	for _, f := range pass.Files {
		if ast.IsGenerated(f) {
			continue
		}
		tf := pass.Fset.File(f.Pos())
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				_, diffs := r.Replace(c.Text)
				if len(diffs) == 0 {
					continue
				}
				startLine := tf.Line(c.Pos())
				for _, d := range diffs {
					pos := c.Pos()
					if d.Line > 1 {
						pos = tf.LineStart(startLine + d.Line - 1)
					}
					pos += token.Pos(d.Column)
					pass.Reportf(pos, "%q is a misspelling of %q", d.Original, d.Corrected)
				}
			}
		}
	}
	return nil, nil
}
