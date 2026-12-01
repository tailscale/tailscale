// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package importalias defines an analyzer that requires certain packages to
// be imported under a specific name.
package importalias

import (
	"strconv"

	"golang.org/x/tools/go/analysis"
)

// Required maps import paths to the name they must be imported as.
var Required = map[string]string{
	// The package is named "ssh", which is easily confused with
	// golang.org/x/crypto/ssh.
	"github.com/tailscale/gliderssh": "gliderssh",
}

// Analyzer reports imports of packages in [Required] that don't use the
// required name.
var Analyzer = &analysis.Analyzer{
	Name: "importalias",
	Doc:  "require certain packages to be imported under a specific name",
	Run:  run,
}

func run(pass *analysis.Pass) (any, error) {
	for _, f := range pass.Files {
		for _, spec := range f.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				continue
			}
			want, ok := Required[path]
			if !ok {
				continue
			}
			if spec.Name == nil || spec.Name.Name != want {
				pass.Reportf(spec.Pos(), "import %q as %s", path, want)
			}
		}
	}
	return nil, nil
}
