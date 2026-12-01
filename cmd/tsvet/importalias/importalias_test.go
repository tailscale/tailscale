// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package importalias

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"
)

func TestAnalyzer(t *testing.T) {
	Required["example/lib"] = "goodname"
	analysistest.Run(t, analysistest.TestData(), Analyzer, "example")
}
