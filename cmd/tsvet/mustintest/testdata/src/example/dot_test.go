// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package example

import (
	"testing"

	. "tailscale.com/util/must"
)

func TestDot(t *testing.T) {
	Do(nil) // want `use must.ForTest\(t\).Do instead of must.Do in tests`
	ForTest(t).Do(nil)
}
