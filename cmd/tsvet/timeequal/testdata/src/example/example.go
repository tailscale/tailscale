// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package example

import "time"

type myTime time.Time

func f(a, b time.Time, pa, pb *time.Time, ma, mb myTime) {
	_ = a == b // want `use a.Equal\(b\) instead of ==`
	_ = a != b // want `use !a.Equal\(b\) instead of !=`
	_ = a.Equal(b)
	_ = pa == pb // pointer comparison is fine
	_ = ma == mb // different named type
}
