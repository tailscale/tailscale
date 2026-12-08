// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package example

import (
	"strconv"

	"tailscale.com/util/must"
)

// Non-test files may use the panicking functions.
var n = must.Get(strconv.Atoi("1"))

func init() {
	must.Do(nil)
	_, _ = must.Get2(1, 2, nil)
}
