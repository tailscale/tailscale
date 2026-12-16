// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package example2

import (
	"net/http"

	"tailscale.com/util/httpm"
)

// f imports httpm already, so its fix only replaces the constant. The
// net/http import stays, because the file still uses it for r.
func f(r *http.Request) {
	_ = httpm.GET
	_ = http.MethodHead // want `use httpm\.HEAD instead of http\.MethodHead`
	_ = r.Method         // a field of http.Request, not a constant
}
