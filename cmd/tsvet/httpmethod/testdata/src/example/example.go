// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package example

import (
	"net/http"
	wsshttp "net/http"
)

// fakeHTTP has fields with the names of net/http's constants, to check
// that the analyzer only reports selectors on the net/http package.
type fakeHTTP struct {
	Method    string
	MethodGet string
}

func methods(r *http.Request) {
	_ = http.MethodGet     // want `use httpm\.GET instead of http\.MethodGet`
	_ = wsshttp.MethodHead // want `use httpm\.HEAD instead of wsshttp\.MethodHead`
	_ = "GET"              // a plain string is fine
	_ = r.Method           // a field of http.Request is fine

	var http fakeHTTP
	_ = http.MethodGet // a field of a local variable is fine
	_ = http.Method   // likewise, and not a Method constant at all
}
