// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package example

import (
	"time"

	"tailscale.com/types/jsonformat"
)

type T struct {
	A time.Duration  `json:"a"`          // want `field "A" must use a tailscale.com/types/jsonformat wrapper type`
	B *time.Duration `json:"b,omitzero"` // want `field "B" must use a tailscale.com/types/jsonformat wrapper type`
	C time.Duration  `json:"-"`
	D time.Duration
	E int                                `json:"e"`
	F jsonformat.DurationAsIntegerNanos  `json:"f"`
	G *jsonformat.DurationAsIntegerNanos `json:"g"`
}
