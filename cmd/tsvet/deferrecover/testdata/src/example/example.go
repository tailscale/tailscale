// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package example

func good() {
	defer func() {
		if r := recover(); r != nil {
			println(r)
		}
	}()
	defer handle()
}

// handle is fine: it may be deferred by its caller.
func handle() {
	recover()
}

func bad() {
	defer recover() // want `defer recover\(\) does not stop a panic`
	go func() {
		recover() // want `recover has no effect outside a deferred function`
	}()
	defer func() int {
		return 1 // want `return values of a deferred function are discarded`
	}()
	defer func() {
		_ = func() int { return 2 } // nested literal isn't deferred
	}()
}
