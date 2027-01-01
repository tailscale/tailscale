// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsweb

func addProfilingHandlers(d *DebugHandler) {
	// No pprof in wasm builds, pprof doesn't work and bloats the build.
}
