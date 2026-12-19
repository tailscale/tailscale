// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !linux

package mdnsrelay

// isEnslaved reports whether the interface is a port of a bridge or a bond.
// Only Linux tells us, and the case matters there.
func isEnslaved(string) bool { return false }
