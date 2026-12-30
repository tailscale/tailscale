// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build openharmony

package dnscache

// goosUsesSystemResolver reports that OpenHarmony must use the system
// (musl cgo) resolver. The system resolver returns the addresses
// provisioned by the network stack (on the Huawei emulator these are
// NAT-proxy IPs that are the only routable ones). It is a build-tagged
// constant because the openharmony Go fork reports runtime.GOOS as
// "linux" at runtime.
const goosUsesSystemResolver = true
