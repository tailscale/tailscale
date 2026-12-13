// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows && !(386 || arm)

package dns

// dnsSettings mirrors Win32 DNS_SETTINGS (version 1) from netioapi.h on 64-bit
// Windows (sizeof == 40).
type dnsSettings struct {
	Version    uint32
	_          uint32
	Flags      uint64
	Hostname   *uint16
	Domain     *uint16
	SearchList *uint16
}
