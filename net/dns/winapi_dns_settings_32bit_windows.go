// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows && (386 || arm)

package dns

// dnsSettings mirrors Win32 DNS_SETTINGS (version 1) from netioapi.h on 32-bit
// Windows (sizeof == 32). The explicit 4-byte padding after Version ensures
// Flags is 8-byte aligned, and the trailing pad matches MSVC's 8-byte struct
// tail padding from ULONG64 Flags.
type dnsSettings struct {
	Version    uint32
	_          uint32
	Flags      uint64
	Hostname   *uint16
	Domain     *uint16
	SearchList *uint16
	_          uint32
}
