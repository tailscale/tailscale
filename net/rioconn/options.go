// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package rioconn

import (
	"math"
	"net/netip"
	"syscall"
)

// Option is any option that can be applied to a RIO connection,
// independent of the transport protocol.
type Option interface {
	UDPOption
}

// UDPOption is any option that can be applied to a [UDPConn].
type UDPOption interface {
	applyUDP(*UDPConfig)
}

type option func(*Config)

func (o option) applyUDP(opts *UDPConfig) {
	o(&opts.Config)
}

// Control specifies an optional function that will be called after creating
// the network connection but before binding it to the operating system.
func Control(control func(network, address string, c syscall.RawConn) error) Option {
	return option(func(opts *Config) {
		if control != nil {
			opts.control = append(opts.control, control)
		}
	})
}

// RxMemoryLimit specifies the maximum memory to use for the receive path.
// If unset or set to zero, about 8 MiB is used. The memory holds a power-of-two
// number of receive requests, so less than the limit may be used.
func RxMemoryLimit(bytes uintptr) Option {
	return option(func(opts *Config) {
		opts.rx.memoryLimit = bytes
	})
}

// RxMaxPayloadLen specifies the maximum payload size, in bytes, accepted
// for a single received packet. Packets exceeding this limit may be dropped.
// If unset or set to zero, it defaults to 1500 bytes, which is enough
// for packets received over a link with the standard Ethernet MTU.
//
// Packets that arrive while all receive requests are in use are dropped,
// and each request reserves this many bytes out of [RxMemoryLimit],
// so do not set it higher than necessary.
func RxMaxPayloadLen(bytes uintptr) Option {
	return option(func(opts *Config) {
		opts.rx.maxPayloadLen = uint16(min(bytes, math.MaxUint16))
	})
}

// TxMemoryLimit specifies the maximum memory to use for the transmit path.
// If unset or set to zero, about 2 MiB is used, or about 8 MiB if USO is enabled.
// The memory holds a power-of-two number of send requests, so less than
// the limit may be used.
func TxMemoryLimit(bytes uintptr) Option {
	return option(func(opts *Config) {
		opts.tx.memoryLimit = bytes
	})
}

// TxMaxPayloadLen specifies the maximum payload size, in bytes, accepted
// for transmission in a single packet. Attempting to send packets exceeding
// this limit may fail. If unset or set to zero, it defaults to 1500 bytes,
// which is enough for packets sent over a link with the standard Ethernet MTU.
//
// Each send request reserves this many bytes out of [TxMemoryLimit],
// so do not set it higher than necessary.
func TxMaxPayloadLen(bytes uintptr) Option {
	return option(func(opts *Config) {
		opts.tx.maxPayloadLen = uint16(min(bytes, math.MaxUint16))
	})
}

// TxErrorHandler specifies an optional function that will be called when
// the system fails to send a packet after the write that queued it has returned,
// with the packet's destination and the error. Such errors are otherwise ignored.
//
// The function is called from a subsequent write with the connection's
// internal locks held, so it must not block or use the connection.
func TxErrorHandler(handler func(dst netip.AddrPort, err error)) Option {
	return option(func(opts *Config) {
		opts.tx.errorHandler = handler
	})
}

type udpOption func(*UDPConfig)

func (o udpOption) applyUDP(opts *UDPConfig) {
	o(opts)
}

// USO specifies whether UDP segmentation offload (USO) should be enabled.
// It stays disabled if the system does not support it,
// which the connection's [UDPConn.Config] then reflects.
func USO(enabled bool) UDPOption {
	return udpOption(func(opts *UDPConfig) {
		opts.uso.enabled = enabled
	})
}

// USOMaxOffloadSize specifies the maximum number of bytes that can be batched
// into a single send for UDP segmentation offload. It should not exceed the
// offload size supported by the hardware to avoid software fallback.
// If unset or set to zero, a default is used. It has no effect unless USO is enabled.
func USOMaxOffloadSize(bytes uintptr) UDPOption {
	return udpOption(func(opts *UDPConfig) {
		opts.uso.maxOffloadSize = uint16(min(bytes, math.MaxUint16))
	})
}

// USOMaxSegments specifies the maximum number of packets that can be batched
// into a single send for UDP segmentation offload. If unset or set to zero,
// only [USOMaxOffloadSize] limits it. It has no effect unless USO is enabled.
func USOMaxSegments(n int) UDPOption {
	return udpOption(func(opts *UDPConfig) {
		opts.uso.maxSegments = max(n, 0)
	})
}

// URO specifies whether UDP receive segment coalescing offload (URO) should be enabled.
// It stays disabled if the system does not support it,
// which the connection's [UDPConn.Config] then reflects.
func URO(enabled bool) UDPOption {
	return udpOption(func(opts *UDPConfig) {
		opts.uro.enabled = enabled
	})
}

// UROMaxCoalesceSize specifies the maximum number of bytes from multiple packets
// that can be coalesced into a single receive. If unset or set to zero,
// a default is used. It has no effect unless URO is enabled.
//
// Each receive request holds the larger of this and [RxMaxPayloadLen],
// so lowering both fits more requests within [RxMemoryLimit].
func UROMaxCoalesceSize(bytes uintptr) UDPOption {
	return udpOption(func(opts *UDPConfig) {
		opts.uro.maxCoalesceSize = uint16(min(bytes, math.MaxUint16))
	})
}
