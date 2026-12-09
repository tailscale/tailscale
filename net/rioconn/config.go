// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package rioconn

import (
	"cmp"
	"errors"
	"math"
	"net/netip"
	"syscall"
)

const (
	// TODO(nickkhyl): Determine defaults automatically based on NIC and link properties.

	// RIO drops packets that arrive while there are no outstanding
	// receive requests, so this is all the receive buffering we get.
	defaultRXMemoryLimit = 8 << 20 // 8 MiB
	// Writes wait for a send request when all of them are in flight,
	// and drop packets only if none completes in a while, so less is needed.
	defaultTXMemoryLimit = 2 << 20 // 2 MiB
	// With USO, each send request is large enough for the maximum
	// offload size, so more is needed for a useful number of them.
	defaultTXMemoryLimitUSO = 8 << 20 // 8 MiB

	// defaultRXMaxPayloadLen and defaultTXMaxPayloadLen are the default sizes
	// of each receive and send request's data buffer. The smaller they are,
	// the more requests, and thus packets, fit within the memory limits.
	// They hold any packet sent over a link with the standard Ethernet MTU.
	defaultRXMaxPayloadLen = 1500
	defaultTXMaxPayloadLen = 1500

	// defaultMaxUSOOffloadSize is the default maximum offload size for USO.
	// It should be smaller than or equal to the typical hardware offload size
	// to avoid software fallback. Mellanox NICs typically support up to 64000.
	defaultMaxUSOOffloadSize = 64000

	// defaultMaxUROCoalesceSize is the default maximum coalesce size for URO.
	// It should be greater than or equal to the typical hardware offload size
	// to avoid software fallback. Mellanox NICs typically support up to 64000.
	defaultMaxUROCoalesceSize = math.MaxUint16
)

// Config holds configuration for a RIO connection, independent of the transport protocol.
type Config struct {
	control []func(network, address string, c syscall.RawConn) error
	rx      RxConfig
	tx      TxConfig
}

// Control invokes all control functions in the Config with the given
// network, address, and connection. A failure of one control function
// does not prevent the others from running. It returns an error if any
// control function fails.
func (c Config) Control(network string, address string, conn syscall.RawConn) error {
	var err []error
	for _, control := range c.control {
		if e := control(network, address, conn); e != nil {
			err = append(err, e)
		}
	}
	return errors.Join(err...)
}

// Rx returns the receive path configuration.
func (c Config) Rx() RxConfig {
	return c.rx
}

// Tx returns the transmit path configuration.
func (c Config) Tx() TxConfig {
	return c.tx
}

// RxConfig holds configuration for the receive path of a RIO connection.
type RxConfig struct {
	memoryLimit   uintptr // 0 means default
	maxPayloadLen uint16  // 0 means default
}

// MemoryLimit returns the maximum memory allowed for the receive path.
// Unless set with [RxMemoryLimit], it is a target rather than a hard limit.
func (o RxConfig) MemoryLimit() uintptr {
	return cmp.Or(o.memoryLimit, defaultRXMemoryLimit)
}

// ringSize returns the maximum size, in bytes, of a ring
// of receive requests with dataSize-byte data buffers.
func (o RxConfig) ringSize(dataSize uint16) uintptr {
	if o.memoryLimit != 0 {
		return o.memoryLimit
	}
	return preferredRequestRingSize(dataSize, defaultRXMemoryLimit)
}

// MaxPayloadLen returns the maximum number of bytes allowed in a
// single packet. Packets larger than this limit may be dropped.
func (o RxConfig) MaxPayloadLen() uint16 {
	return cmp.Or(o.maxPayloadLen, defaultRXMaxPayloadLen)
}

// TxConfig holds configuration for the transmit path of a RIO connection.
type TxConfig struct {
	memoryLimit        uintptr // 0 means default
	defaultMemoryLimit uintptr // 0 means [defaultTXMemoryLimit]
	maxPayloadLen      uint16  // 0 means default
	errorHandler       func(dst netip.AddrPort, err error)
}

// MemoryLimit returns the maximum memory allowed for the transmit path.
// Unless set with [TxMemoryLimit], it is a target rather than a hard limit,
// and is larger if USO is enabled.
func (o TxConfig) MemoryLimit() uintptr {
	return cmp.Or(o.memoryLimit, o.defaultMemoryLimit, defaultTXMemoryLimit)
}

// ringSize returns the maximum size, in bytes, of a ring
// of send requests with dataSize-byte data buffers.
func (o TxConfig) ringSize(dataSize uint16) uintptr {
	if o.memoryLimit != 0 {
		return o.memoryLimit
	}
	return preferredRequestRingSize(dataSize, cmp.Or(o.defaultMemoryLimit, defaultTXMemoryLimit))
}

// MaxPayloadLen returns the maximum number of bytes that may be sent
// in a single packet. Sending packets larger than this limit may fail.
func (o TxConfig) MaxPayloadLen() uint16 {
	return cmp.Or(o.maxPayloadLen, defaultTXMaxPayloadLen)
}

// UDPConfig holds configuration for a [UDPConn].
type UDPConfig struct {
	Config
	uso USOConfig
	uro UROConfig
}

// USO returns the UDP segmentation offload (USO) configuration.
func (o UDPConfig) USO() USOConfig {
	return o.uso
}

// URO returns the UDP receive segment coalescing offload (URO) configuration.
func (o UDPConfig) URO() UROConfig {
	return o.uro
}

// USOConfig holds the  UDP segmentation offload (USO) configuration.
type USOConfig struct {
	enabled        bool
	maxOffloadSize uint16 // 0 means default (i.e., [defaultMaxUSOOffloadSize])
	maxSegments    int    // 0 means no limit
}

// Enabled reports whether USO is enabled.
func (o USOConfig) Enabled() bool {
	return o.enabled
}

// MaxOffloadSize returns the maximum number of bytes that can be batched into a
// single send for UDP segmentation offload.
func (o USOConfig) MaxOffloadSize() uint16 {
	if !o.Enabled() {
		return 0
	}
	return cmp.Or(o.maxOffloadSize, defaultMaxUSOOffloadSize)
}

// MaxSegments returns the maximum number of packets that can be batched
// into a single send for UDP segmentation offload, or 0 if there is no limit
// other than [USOConfig.MaxOffloadSize].
func (o USOConfig) MaxSegments() int {
	if !o.Enabled() {
		return 1
	}
	return o.maxSegments
}

// UROConfig holds the UDP receive segment coalescing offload (URO) configuration.
type UROConfig struct {
	enabled         bool
	maxCoalesceSize uint16 // 0 means default (i.e., [defaultMaxUROCoalesceSize])
}

// Enabled reports whether URO is enabled.
func (o UROConfig) Enabled() bool {
	return o.enabled
}

// MaxCoalesceSize returns the maximum number of bytes from multiple packets
// that can be coalesced into a single receive buffer.
func (o UROConfig) MaxCoalesceSize() uint16 {
	if !o.Enabled() {
		return 0
	}
	return cmp.Or(o.maxCoalesceSize, defaultMaxUROCoalesceSize)
}
