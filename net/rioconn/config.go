// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package rioconn

import (
	"cmp"
	"errors"
	"net/netip"
	"syscall"
)

const (
	// TODO(nickkhyl): Determine defaults automatically based on NIC and link properties.

	// RIO drops packets that arrive while there are no outstanding
	// receive requests, so this is all the receive buffering we get.
	defaultRXMemoryLimit = 8 << 20 // 8 MiB
	// Sends block when all send requests are in flight, so less is needed.
	defaultTXMemoryLimit = 2 << 20 // 2 MiB

	// defaultRXMaxPayloadLen and defaultTXMaxPayloadLen are the default sizes
	// of each receive and send request's data buffer. The smaller they are,
	// the more requests, and thus packets, fit within the memory limits.
	// They hold any packet sent over a link with the standard Ethernet MTU.
	defaultRXMaxPayloadLen = 1500
	defaultTXMaxPayloadLen = 1500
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
	memoryLimit   uintptr // 0 means default
	maxPayloadLen uint16  // 0 means default
	errorHandler  func(dst netip.AddrPort, err error)
}

// MemoryLimit returns the maximum memory allowed for the transmit path.
// Unless set with [TxMemoryLimit], it is a target rather than a hard limit.
func (o TxConfig) MemoryLimit() uintptr {
	return cmp.Or(o.memoryLimit, defaultTXMemoryLimit)
}

// ringSize returns the maximum size, in bytes, of a ring
// of send requests with dataSize-byte data buffers.
func (o TxConfig) ringSize(dataSize uint16) uintptr {
	if o.memoryLimit != 0 {
		return o.memoryLimit
	}
	return preferredRequestRingSize(dataSize, defaultTXMemoryLimit)
}

// MaxPayloadLen returns the maximum number of bytes that may be sent
// in a single packet. Sending packets larger than this limit may fail.
func (o TxConfig) MaxPayloadLen() uint16 {
	return cmp.Or(o.maxPayloadLen, defaultTXMaxPayloadLen)
}

// UDPConfig holds configuration for a [UDPConn].
type UDPConfig struct {
	Config
}
