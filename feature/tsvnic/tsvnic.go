// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

// Package tsvnic enables the experimental Windows driver.
package tsvnic

import (
	"github.com/tailscale/tsvnic-experiment/wgtun"
	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/windows"
	"tailscale.com/net/tstun"
	"tailscale.com/types/logger"
)

// instanceID identifies the device, so that Windows reuses
// its network interface and settings across restarts.
var instanceID = windows.GUID{
	Data1: 0xFC4CAFB3,
	Data2: 0x26BA,
	Data3: 0x4375,
	Data4: [8]byte{0x84, 0x50, 0x97, 0xFB, 0x42, 0xC2, 0x75, 0x31},
}

func init() {
	tstun.CreateTSVNIC.Set(createTUN)
}

func createTUN(logf logger.Logf, tunName string, mtu int) (tun.Device, error) {
	if err := wgtun.MaybeInstallDriver(); err != nil {
		return nil, err
	}
	dev, err := wgtun.NewTUN(logger.WithPrefix(logf, "tsvnic: "), "Tailscale Tunnel (Experimental)", &instanceID, mtu)
	if err != nil {
		return nil, err
	}
	return dev, nil
}
