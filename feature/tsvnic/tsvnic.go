// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

// Package tsvnic enables the experimental Windows driver.
package tsvnic

import (
	"time"

	"github.com/tailscale/tsvnic-experiment/wgtun"
	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"tailscale.com/envknob"
	"tailscale.com/net/netmon"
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

// tapInstanceID identifies the device in TAP mode.
var tapInstanceID = windows.GUID{
	Data1: 0x6B0F1D2E,
	Data2: 0x3A57,
	Data3: 0x4C19,
	Data4: [8]byte{0x9E, 0x42, 0x5D, 0x70, 0xA8, 0x1B, 0xC6, 0x3F},
}

// useTAP makes tailscaled create a TAP (L2) device instead of a TUN (L3) one.
var useTAP = envknob.RegisterBool("TS_DEBUG_TSVNIC_TAP")

func init() {
	tstun.CreateTSVNIC.Set(createTUN)
}

func createTUN(logf logger.Logf, tunName string, mtu int) (tun.Device, error) {
	if err := wgtun.MaybeInstallDriver(); err != nil {
		return nil, err
	}
	if useTAP() {
		dev, err := wgtun.NewTAP(logger.WithPrefix(logf, "tsvnic: "), "Tailscale TAP (Experimental)", &tapInstanceID, mtu)
		if err != nil {
			return nil, err
		}
		setInterfaceProps(logf, dev.LUID())
		return dev, nil
	}
	dev, err := wgtun.NewTUN(logger.WithPrefix(logf, "tsvnic: "), "Tailscale Tunnel (Experimental)", &instanceID, mtu)
	if err != nil {
		return nil, err
	}
	setInterfaceProps(logf, dev.LUID())
	return dev, nil
}

// setInterfaceProps tells [netmon] which interface is ours.
// Unlike the Wintun one, it has neither a well-known GUID nor
// the name "Tailscale", so it would otherwise be taken for
// an interface of the system, and possibly for the default one.
func setInterfaceProps(logf logger.Logf, luid uint64) {
	// The interface shows up shortly after the adapter starts.
	for range 50 {
		iface, err := winipcfg.LUID(luid).Interface()
		if err == nil {
			netmon.SetTailscaleInterfaceProps(iface.Alias(), int(iface.InterfaceIndex))
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	logf("tsvnic: interface not found; it may be mistaken for the default one")
}
