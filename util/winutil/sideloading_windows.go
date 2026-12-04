// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package winutil

import (
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	regSideloadingPolicy = `SOFTWARE\Policies\Microsoft\Windows\Appx`
	regSideloadingLocal  = `SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock`
)

// GetSideloadingState returns the current [SideloadingState].
func GetSideloadingState() SideloadingState {
	_, _, build := windows.RtlGetNtVersionNumbers()
	return SideloadingState{
		Build:                     build,
		PolicyAllowAllTrustedApps: sideloadingSetting(regSideloadingPolicy, "AllowAllTrustedApps"),
		PolicyDevMode:             sideloadingSetting(regSideloadingPolicy, "AllowDevelopmentWithoutDevLicense"),
		LocalAllowAllTrustedApps:  sideloadingSetting(regSideloadingLocal, "AllowAllTrustedApps"),
		LocalDevMode:              sideloadingSetting(regSideloadingLocal, "AllowDevelopmentWithoutDevLicense"),
	}
}

func sideloadingSetting(subKey, name string) *uint32 {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, subKey, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer key.Close()

	val, _, err := key.GetIntegerValue(name)
	if err != nil {
		return nil
	}
	return new(uint32(val))
}
