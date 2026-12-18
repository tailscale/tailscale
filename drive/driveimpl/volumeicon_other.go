// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !darwin || ios

package driveimpl

import "tailscale.com/drive/driveimpl/dirfs"

func newDefaultVolumeIcon() *dirfs.VolumeIcon {
	return nil
}
