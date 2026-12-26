// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin && !ios

package driveimpl

import (
	_ "embed"

	"tailscale.com/drive/driveimpl/dirfs"
)

//go:embed taildrive.icns
var defaultVolumeIcon []byte

func newDefaultVolumeIcon() *dirfs.VolumeIcon {
	return dirfs.NewVolumeIcon(defaultVolumeIcon)
}
