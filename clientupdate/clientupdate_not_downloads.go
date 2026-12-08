// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !((linux && !android) || windows)

package clientupdate

func distsignScheme() string {
	return ""
}

func (up *Updater) downloadURLToFile(pathSrc, fileDst string) (ret error) {
	panic("unreachable")
}
