// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package cli

import "github.com/peterbourgon/ff/v3/ffcli"

func init() {
	maybeNetworkCmd = func() *ffcli.Command { return networkCmd }
	statusCmd.FlagSet.StringVar(&statusArgs.profile, "profile", "", "attached profile ID or exact name (experimental)")
}
