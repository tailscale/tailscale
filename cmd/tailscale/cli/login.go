// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package cli

import (
	"context"

	"github.com/peterbourgon/ff/v3/ffcli"
)

var (
	loginArgs    upArgsT
	loginFlagSet = newUpFlagSet(effectiveGOOS(), &loginArgs, "login")
)

var loginCmd = &ffcli.Command{
	Name:       "login",
	ShortUsage: "tailscale login [flags]",
	ShortHelp:  "Log in to a Tailscale account",
	LongHelp: `"tailscale login" logs this machine in to your Tailscale network.
This command is currently in alpha and may change in the future.`,
	FlagSet: loginFlagSet,
	Exec: func(ctx context.Context, args []string) error {
		if err := localClient.SwitchToEmptyProfile(ctx); err != nil {
			return err
		}
		return runUp(ctx, "login", args, loginArgs, loginFlagSet)
	},
}
