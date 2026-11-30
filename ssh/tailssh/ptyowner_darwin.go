// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin && !ios

package tailssh

import "tailscale.com/types/logger"

func fixupPTYOwner(string, *userMeta, logger.Logf) {}
