// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build (linux || darwin || windows || freebsd) && !android && !ios && !ts_omit_mdnsrelay

package condregister

import _ "tailscale.com/feature/mdnsrelay"
