// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// This build constraint must match feature/ssh's own.

//go:build ((linux && !android) || (darwin && !ios) || freebsd || openbsd || plan9) && !ts_omit_ssh

package condregister

import _ "tailscale.com/feature/ssh"
