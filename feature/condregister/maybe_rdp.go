// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build ((linux && !android) || (darwin && !ios) || windows) && !ts_omit_rdp

package condregister

import _ "tailscale.com/feature/rdp"
