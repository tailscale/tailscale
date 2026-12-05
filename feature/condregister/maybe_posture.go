// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !haiku && !ts_omit_posture

package condregister

import _ "tailscale.com/feature/posture"
