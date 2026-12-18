// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build fips140v1.0

package key

func init() { isFIPS140v1 = true }
