// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package integration

// Propagate the experimental tag when the harness builds daemon subprocesses.
const integrationBuildTags = "peerguard"
