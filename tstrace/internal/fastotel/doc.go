// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package fastotel has separate opensourcable OTEL components that we've
// created when needing to improve on the performance of OTEL std lib, for
// example its full-tree copying of spans when exporting as protobuf.
package fastotel
