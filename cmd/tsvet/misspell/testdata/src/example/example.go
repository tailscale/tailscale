// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package example

// This is currenly wrong. // want `misspelling of "currently"`
var A int

// A comment that's fine,
// and one that isn't recieved well. // want `misspelling of "received"`
var B int

// The file was hardlinked, which is fine.
var C int
