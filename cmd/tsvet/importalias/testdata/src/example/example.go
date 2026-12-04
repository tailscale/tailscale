// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package example

import (
	"example/lib"         // want `import "example/lib" as goodname`
	badname "example/lib" // want `import "example/lib" as goodname`
	goodname "example/lib"
)

var _, _, _ = lib.X, goodname.X, badname.X
