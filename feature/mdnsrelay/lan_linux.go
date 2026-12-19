// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package mdnsrelay

import (
	"os"
	"path/filepath"
)

// sysClassNet is where Linux describes its network devices. It is a variable
// for tests.
var sysClassNet = "/sys/class/net"

// isEnslaved reports whether the interface is a port of a bridge (a Docker or
// libvirt veth, say) or a bond. Such a port isn't a network of its own: the
// bridge or the bond is, and carries the traffic of its ports. Relaying on
// both would deliver everything to the machines behind it twice.
func isEnslaved(name string) bool {
	for _, d := range []string{"brport", "bonding_slave"} {
		if fi, err := os.Stat(filepath.Join(sysClassNet, name, d)); err == nil && fi.IsDir() {
			return true
		}
	}
	return false
}
