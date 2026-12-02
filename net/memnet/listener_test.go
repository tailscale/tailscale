// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package memnet

import (
	"context"
	"testing"
)

func TestListener(t *testing.T) {
	ln := Listen("srv.local")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return // closed
			}
			c.Close()
		}
	}()

	if c, err := ln.Dial(context.Background(), "tcp", "invalid"); err == nil {
		c.Close()
		t.Fatalf("dial to invalid address succeeded")
	}
	if c, err := ln.Dial(context.Background(), "udp", "srv.local"); err == nil {
		c.Close()
		t.Fatalf("dial with network udp succeeded")
	}
	for _, network := range []string{"tcp", "tcp4", "tcp6"} {
		c, err := ln.Dial(context.Background(), network, "srv.local")
		if err != nil {
			t.Fatalf("dial with network %s failed: %v", network, err)
		}
		c.Close()
	}
}
