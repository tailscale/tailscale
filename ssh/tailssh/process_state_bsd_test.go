// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build freebsd || openbsd

package tailssh

import (
	"bytes"
	"os/exec"
	"strconv"

	"golang.org/x/sys/unix"
)

// pidGone reports whether pid is absent or a zombie.
//
// It asks ps for the process state, since x/sys/unix has no kinfo_proc
// decoding for these platforms.
func pidGone(pid int) bool {
	out, err := exec.Command("ps", "-o", "state=", "-p", strconv.Itoa(pid)).Output()
	state := bytes.TrimSpace(out)
	if err != nil || len(state) == 0 {
		return unix.Kill(pid, 0) == unix.ESRCH
	}
	return state[0] == 'Z'
}
