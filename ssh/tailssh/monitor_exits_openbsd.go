// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tailssh

import "golang.org/x/sys/unix"

// exitWatcher does nothing on OpenBSD, so a terminated session's exit
// is reported when its leader is reaped at the end of the grace period.
//
// TODO(bradfitz): OpenBSD's kqueue NOTE_EXIT also reports the wait
// status. Use monitor_exits_kqueue.go here once it is tested on OpenBSD.
type exitWatcher struct{}

func (*exitWatcher) watch(pid int)                    {}
func (*exitWatcher) drain(children map[int]*monChild) {}
func (*exitWatcher) close()                           {}

// zombieWaitStatus reports false. See [exitWatcher].
func zombieWaitStatus(pid int) (ws unix.WaitStatus, ok bool) {
	return 0, false
}
