// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin && !ios

package tailssh

import (
	"errors"
	"io"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// socketpairCloseOnExec creates an AF_UNIX SOCK_STREAM socketpair and
// marks both ends FD_CLOEXEC while holding [syscall.ForkLock] for
// reading. Holding ForkLock prevents concurrent exec calls from
// inheriting either end.
func socketpairCloseOnExec() ([2]int, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return [2]int{}, err
	}
	for _, fd := range pair {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
			unix.Close(pair[0])
			unix.Close(pair[1])
			return [2]int{}, err
		}
	}
	return pair, nil
}

// readMsgUnixCloseOnExec reads one chunk and any SCM_RIGHTS descriptor
// sets from c. Darwin lacks MSG_CMSG_CLOEXEC. The non-blocking Recvmsg
// and FD_CLOEXEC updates run while holding [syscall.ForkLock] for
// reading inside RawConn.Read once c is readable, so concurrent exec
// calls cannot inherit received descriptors and ForkLock is never held
// while waiting for I/O.
func readMsgUnixCloseOnExec(c *net.UnixConn, buf, oob []byte) (n int, sets [][]int, err error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, nil, err
	}
	var rerr error
	var serr error
	cerr := raw.Read(func(fd uintptr) bool {
		syscall.ForkLock.RLock()
		var oobn, flags int
		for {
			n, oobn, flags, _, rerr = unix.Recvmsg(int(fd), buf, oob, 0)
			if errors.Is(rerr, syscall.EINTR) {
				continue
			}
			break
		}
		if errors.Is(rerr, syscall.EAGAIN) || errors.Is(rerr, syscall.EWOULDBLOCK) {
			syscall.ForkLock.RUnlock()
			return false
		}
		if rerr == nil {
			sets, serr = recvFdSets(oob[:oobn], flags)
		}
		syscall.ForkLock.RUnlock()
		return true
	})
	if cerr != nil {
		return 0, nil, cerr
	}
	if rerr != nil {
		return 0, nil, rerr
	}
	if serr != nil {
		return 0, nil, serr
	}
	if n == 0 && len(sets) == 0 && len(buf) > 0 {
		return 0, nil, io.EOF
	}
	return n, sets, nil
}
