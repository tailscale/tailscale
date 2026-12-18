// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build (linux && !android) || freebsd || openbsd

package tailssh

import (
	"errors"
	"io"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// socketpairCloseOnExec creates an AF_UNIX SOCK_STREAM socketpair with
// FD_CLOEXEC set atomically at creation.
func socketpairCloseOnExec() ([2]int, error) {
	return unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
}

// readMsgUnixCloseOnExec reads one chunk and any SCM_RIGHTS descriptor
// sets from c. Received descriptors are marked FD_CLOEXEC atomically
// in the kernel via MSG_CMSG_CLOEXEC. Read deadlines on c are honored
// through RawConn.Read.
func readMsgUnixCloseOnExec(c *net.UnixConn, buf, oob []byte) (n int, sets [][]int, err error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, nil, err
	}
	var oobn, flags int
	var rerr error
	cerr := raw.Read(func(fd uintptr) bool {
		for {
			n, oobn, flags, _, rerr = unix.Recvmsg(int(fd), buf, oob, unix.MSG_CMSG_CLOEXEC)
			if errors.Is(rerr, syscall.EINTR) {
				continue
			}
			break
		}
		if errors.Is(rerr, syscall.EAGAIN) || errors.Is(rerr, syscall.EWOULDBLOCK) {
			return false
		}
		return true
	})
	if cerr != nil {
		return 0, nil, cerr
	}
	if rerr != nil {
		return 0, nil, rerr
	}
	sets, err = recvFdSets(oob[:oobn], flags)
	if err != nil {
		return 0, nil, err
	}
	if n == 0 && len(sets) == 0 && len(buf) > 0 {
		return 0, nil, io.EOF
	}
	return n, sets, nil
}
