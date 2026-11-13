// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package metrics

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// emptyPath is a NUL-terminated empty string, used as the path
// argument to statx with AT_EMPTY_PATH.
var emptyPath byte

// fdStatSize returns the stat size of the open file descriptor fd,
// without allocating.
//
// loong64 has no fstat system call, so syscall.Fstat is implemented
// there as statx with an empty path, and converting that path string
// to a NUL-terminated buffer allocates on every call. Make the statx
// system call directly instead.
func fdStatSize(fd int) (int64, error) {
	var st unix.Statx_t
	_, _, errno := unix.Syscall6(unix.SYS_STATX,
		uintptr(fd),
		uintptr(unsafe.Pointer(&emptyPath)),
		unix.AT_EMPTY_PATH,
		unix.STATX_SIZE,
		uintptr(unsafe.Pointer(&st)),
		0)
	if errno != 0 {
		return 0, errno
	}
	if st.Mask&unix.STATX_SIZE == 0 {
		return 0, unix.ENOSYS
	}
	return int64(st.Size), nil
}
