// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package s4u

import (
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestCreateJob(t *testing.T) {
	job, err := createJob()
	if err != nil {
		t.Fatalf("createJob: %v", err)
	}
	defer job.Close()

	var p runtime.Pinner
	defer p.Unpin()
	info := &windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	p.Pin(info)
	err = windows.QueryInformationJobObject(job.Handle(),
		windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(info)),
		uint32(unsafe.Sizeof(*info)), nil)
	if err != nil {
		t.Fatalf("QueryInformationJobObject: %v", err)
	}

	const want = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_BREAKAWAY_OK
	if got := info.BasicLimitInformation.LimitFlags; got != want {
		t.Errorf("LimitFlags = %#x; want %#x", got, want)
	}
}
