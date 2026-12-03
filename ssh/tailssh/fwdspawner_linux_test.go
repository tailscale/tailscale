// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

package tailssh

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestFwdSpawnerGoDebugDisableTHP verifies that ssh-fwd-spawner sets
// VmFlags "nh" on its Go heap VMAs via GODEBUG=disablethp=1.
func TestFwdSpawnerGoDebugDisableTHP(t *testing.T) {
	if _, err := os.Stat("/proc/self/smaps"); err != nil {
		t.Skipf("/proc/self/smaps unavailable: %v", err)
	}
	if !kernelSupportsNoHugePage() {
		t.Skip("kernel does not support MADV_NOHUGEPAGE")
	}
	sc := startTestFwdSpawner(t)
	ctx, cancel := testCtx()
	defer cancel()
	if err := sc.Ping(ctx); err != nil {
		t.Fatalf("spawner Ping: %v", err)
	}
	assertGoHeapHasNoHugePage(t, "ssh-fwd-spawner", sc.Pid())
}

// TestFwdSpawnerScrubsStrayFdsAndIsolatesConcurrentOps injects a
// non-CLOEXEC pipe before spawning ssh-fwd-spawner and runs
// concurrent TCP dials. Every ssh-fwd child must receive only its
// declared descriptors {0, 1, 2, 3}.
func TestFwdSpawnerScrubsStrayFdsAndIsolatesConcurrentOps(t *testing.T) {
	var p [2]int
	if err := unix.Pipe(p[:]); err != nil {
		t.Fatalf("pipe: %v", err)
	}
	defer unix.Close(p[0])
	defer unix.Close(p[1])
	for _, fd := range p {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, 0); err != nil {
			t.Fatalf("clear FD_CLOEXEC: %v", err)
		}
	}
	strayTarget, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", p[0]))
	if err != nil {
		t.Fatalf("readlink stray pipe: %v", err)
	}

	dumpPath := filepath.Join(fwdTmpDir(t), "spawner-fwd-fds.dump")
	t.Setenv("TS_TEST_SSH_FWD_FDINFO", dumpPath)

	sc := startTestFwdSpawner(t)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	uid := uint32(os.Getuid())
	gid := uint32(os.Getgid())
	groups := intToU32s(testGroups(t))

	const n = 8
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			tc, err := sc.DialTCP(ctx, uid, gid, groups, ln.Addr().String())
			if err != nil {
				errs[i] = err
				return
			}
			tc.Close()
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
	}

	blocks := parseFDumpBlocks(t, dumpPath)
	if len(blocks) != n {
		t.Fatalf("got %d fd dump blocks, want %d", len(blocks), n)
	}
	for bi, blk := range blocks {
		for fd, entry := range blk {
			if entry.target == strayTarget {
				t.Fatalf("block %d: stray parent pipe %s leaked into ssh-fwd as fd %d", bi, strayTarget, fd)
			}
			// Inherited descriptors arrive without FD_CLOEXEC. Go runtime
			// epoll and netpoll descriptors carry FD_CLOEXEC.
			if fd > 3 && !entry.cloexec {
				t.Fatalf("block %d: unexpected inherited non-CLOEXEC fd %d -> %s (possible sibling op fd leak): %v", bi, fd, entry.target, blk)
			}
		}
		if _, ok := blk[3]; !ok {
			t.Fatalf("block %d: missing result socketpair fd 3: %v", bi, blk)
		}
	}
}

// TestFwdSpawnerEnvHygiene verifies that daemon environment variables such as
// NOTIFY_SOCKET and arbitrary secrets never reach ssh-fwd children spawned via
// ssh-fwd-spawner, and that ssh-fwd receives only the constant Go runtime vars.
func TestFwdSpawnerEnvHygiene(t *testing.T) {
	envDump := filepath.Join(t.TempDir(), "fwd-env.txt")
	t.Setenv("NOTIFY_SOCKET", "/tmp/tailscale-test-notify-sentinel")
	t.Setenv("TS_TEST_SECRET_CANARY", "do-not-leak")
	t.Setenv("TS_TEST_SSH_FWD_PREFIX", strings.Join([]string{
		"-test.run=^TestFwdSpawnerStallHelperProcess$",
		"-test.timeout=0",
		"--", "ssh-fwd-custom",
		"--test-mode=dump-env",
		"--test-aux=" + envDump,
	}, " "))

	sc := startTestFwdSpawner(t)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	ctx, cancel := testCtx()
	defer cancel()
	tc, err := sc.DialTCP(ctx, uint32(os.Getuid()), uint32(os.Getgid()), intToU32s(testGroups(t)), ln.Addr().String())
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	tc.Close()

	b, err := os.ReadFile(envDump)
	if err != nil {
		t.Fatalf("reading env dump: %v", err)
	}
	var got []string
	for line := range strings.SplitSeq(strings.TrimSpace(string(b)), "\n") {
		if line != "" {
			got = append(got, line)
		}
	}
	slices.Sort(got)
	want := []string{"GODEBUG=disablethp=1", "GOMAXPROCS=1"}
	if !slices.Equal(got, want) {
		t.Fatalf("ssh-fwd child env = %q, want %q", got, want)
	}
}

// TestFwdSpawnerCrossUIDConcurrent verifies under root that concurrent TCP
// dials for distinct UIDs through the single ssh-fwd-spawner each produce
// kernel sockets owned by the respective requested UID.
func TestFwdSpawnerCrossUIDConcurrent(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("requires root to test cross-UID socket ownership")
	}
	otherUID, otherGID := ensureFwdTestUser(t)
	sc := startTestFwdSpawner(t)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	type dialCase struct {
		uid    uint32
		gid    uint32
		groups []uint32
	}
	cases := []dialCase{
		{uid: 0, gid: 0, groups: []uint32{0}},
		{uid: uint32(otherUID), gid: uint32(otherGID), groups: []uint32{uint32(otherGID)}},
		{uid: 0, gid: 0, groups: []uint32{0}},
		{uid: uint32(otherUID), gid: uint32(otherGID), groups: []uint32{uint32(otherGID)}},
	}

	conns := make([]*net.TCPConn, len(cases))
	errs := make([]error, len(cases))
	var wg sync.WaitGroup
	for i, tc := range cases {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			c, err := sc.DialTCP(ctx, tc.uid, tc.gid, tc.groups, ln.Addr().String())
			if err != nil {
				errs[i] = err
				return
			}
			conns[i] = c
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("case %d (uid %d): %v", i, cases[i].uid, err)
		}
		defer conns[i].Close()
	}

	wantByPort := make(map[string]int, len(cases))
	for i, c := range conns {
		wantByPort[c.LocalAddr().String()] = int(cases[i].uid)
	}
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(10 * time.Second))
	for range cases {
		svc, err := ln.Accept()
		if err != nil {
			t.Fatalf("Accept: %v", err)
		}
		defer svc.Close()
		wantUID, ok := wantByPort[svc.RemoteAddr().String()]
		if !ok {
			t.Fatalf("unexpected remote addr %s", svc.RemoteAddr())
		}
		gotUID, inode, err := tcpPeerSocketOwner(svc)
		if err != nil || gotUID != wantUID || inode == "0" {
			t.Errorf("peer %s: socket UID = %d, inode = %q, err = %v; want UID %d", svc.RemoteAddr(), gotUID, inode, err, wantUID)
		}
	}
}
