// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

package tailssh

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	gliderssh "github.com/tailscale/gliderssh"
	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

// TestNotifySocketDoesNotReachChildren runs a real session through a
// real monitor with NOTIFY_SOCKET set. The session child and the
// monitor must not hold the variable. Nothing may send a notification
// to the socket. The socket check is best effort, because it only
// observes the daemon-side loginctl probes, which run on Debian-family
// hosts. Hostinfo's TestLogindProbesDropSystemdServiceEnv pins the
// probe's own environment.
func TestNotifySocketDoesNotReachChildren(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "notify")
	ln, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sockPath, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	notifications := make(chan string, 16)
	go func() {
		for {
			b := make([]byte, 4096)
			n, rerr := ln.Read(b)
			if rerr != nil {
				return
			}
			select {
			case notifications <- string(b[:n]):
			default:
			}
		}
	}()

	// The daemon-side environment, as under a Type=notify systemd unit.
	t.Setenv("NOTIFY_SOCKET", sockPath)

	connCh := make(chan *conn, 1)
	addr := newMonitorSessionServer(t, func(c *conn, s gliderssh.Session) {
		select {
		case connCh <- c:
		default:
		}
		c.newSSHSession(s).run()
	})

	cl, err := gossh.Dial("tcp", addr, &gossh.ClientConfig{
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         15 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	s, err := cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var out sessTestBuffer
	s.Stdout = &out
	s.Stderr = &out
	if err := s.Run("echo ENV-BEGIN; env; echo ENV-END"); err != nil {
		t.Logf("session command: %v", err)
	}

	// The session child must not see the notify socket in its
	// environment.
	envOut := out.String()
	if !strings.Contains(envOut, "ENV-BEGIN") {
		t.Fatalf("no session output; got %q", envOut)
	}
	if strings.Contains(envOut, "NOTIFY_SOCKET=") {
		t.Errorf("session child environment contains NOTIFY_SOCKET:\n%s", envOut)
	}

	// The monitor process must not hold the daemon's systemd
	// service-instance variables either.
	var c *conn
	select {
	case c = <-connCh:
	case <-time.After(10 * time.Second):
		t.Fatal("session never started")
	}
	var mc *monitorClient
	deadline := time.Now().Add(10 * time.Second)
	for mc == nil {
		mc = c.connMonitorIfAny()
		if mc == nil {
			if time.Now().After(deadline) {
				t.Fatal("connection monitor never spawned")
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	monEnv, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", mc.Pid()))
	if err != nil {
		t.Fatalf("reading monitor (pid %d) environment: %v", mc.Pid(), err)
	}
	for _, kv := range strings.Split(string(monEnv), "\x00") {
		if strings.HasPrefix(kv, "NOTIFY_SOCKET=") {
			t.Errorf("ssh-monitor child environment contains %q", kv)
		}
	}

	// No child may send notifications to the notify socket.
	select {
	case n := <-notifications:
		t.Errorf("notification sent by a child process: %q", n)
	case <-time.After(2 * time.Second):
	}
}

// TestTHPChildHelperProcess is an opExec helper for
// TestGoDebugDisableTHPEffective. It prints the child's
// PR_GET_THP_DISABLE state and environment, then exits.
func TestTHPChildHelperProcess(t *testing.T) {
	for i, a := range os.Args {
		if a == "--" && i+1 < len(os.Args) && os.Args[i+1] == "print-thp-env" {
			v, err := unix.PrctlRetInt(unix.PR_GET_THP_DISABLE, 0, 0, 0, 0)
			if err != nil {
				fmt.Printf("THP=err:%v\n", err)
			} else {
				fmt.Printf("THP=%d\n", v)
			}
			for _, kv := range os.Environ() {
				fmt.Printf("ENV=%s\n", kv)
			}
			os.Exit(0)
		}
	}
}

func kernelSupportsNoHugePage() bool {
	b, err := unix.Mmap(-1, 0, os.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		return false
	}
	defer unix.Munmap(b)
	return unix.Madvise(b, unix.MADV_NOHUGEPAGE) == nil
}

// TestGoDebugDisableTHPEffective verifies that GODEBUG=disablethp=1
// sets VM_NOHUGEPAGE (VmFlags "nh") on ssh-monitor's Go heap VMAs and
// does not leak GODEBUG, GOMAXPROCS, or THP prctl state to opExec
// children. Upstream Go documents GODEBUG=disablethp as subject to
// future removal; see https://go.dev/issue/64332.
func TestGoDebugDisableTHPEffective(t *testing.T) {
	if _, err := os.Stat("/proc/self/smaps"); err != nil {
		t.Skipf("/proc/self/smaps unavailable: %v", err)
	}
	if !kernelSupportsNoHugePage() {
		t.Skip("kernel does not support MADV_NOHUGEPAGE")
	}

	parentTHP, thpErr := unix.PrctlRetInt(unix.PR_GET_THP_DISABLE, 0, 0, 0, 0)
	mc := startTestMonitor(t, os.Getuid(), os.Getgid(), testGroups(t))
	ctx, cancel := testCtx()
	defer cancel()
	if err := mc.Ping(ctx); err != nil {
		t.Fatalf("monitor Ping: %v", err)
	}
	assertGoHeapHasNoHugePage(t, "ssh-monitor", mc.Pid())

	out := runChild(t, mc, []string{
		monitorExe(t), "-test.run=^TestTHPChildHelperProcess$", "--", "print-thp-env",
	}, nil)
	var sawTHP bool
	for line := range strings.SplitSeq(out, "\n") {
		if val, ok := strings.CutPrefix(line, "THP="); ok {
			sawTHP = true
			if thpErr == nil {
				got, err := strconv.Atoi(val)
				if err != nil || got != parentTHP {
					t.Errorf("opExec child PR_GET_THP_DISABLE = %q (err %v), want parent value %d", val, err, parentTHP)
				}
			}
			continue
		}
		if kv, ok := strings.CutPrefix(line, "ENV="); ok {
			if strings.HasPrefix(kv, "GODEBUG=") || strings.HasPrefix(kv, "GOMAXPROCS=") {
				t.Errorf("opExec child inherited monitor runtime env: %q", kv)
			}
		}
	}
	if !sawTHP {
		t.Fatalf("opExec child did not report THP state; output:\n%s", out)
	}
}

// assertGoHeapHasNoHugePage checks /proc/<pid>/smaps for the "nh"
// VmFlag on pid's Go heap VMAs.
func assertGoHeapHasNoHugePage(t *testing.T, name string, pid int) {
	t.Helper()
	smapsPath := fmt.Sprintf("/proc/%d/smaps", pid)
	f, err := os.Open(smapsPath)
	if err != nil {
		t.Fatalf("open %s: %v", smapsPath, err)
	}
	defer f.Close()

	var (
		curHeader     string
		goHeapTotal   int
		goHeapWithNH  int
		seenGoAnonTag bool
	)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		// VMA header lines begin with "addr1-addr2 perms ...", never "Key:".
		if first, _, ok := strings.Cut(line, " "); ok && strings.Contains(first, "-") && !strings.Contains(first, ":") {
			curHeader = line
			if strings.Contains(curHeader, "[anon: Go:") {
				seenGoAnonTag = true
			}
			continue
		}
		flagsStr, ok := strings.CutPrefix(line, "VmFlags:")
		if !ok {
			continue
		}
		if strings.Contains(curHeader, "[anon: Go: heap]") {
			goHeapTotal++
			if slices.Contains(strings.Fields(flagsStr), "nh") {
				goHeapWithNH++
			}
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan %s: %v", smapsPath, err)
	}

	if !seenGoAnonTag {
		// Kernels without PR_SET_VMA_ANON_NAME (< 5.17) cannot distinguish
		// Go heap VMAs from runtime page-allocator metadata that sets nh
		// independently of GODEBUG=disablethp.
		t.Skipf("%s (pid %d): kernel does not expose [anon: Go: heap] VMA annotations in %s", name, pid, smapsPath)
	}
	if goHeapTotal == 0 {
		t.Fatalf("%s (pid %d): found Go VMA annotations in %s but zero [anon: Go: heap] VMAs", name, pid, smapsPath)
	}
	if goHeapWithNH != goHeapTotal {
		t.Fatalf("%s (pid %d): %d/%d [anon: Go: heap] VMAs have VmFlags 'nh' (VM_NOHUGEPAGE); "+
			"GODEBUG=disablethp=1 may have been removed or changed in this Go version (see go.dev/issue/64332)",
			name, pid, goHeapWithNH, goHeapTotal)
	}
	t.Logf("%s (pid %d): %d/%d [anon: Go: heap] VMAs have VmFlags 'nh'", name, pid, goHeapWithNH, goHeapTotal)
}
