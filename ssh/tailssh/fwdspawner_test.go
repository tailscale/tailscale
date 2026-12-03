// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build (linux && !android) || (darwin && !ios) || freebsd || openbsd

package tailssh

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
	"tailscale.com/net/memnet"
	"tailscale.com/tailcfg"
	testssh "tailscale.com/tempfork/sshtest/ssh"
	"tailscale.com/tstest"
)

var testFwdSpawnerPrefix = []string{"-test.run=^TestSSHFwdSpawnerHelperProcess$", "-test.timeout=0", "--", "ssh-fwd-spawner"}

// TestSSHFwdSpawnerHelperProcess is the self-exec entrypoint for
// ssh-fwd-spawner in tests.
func TestSSHFwdSpawnerHelperProcess(t *testing.T) {
	var args []string
	for i, a := range os.Args {
		if a == "--" && i+2 < len(os.Args) && os.Args[i+1] == "ssh-fwd-spawner" {
			args = os.Args[i+2:]
			break
		}
	}
	if args == nil {
		return
	}
	if err := beFwdSpawner(args); err != nil {
		fmt.Fprintln(os.Stderr, "ssh-fwd-spawner child:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

// TestFwdSpawnerStallHelperProcess is a test-only ssh-fwd helper
// selected via TS_TEST_SSH_FWD_PREFIX. In stall-on-addr mode it
// ignores SIGHUP, connects to the Unix socket at --test-aux, writes
// its PID, and blocks until killed when --addr matches the sentinel
// address. In dump-env mode it writes os.Environ to --test-aux before
// delegating to beFwdChild.
func TestFwdSpawnerStallHelperProcess(t *testing.T) {
	var mode, auxPath, stallAddr string
	var childArgs []string
	for i, a := range os.Args {
		if a == "--" && i+1 < len(os.Args) && os.Args[i+1] == "ssh-fwd-custom" {
			for _, arg := range os.Args[i+2:] {
				switch {
				case strings.HasPrefix(arg, "--test-mode="):
					mode = strings.TrimPrefix(arg, "--test-mode=")
				case strings.HasPrefix(arg, "--test-aux="):
					auxPath = strings.TrimPrefix(arg, "--test-aux=")
				case strings.HasPrefix(arg, "--test-stall-addr="):
					stallAddr = strings.TrimPrefix(arg, "--test-stall-addr=")
				default:
					childArgs = append(childArgs, arg)
				}
			}
			break
		}
	}
	if mode == "" {
		return
	}
	switch mode {
	case "stall-on-addr":
		for _, a := range childArgs {
			if a == "--addr="+stallAddr {
				signal.Ignore(syscall.SIGHUP)
				c, err := net.DialTimeout("unix", auxPath, 5*time.Second)
				if err != nil {
					os.Exit(3)
				}
				if _, err := fmt.Fprintf(c, "%d\n", os.Getpid()); err != nil {
					os.Exit(3)
				}
				// Stay alive until SIGKILLed; the kernel closes c on exit,
				// signaling death to the test without polling.
				var buf [1]byte
				_, _ = c.Read(buf[:])
				os.Exit(0)
			}
		}
	case "dump-env":
		data := strings.Join(os.Environ(), "\n") + "\n"
		if err := os.WriteFile(auxPath+".tmp", []byte(data), 0o600); err != nil {
			os.Exit(5)
		}
		if err := os.Rename(auxPath+".tmp", auxPath); err != nil {
			os.Exit(5)
		}
	case "linger-after-result":
		// Report PID over auxPath, deliver the real TCP dial result, then
		// linger (ignoring SIGHUP) until SIGKILLed to test post-result reaping.
		signal.Ignore(syscall.SIGHUP)
		sigConn, err := net.DialTimeout("unix", auxPath, 5*time.Second)
		if err != nil {
			os.Exit(6)
		}
		if _, err := fmt.Fprintf(sigConn, "%d\n", os.Getpid()); err != nil {
			os.Exit(6)
		}
		if err := beFwdChild(childArgs); err != nil {
			os.Exit(1)
		}
		var buf [1]byte
		_, _ = sigConn.Read(buf[:])
		os.Exit(0)
	}
	if err := beFwdChild(childArgs); err != nil {
		fmt.Fprintln(os.Stderr, "ssh-fwd-custom child:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func startTestFwdSpawner(t *testing.T) *fwdSpawnerClient {
	t.Helper()
	exe := makeExecutableReachable(t)
	if os.Getenv("TS_TEST_SSH_FWD_PREFIX") == "" {
		t.Setenv("TS_TEST_SSH_FWD_PREFIX", strings.Join(testFwdPrefix, " "))
	}
	tstest.Replace(t, &fwdSpawnerSpawnPrefix, testFwdSpawnerPrefix)
	sc, err := spawnFwdSpawner(exe)
	if err != nil {
		t.Fatalf("spawnFwdSpawner: %v", err)
	}
	t.Cleanup(func() {
		if err := sc.Close(); err != nil {
			t.Errorf("close fwd spawner: %v", err)
		}
	})
	return sc
}

// listenHelperSignal opens a Unix socket under a short, traversable
// temp dir (compatible with root-to-nonroot tests and Darwin's
// 104-byte sun_path limit) for real-time startup and exit signaling
// with TestFwdSpawnerStallHelperProcess.
func listenHelperSignal(t *testing.T) (*net.UnixListener, string) {
	t.Helper()
	sockPath := filepath.Join(fwdTmpDir(t), "sig.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sockPath, 0o666); err != nil {
		ln.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln, sockPath
}

// acceptHelperSignal blocks until the helper connects and reports its
// PID. The returned connection reaches EOF when the helper exits.
func acceptHelperSignal(t *testing.T, ln *net.UnixListener) (int, net.Conn) {
	t.Helper()
	if err := ln.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	c, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept helper signal: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("read helper PID: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || pid <= 0 {
		t.Fatalf("invalid helper PID %q: %v", line, err)
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	return pid, c
}

// processReaped reports whether pid no longer exists in the process
// table. Unlike processDead, on Linux it returns false for zombies (Z).
func processReaped(pid int) bool {
	if runtime.GOOS == "linux" {
		_, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
		return os.IsNotExist(err)
	}
	return processDead(pid)
}

// waitHelperExited waits for the helper's signal socket to reach EOF
// (failing on timeout) and confirms its PID has been reaped.
func waitHelperExited(t *testing.T, pid int, sigConn net.Conn) {
	t.Helper()
	if err := sigConn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	_, err := sigConn.Read(buf[:])
	if err == nil {
		t.Fatalf("unexpected data from helper %d before exit", pid)
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("timed out waiting for helper %d to exit", pid)
	}
	if !processReaped(pid) {
		if err := tstest.WaitFor(3*time.Second, func() error {
			if processReaped(pid) {
				return nil
			}
			return fmt.Errorf("helper child %d still unreaped (possible zombie)", pid)
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// TestFwdSpawnerConcurrentOpsNoHeadOfLineBlocking verifies that a stalled
// forwarding child does not block concurrent dials, and that canceling the
// stalled op's context kills and reaps its child promptly.
func TestFwdSpawnerConcurrentOpsNoHeadOfLineBlocking(t *testing.T) {
	sigLn, sigPath := listenHelperSignal(t)
	const sentinelAddr = "127.0.0.1:1"
	t.Setenv("TS_TEST_SSH_FWD_PREFIX", strings.Join([]string{
		"-test.run=^TestFwdSpawnerStallHelperProcess$",
		"-test.timeout=0",
		"--", "ssh-fwd-custom",
		"--test-mode=stall-on-addr",
		"--test-aux=" + sigPath,
		"--test-stall-addr=" + sentinelAddr,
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

	uid := uint32(os.Getuid())
	gid := uint32(os.Getgid())
	groups := intToU32s(testGroups(t))

	stallCtx, stallCancel := context.WithCancel(context.Background())
	stallErr := make(chan error, 1)
	go func() {
		_, err := sc.DialTCP(stallCtx, uid, gid, groups, sentinelAddr)
		stallErr <- err
	}()
	stallPID, stallSig := acceptHelperSignal(t, sigLn)

	// While the sentinel op is stalled, concurrent fast dials must complete
	// without waiting for it.
	var wg sync.WaitGroup
	dialErrs := make([]error, 4)
	for i := range dialErrs {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			tc, err := sc.DialTCP(ctx, uid, gid, groups, ln.Addr().String())
			if err != nil {
				dialErrs[i] = err
				return
			}
			tc.Close()
		})
	}
	wg.Wait()
	for i, err := range dialErrs {
		if err != nil {
			t.Fatalf("fast dial %d blocked or failed during stall: %v", i, err)
		}
	}

	// Canceling the stalled op must return promptly and SIGKILL+reap its child.
	stallCancel()
	select {
	case err := <-stallErr:
		if err == nil {
			t.Fatal("stalled dial unexpectedly succeeded after cancel")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stalled dial did not return after cancel")
	}
	waitHelperExited(t, stallPID, stallSig)
}

// TestFwdSpawnerShutdownReapsInflight verifies that closing the spawner kills
// and reaps HUP-immune in-flight ssh-fwd children promptly.
func TestFwdSpawnerShutdownReapsInflight(t *testing.T) {
	sigLn, sigPath := listenHelperSignal(t)
	const sentinelAddr = "127.0.0.1:1"
	t.Setenv("TS_TEST_SSH_FWD_PREFIX", strings.Join([]string{
		"-test.run=^TestFwdSpawnerStallHelperProcess$",
		"-test.timeout=0",
		"--", "ssh-fwd-custom",
		"--test-mode=stall-on-addr",
		"--test-aux=" + sigPath,
		"--test-stall-addr=" + sentinelAddr,
	}, " "))

	exe := makeExecutableReachable(t)
	tstest.Replace(t, &fwdSpawnerSpawnPrefix, testFwdSpawnerPrefix)
	sc, err := spawnFwdSpawner(exe)
	if err != nil {
		t.Fatalf("spawnFwdSpawner: %v", err)
	}

	uid := uint32(os.Getuid())
	gid := uint32(os.Getgid())
	groups := intToU32s(testGroups(t))

	reqErr := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, err := sc.DialTCP(ctx, uid, gid, groups, sentinelAddr)
		reqErr <- err
	}()
	childPID, childSig := acceptHelperSignal(t, sigLn)

	if err := sc.Close(); err != nil {
		t.Fatalf("spawner Close: %v", err)
	}
	select {
	case <-reqErr:
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight dial did not return after spawner Close")
	}
	waitHelperExited(t, childPID, childSig)
}

func TestFwdSpawnerRejectsInvalidOps(t *testing.T) {
	sc := startTestFwdSpawner(t)
	ctx, cancel := testCtx()
	defer cancel()

	uid := uint32(os.Getuid())
	gid := uint32(os.Getgid())
	groups := intToU32s(testGroups(t))

	for _, f := range []fwdSpawnFrame{
		{Op: opDial, UID: uid, GID: gid, Groups: groups, Net: "unix", Addr: "/tmp/x.sock"},
		{Op: opDial, UID: uid, GID: gid, Groups: groups, Net: "udp", Addr: "127.0.0.1:1"},
		{Op: opDial, UID: uid, GID: gid, Groups: groups, Net: "tcp", Addr: "127.0.0.1:0"},
		{Op: opListen, UID: uid, GID: gid, Groups: groups, Net: "unix", Addr: "relative.sock"},
		{Op: opListen, UID: uid, GID: gid, Groups: groups, Net: "udp", Addr: "127.0.0.1:0"},
		{Op: "bogus"},
	} {
		if _, _, err := sc.call(ctx, f); err == nil {
			t.Fatalf("op %+v unexpectedly succeeded", f)
		}
	}
	if err := sc.Ping(ctx); err != nil {
		t.Fatalf("Ping after rejected ops: %v", err)
	}
}

// TestFwdSpawnerPostResultLingerReaped verifies that a child that delivers
// its socket result and then lingers instead of exiting does not delay
// socket delivery and is killed and reaped cleanly with a single Wait.
func TestFwdSpawnerPostResultLingerReaped(t *testing.T) {
	sigLn, sigPath := listenHelperSignal(t)
	t.Setenv("TS_TEST_SSH_FWD_PREFIX", strings.Join([]string{
		"-test.run=^TestFwdSpawnerStallHelperProcess$",
		"-test.timeout=0",
		"--", "ssh-fwd-custom",
		"--test-mode=linger-after-result",
		"--test-aux=" + sigPath,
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

	childPID, childSig := acceptHelperSignal(t, sigLn)
	// Wait for reapOneShotPID's escalation (monTeardownReap = 2s) plus margin.
	if err := childSig.SetReadDeadline(time.Now().Add(monTeardownReap + 3*time.Second)); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	if _, err := childSig.Read(buf[:]); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("lingering child %d did not exit after escalation: %v", childPID, err)
	}
	if err := tstest.WaitFor(3*time.Second, func() error {
		if processReaped(childPID) {
			return nil
		}
		return fmt.Errorf("lingering child %d not reaped", childPID)
	}); err != nil {
		t.Fatal(err)
	}
}

// TestFwdSpawnerFastFdAckReleasesListener exercises the non-Linux fdack
// path (needsFdAck=true) even on Linux, verifying that an immediate opFdAck
// racing replyFD releases the spawner's parked copy so the bound port can
// be rebound after the client closes its listener.
func TestFwdSpawnerFastFdAckReleasesListener(t *testing.T) {
	pair, err := socketpairCloseOnExec()
	if err != nil {
		t.Fatal(err)
	}
	spawnerConn, err := wrapUnixConn(pair[0])
	if err != nil {
		unix.Close(pair[1])
		t.Fatal(err)
	}
	clientConn, err := wrapUnixConn(pair[1])
	if err != nil {
		spawnerConn.Close()
		t.Fatal(err)
	}

	s := newFwdSpawner(spawnerConn, 4, make(chan os.Signal, 1))
	s.needsFdAck = true
	loopDone := make(chan error, 1)
	go func() { loopDone <- s.loop() }()
	defer func() {
		clientConn.Close()
		<-loopDone
	}()

	clientRPC := newRPCConn(clientConn)

	for i := range 20 {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		f, err := ln.(*net.TCPListener).File()
		ln.Close()
		if err != nil {
			t.Fatal(err)
		}
		// Dup into a raw fd owned by replyFD.
		rawFD, err := unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 3)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}

		reqID := int64(i + 1)
		go s.replyFD(fwdSpawnFrame{ID: reqID, Op: opListen, OK: true, Addr: addr}, rawFD)

		_, gotFds, err := readFwdSpawnFrame(clientRPC)
		if err != nil {
			t.Fatalf("iter %d readFwdSpawnFrame: %v", i, err)
		}
		// Send opFdAck immediately to race replyFD's post-write unlock.
		if err := writeFwdSpawnFrame(clientRPC, fwdSpawnFrame{ID: reqID, Op: opFdAck}); err != nil {
			closeFds(gotFds)
			t.Fatalf("iter %d write opFdAck: %v", i, err)
		}
		closeFds(gotFds)

		// Once opFdAck is processed, the spawner must have closed its copy
		// so addr can be immediately rebound.
		if err := tstest.WaitFor(2*time.Second, func() error {
			rebind, err := net.Listen("tcp4", addr)
			if err != nil {
				return fmt.Errorf("port %s still bound (fd leaked in pendingFds): %w", addr, err)
			}
			rebind.Close()
			return nil
		}); err != nil {
			t.Fatalf("iter %d: %v", i, err)
		}
	}
}

// TestFwdSpawnerOversizedErrorReplyFailsCleanly verifies that a large
// invalid request near rpcMaxLine receives a truncated error reply instead
// of wedging the caller.
func TestFwdSpawnerOversizedErrorReplyFailsCleanly(t *testing.T) {
	sc := startTestFwdSpawner(t)
	ctx, cancel := testCtx()
	defer cancel()

	// Near rpcMaxLine (256 KiB): an untruncated error echoing addr would
	// exceed rpcMaxLine when marshaled as JSON.
	hugeAddr := strings.Repeat("a", rpcMaxLine-1024)
	_, err := sc.DialTCP(ctx, uint32(os.Getuid()), uint32(os.Getgid()), intToU32s(testGroups(t)), hugeAddr)
	if err == nil {
		t.Fatal("expected error for oversized invalid address")
	}
	if len(err.Error()) > fwdSpawnerMaxErrLen+128 {
		t.Fatalf("error reply not truncated: len=%d", len(err.Error()))
	}
	if err := sc.Ping(ctx); err != nil {
		t.Fatalf("Ping after oversized error: %v", err)
	}
}

// TestFwdSpawnerClientNonDrainingPeerBounded verifies that call
// cancellation and Close remain bounded even when the peer stops reading
// and the RPC socket send buffer fills up.
func TestFwdSpawnerClientNonDrainingPeerBounded(t *testing.T) {
	pair, err := socketpairCloseOnExec()
	if err != nil {
		t.Fatal(err)
	}
	// Shrink send buffer so writes block quickly against a non-draining peer.
	_ = unix.SetsockoptInt(pair[0], unix.SOL_SOCKET, unix.SO_SNDBUF, 4096)
	clientConn, err := wrapUnixConn(pair[0])
	if err != nil {
		unix.Close(pair[1])
		t.Fatal(err)
	}
	peerConn, err := wrapUnixConn(pair[1])
	if err != nil {
		clientConn.Close()
		t.Fatal(err)
	}
	defer peerConn.Close()

	sc := newFwdSpawnerClient(clientConn, nil)
	payload := strings.Repeat("x", 32<<10)

	// Fill the socket buffer until a write blocks on ctx timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	for {
		_, _, err := sc.call(ctx, fwdSpawnFrame{Op: opDial, Net: "tcp", Addr: payload})
		if err != nil {
			break
		}
		if time.Since(start) > 2*time.Second {
			t.Fatal("writes never blocked against non-draining peer")
		}
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("canceled call took %v against non-draining peer; want < 2s", d)
	}

	// Close must also remain bounded (<= monTeardownReap + small margin).
	closeStart := time.Now()
	_ = sc.Close()
	if d := time.Since(closeStart); d > monTeardownReap+2*time.Second {
		t.Fatalf("Close took %v against non-draining peer; want <= %v", d, monTeardownReap+2*time.Second)
	}
}

func TestFwdSpawnerAdmissionLimitsFor(t *testing.T) {
	for _, tc := range []struct {
		nofile      uint64
		wantServer  int
		wantPerConn int
	}{
		{0, 1, 1},
		{16, 1, 1},
		{20, 1, 1},
		{32, 4, 1},
		{128, 28, 3},
		{1024, 252, 31},
		{4096, 1020, 64},
		{65536, 1024, 64},
		{mathMaxNofile, 1024, 64},
	} {
		gotS, gotC := fwdSpawnerAdmissionLimitsFor(tc.nofile)
		if gotS != tc.wantServer || gotC != tc.wantPerConn {
			t.Errorf("nofile=%d: got (%d, %d), want (%d, %d)", tc.nofile, gotS, gotC, tc.wantServer, tc.wantPerConn)
		}
	}
}

// TestFwdSpawnerClientPidNoRaceOnExit verifies that concurrent calls to Pid
// while the spawner exits and reapLoop releases cmd.Process do not race and
// continue returning the original PID.
func TestFwdSpawnerClientPidNoRaceOnExit(t *testing.T) {
	exe := makeExecutableReachable(t)
	tstest.Replace(t, &fwdSpawnerSpawnPrefix, testFwdSpawnerPrefix)
	sc, err := spawnFwdSpawner(exe)
	if err != nil {
		t.Fatalf("spawnFwdSpawner: %v", err)
	}
	wantPID := sc.Pid()
	if wantPID <= 0 {
		t.Fatalf("initial Pid() = %d, want > 0", wantPID)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				if got := sc.Pid(); got != wantPID {
					t.Errorf("Pid() = %d during exit, want %d", got, wantPID)
					return
				}
			}
		}
	})

	if err := unix.Kill(wantPID, unix.SIGKILL); err != nil {
		close(stop)
		wg.Wait()
		t.Fatalf("SIGKILL spawner %d: %v", wantPID, err)
	}
	select {
	case <-sc.waitDone:
	case <-time.After(5 * time.Second):
		close(stop)
		wg.Wait()
		t.Fatal("reapLoop did not reap killed spawner")
	}
	close(stop)
	wg.Wait()
	if got := sc.Pid(); got != wantPID {
		t.Fatalf("Pid() after reap = %d, want %d", got, wantPID)
	}
	_ = sc.Close()
}

// TestFwdSpawnerWriteTimeoutFor verifies that expired contexts fail before
// writing (without touching the shared RPC channel) and tiny positive
// deadlines floor at fwdSpawnerMinWriteTimeout.
func TestFwdSpawnerWriteTimeoutFor(t *testing.T) {
	pair, err := socketpairCloseOnExec()
	if err != nil {
		t.Fatal(err)
	}
	clientConn, err := wrapUnixConn(pair[0])
	if err != nil {
		unix.Close(pair[1])
		t.Fatal(err)
	}
	peerConn, err := wrapUnixConn(pair[1])
	if err != nil {
		clientConn.Close()
		t.Fatal(err)
	}
	sc := newFwdSpawnerClient(clientConn, nil)
	defer sc.Close()
	defer peerConn.Close()

	expiredCtx, expiredCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer expiredCancel()
	if _, err := sc.writeTimeoutFor(expiredCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("writeTimeoutFor(expired) err = %v, want DeadlineExceeded", err)
	}

	shortCtx, shortCancel := context.WithTimeout(context.Background(), fwdSpawnerMinWriteTimeout/2)
	defer shortCancel()
	got, err := sc.writeTimeoutFor(shortCtx)
	if err != nil {
		t.Fatalf("writeTimeoutFor(short) err = %v", err)
	}
	if got != fwdSpawnerMinWriteTimeout {
		t.Fatalf("writeTimeoutFor(short) = %v, want %v", got, fwdSpawnerMinWriteTimeout)
	}

	got, err = sc.writeTimeoutFor(context.Background())
	if err != nil {
		t.Fatalf("writeTimeoutFor(background) err = %v", err)
	}
	if got != sc.rpc.writeTimeout {
		t.Fatalf("writeTimeoutFor(background) = %v, want %v", got, sc.rpc.writeTimeout)
	}
}

// TestFwdSpawnerRejectsDuplicateID verifies that a duplicate request ID is
// rejected without overwriting an already in-flight operation.
func TestFwdSpawnerRejectsDuplicateID(t *testing.T) {
	pair, err := socketpairCloseOnExec()
	if err != nil {
		t.Fatal(err)
	}
	spawnerConn, err := wrapUnixConn(pair[0])
	if err != nil {
		unix.Close(pair[1])
		t.Fatal(err)
	}
	clientConn, err := wrapUnixConn(pair[1])
	if err != nil {
		spawnerConn.Close()
		t.Fatal(err)
	}

	s := newFwdSpawner(spawnerConn, 2, make(chan os.Signal, 1))
	existing := newFwdSpawnerOp()
	s.inflight[42] = existing
	loopDone := make(chan error, 1)
	go func() { loopDone <- s.loop() }()
	defer func() {
		clientConn.Close()
		<-loopDone
	}()

	clientRPC := newRPCConn(clientConn)
	if err := writeFwdSpawnFrame(clientRPC, fwdSpawnFrame{
		ID:   42,
		Op:   opDial,
		Net:  "tcp",
		Addr: "127.0.0.1:1",
	}); err != nil {
		t.Fatal(err)
	}
	reply, fds, err := readFwdSpawnFrame(clientRPC)
	closeFds(fds)
	if err != nil {
		t.Fatal(err)
	}
	if reply.OK || !strings.Contains(reply.Err, "duplicate request ID") {
		t.Fatalf("duplicate ID reply = %+v, want duplicate request ID error", reply)
	}
	s.mu.Lock()
	gotOp := s.inflight[42]
	s.mu.Unlock()
	if gotOp != existing {
		t.Fatal("duplicate request ID overwrote existing inflight op")
	}
}

// TestFwdSpawnerTrackUnreapedReapsOnSIGCHLD verifies that a killed child
// handed to trackUnreaped is reaped by loop's SIGCHLD sweep rather than
// remaining a zombie.
func TestFwdSpawnerTrackUnreapedReapsOnSIGCHLD(t *testing.T) {
	pair, err := socketpairCloseOnExec()
	if err != nil {
		t.Fatal(err)
	}
	spawnerConn, err := wrapUnixConn(pair[0])
	if err != nil {
		unix.Close(pair[1])
		t.Fatal(err)
	}
	clientConn, err := wrapUnixConn(pair[1])
	if err != nil {
		spawnerConn.Close()
		t.Fatal(err)
	}

	s := newFwdSpawner(spawnerConn, 1, make(chan os.Signal, 1))
	loopDone := make(chan error, 1)
	go func() { loopDone <- s.loop() }()
	defer func() {
		clientConn.Close()
		<-loopDone
	}()

	sigLn, sigPath := listenHelperSignal(t)
	exe := makeExecutableReachable(t)
	cmd, resConn, err := spawnRPCChild("ssh-fwd-test", exe, []string{
		"-test.run=^TestFwdSpawnerStallHelperProcess$",
		"-test.timeout=0",
		"--", "ssh-fwd-custom",
		"--test-mode=stall-on-addr",
		"--test-aux=" + sigPath,
		"--test-stall-addr=127.0.0.1:1",
		"--addr=127.0.0.1:1",
	}, sshHelperRuntimeEnv(nil), &syscall.SysProcAttr{Setpgid: true})
	if err != nil {
		t.Fatal(err)
	}
	defer resConn.Close()
	defer cmd.Process.Release()
	pid, sigConn := acceptHelperSignal(t, sigLn)

	s.trackUnreaped(pid)
	if err := killGroup(pid, unix.SIGKILL); err != nil {
		t.Fatalf("SIGKILL child %d: %v", pid, err)
	}
	waitHelperExited(t, pid, sigConn)

	if err := tstest.WaitFor(2*time.Second, func() error {
		s.mu.Lock()
		_, stillTracked := s.unreaped[pid]
		s.mu.Unlock()
		if stillTracked {
			return fmt.Errorf("pid %d still in unreaped set", pid)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestFwdSpawnerRejectsOverPendingLimit verifies that when inflight reaches
// maxPending, excess requests are rejected immediately without blocking Ping
// or cancellation.
func TestFwdSpawnerRejectsOverPendingLimit(t *testing.T) {
	pair, err := socketpairCloseOnExec()
	if err != nil {
		t.Fatal(err)
	}
	spawnerConn, err := wrapUnixConn(pair[0])
	if err != nil {
		unix.Close(pair[1])
		t.Fatal(err)
	}
	clientConn, err := wrapUnixConn(pair[1])
	if err != nil {
		spawnerConn.Close()
		t.Fatal(err)
	}

	s := newFwdSpawner(spawnerConn, 1, make(chan os.Signal, 1))
	s.maxPending = 2
	// Pre-fill inflight to maxPending without launching any real child.
	s.inflight[100] = newFwdSpawnerOp()
	s.inflight[101] = newFwdSpawnerOp()
	loopDone := make(chan error, 1)
	go func() { loopDone <- s.loop() }()
	defer func() {
		clientConn.Close()
		<-loopDone
	}()

	sc := newFwdSpawnerClient(clientConn, nil)
	defer sc.Close()

	ctx, cancel := testCtx()
	defer cancel()
	_, err = sc.DialTCP(ctx, uint32(os.Getuid()), uint32(os.Getgid()), intToU32s(testGroups(t)), "127.0.0.1:1")
	if err == nil || !strings.Contains(err.Error(), "too many pending") {
		t.Fatalf("DialTCP over pending limit = %v; want 'too many pending'", err)
	}
	// Control ops like Ping must remain responsive even at maxPending.
	if err := sc.Ping(ctx); err != nil {
		t.Fatalf("Ping at maxPending: %v", err)
	}
}

// TestFwdSpawnerProxyJumpNoMonitor opens multiple concurrent SSH
// connections with direct-tcpip forwards and verifies that one shared
// ssh-fwd-spawner serves all connections with zero per-connection
// ssh-monitor processes.
func TestFwdSpawnerProxyJumpNoMonitor(t *testing.T) {
	lu := fwdTestIdentity(t)
	exe := makeExecutableReachable(t)
	t.Setenv("TS_TEST_SSH_FWD_PREFIX", strings.Join(testFwdPrefix, " "))
	tstest.Replace(t, &monitorSpawnPrefix, testMonitorPrefix)
	tstest.Replace(t, &fwdSpawnerSpawnPrefix, testFwdSpawnerPrefix)

	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { target.Close() })
	go func() {
		for {
			nc, err := target.Accept()
			if err != nil {
				return
			}
			go func() {
				defer nc.Close()
				_, _ = io.Copy(nc, nc)
			}()
		}
	}()

	srv := &server{
		logf:           tstest.WhileTestRunningLogger(t),
		tailscaledPath: exe,
		lb: &localState{
			sshEnabled: true,
			varRoot:    t.TempDir(),
			matchingRule: &tailcfg.SSHRule{
				SSHUsers: map[string]string{"alice": lu.Username},
				Action: &tailcfg.SSHAction{
					Accept:                   true,
					AllowLocalPortForwarding: true,
				},
				Principals: []*tailcfg.SSHPrincipal{{Any: true}},
			},
		},
	}
	t.Cleanup(srv.Shutdown)

	const numConns = 8
	clients := make([]*testssh.Client, numConns)
	fwds := make([]net.Conn, numConns)
	handleDone := make([]chan error, numConns)

	var wg sync.WaitGroup
	errs := make([]error, numConns)
	for i := range numConns {
		wg.Go(func() {
			src := netip.MustParseAddrPort(fmt.Sprintf("100.100.100.101:%d", 20000+i))
			dst := netip.MustParseAddrPort("100.100.100.102:22")
			sc, dc := memnet.NewTCPConn(src, dst, 4096)
			_ = sc.SetDeadline(time.Now().Add(30 * time.Second))
			done := make(chan error, 1)
			handleDone[i] = done
			go func() { done <- srv.HandleSSHConn(dc) }()

			cl, chans, reqs, err := testssh.NewClientConn(sc, sc.RemoteAddr().String(), &testssh.ClientConfig{
				User:            "alice",
				HostKeyCallback: testssh.InsecureIgnoreHostKey(),
			})
			if err != nil {
				sc.Close()
				errs[i] = fmt.Errorf("conn %d handshake: %w", i, err)
				return
			}
			client := testssh.NewClient(cl, chans, reqs)
			clients[i] = client
			fwd, err := client.Dial("tcp", target.Addr().String())
			if err != nil {
				errs[i] = fmt.Errorf("conn %d dial: %w", i, err)
				return
			}
			fwds[i] = fwd
			msg := fmt.Sprintf("proxyjump-%d", i)
			if _, err := io.WriteString(fwd, msg); err != nil {
				errs[i] = fmt.Errorf("conn %d write: %w", i, err)
				return
			}
			buf := make([]byte, len(msg))
			if _, err := io.ReadFull(fwd, buf); err != nil {
				errs[i] = fmt.Errorf("conn %d read: %w", i, err)
				return
			}
			if string(buf) != msg {
				errs[i] = fmt.Errorf("conn %d echo = %q, want %q", i, buf, msg)
			}
		})
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}

	srv.mu.Lock()
	active := len(srv.activeConns)
	monitors := 0
	for c := range srv.activeConns {
		if c.connMonitorIfAny() != nil {
			monitors++
		}
	}
	srv.mu.Unlock()
	if active != numConns {
		t.Fatalf("activeConns = %d, want %d", active, numConns)
	}
	if monitors != 0 {
		t.Fatalf("live per-connection ssh-monitors = %d, want 0 for ProxyJump/direct-tcpip", monitors)
	}
	spawner := srv.fwdSpawnerIfAny()
	if spawner == nil || spawner.Pid() <= 0 {
		t.Fatal("expected one live server-wide ssh-fwd-spawner")
	}

	for i := range numConns {
		if fwds[i] != nil {
			fwds[i].Close()
		}
		if clients[i] != nil {
			clients[i].Close()
		}
	}
	for i := range numConns {
		select {
		case err := <-handleDone[i]:
			if err != nil {
				t.Errorf("conn %d HandleSSHConn: %v", i, err)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("conn %d HandleSSHConn did not finish", i)
		}
	}
}

// TestFwdSpawnerListenOpsNoMonitor verifies that reverse TCP, reverse Unix,
// and agent forwarding all use ssh-fwd-spawner without starting a
// per-connection ssh-monitor.
func TestFwdSpawnerListenOpsNoMonitor(t *testing.T) {
	lu := fwdTestIdentity(t)
	c := newFwdTestConn(t, lu, &tailcfg.SSHAction{
		Accept:                    true,
		AllowRemotePortForwarding: true,
		AllowAgentForwarding:      true,
	})
	ctx, cancel := fwdTestCtx(fwdTestSSHConn{})
	defer cancel()

	sockPath := filepath.Join(fwdTmpDir(t), "rev.sock")
	uln, err := c.mayReverseUnixForwardTo(ctx, sockPath)
	if err != nil {
		t.Fatalf("mayReverseUnixForwardTo: %v", err)
	}
	uln.Close()

	aln, apath, err := c.fwdListenAgent(ctx, lu)
	if err != nil {
		t.Fatalf("fwdListenAgent: %v", err)
	}
	aln.Close()
	t.Cleanup(func() { os.RemoveAll(filepath.Dir(apath)) })

	h := &fwdTCPHandler{conn: c}
	ok, _ := h.HandleSSHRequest(ctx, nil, &gossh.Request{
		Type:      "tcpip-forward",
		WantReply: true,
		Payload:   gossh.Marshal(fwdRemoteForwardRequest{BindAddr: "127.0.0.1", BindPort: 0}),
	})
	if !ok {
		t.Fatal("tcpip-forward failed")
	}
	cancel()

	if c.connMonitorIfAny() != nil {
		t.Fatal("listen forwarding ops unexpectedly spawned a per-connection ssh-monitor")
	}
	if c.srv.fwdSpawnerIfAny() == nil {
		t.Fatal("expected server-wide ssh-fwd-spawner to be active")
	}
}

// TestFwdSpawnerCrashRecovery verifies that if the server-wide spawner dies
// unexpectedly, the server transparently respawns a fresh one on the next op.
func TestFwdSpawnerCrashRecovery(t *testing.T) {
	exe := makeExecutableReachable(t)
	t.Setenv("TS_TEST_SSH_FWD_PREFIX", strings.Join(testFwdPrefix, " "))
	tstest.Replace(t, &fwdSpawnerSpawnPrefix, testFwdSpawnerPrefix)

	srv := &server{logf: t.Logf, tailscaledPath: exe}
	t.Cleanup(srv.closeFwdSpawner)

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
	ctx, cancel := testCtx()
	defer cancel()

	sc1, err := srv.fwdSpawnerClient()
	if err != nil {
		t.Fatalf("first fwdSpawnerClient: %v", err)
	}
	pid1 := sc1.Pid()
	tc, err := sc1.DialTCP(ctx, uid, gid, groups, ln.Addr().String())
	if err != nil {
		t.Fatalf("first DialTCP: %v", err)
	}
	tc.Close()

	// Kill the spawner hard and wait for client channel EOF.
	if err := unix.Kill(pid1, unix.SIGKILL); err != nil {
		t.Fatalf("SIGKILL spawner %d: %v", pid1, err)
	}
	select {
	case <-sc1.Gone():
	case <-time.After(5 * time.Second):
		t.Fatal("spawner client did not observe death")
	}
	// The crashed spawner must be reaped immediately without waiting for
	// another forward or server shutdown.
	if err := tstest.WaitFor(3*time.Second, func() error {
		if processReaped(pid1) {
			return nil
		}
		return fmt.Errorf("crashed spawner %d remained a zombie while idle", pid1)
	}); err != nil {
		t.Fatal(err)
	}

	sc2, err := srv.fwdSpawnerClient()
	if err != nil {
		t.Fatalf("respawn fwdSpawnerClient: %v", err)
	}
	if sc2.Pid() == pid1 {
		t.Fatalf("respawned spawner reused pid %d", pid1)
	}
	tc, err = sc2.DialTCP(ctx, uid, gid, groups, ln.Addr().String())
	if err != nil {
		t.Fatalf("DialTCP after recovery: %v", err)
	}
	tc.Close()
}

// TestFwdSpawnerAdmissionIsolation verifies that one connection saturating
// its per-connection forwarding spawn limit cannot starve another
// connection on the same server, and that waiting callers honor context
// cancellation.
func TestFwdSpawnerAdmissionIsolation(t *testing.T) {
	sigLn, sigPath := listenHelperSignal(t)
	const sentinelAddr = "127.0.0.1:1"
	lu := fwdTestIdentity(t)
	connA := newFwdTestConn(t, lu, &tailcfg.SSHAction{Accept: true, AllowLocalPortForwarding: true})
	// Override TS_TEST_SSH_FWD_PREFIX after newFwdTestConn installs the default.
	t.Setenv("TS_TEST_SSH_FWD_PREFIX", strings.Join([]string{
		"-test.run=^TestFwdSpawnerStallHelperProcess$",
		"-test.timeout=0",
		"--", "ssh-fwd-custom",
		"--test-mode=stall-on-addr",
		"--test-aux=" + sigPath,
		"--test-stall-addr=" + sentinelAddr,
	}, " "))
	t.Setenv("TS_TEST_SSH_FWD_SPAWNER_LIMIT", "4")
	tstest.Replace(t, &testConnFwdLimit, 2)
	// Share the same server between connA and connB.
	connB := &conn{
		srv:             connA.srv,
		localUser:       connA.localUser,
		mappedLocalUser: connA.mappedLocalUser,
		userGroupIDs:    connA.userGroupIDs,
		action0:         connA.action0,
		finalAction:     connA.finalAction,
		info:            connA.info,
	}
	connB.authCompleted.Store(true)
	t.Cleanup(connB.closeConnMonitor)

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

	// Fill connA's 2 per-connection slots with stalled dials.
	stallCtx, stallCancel := context.WithCancel(context.Background())
	defer stallCancel()
	var stallWg sync.WaitGroup
	var stalledPIDs [2]int
	var stalledSigs [2]net.Conn
	for i := range 2 {
		stallWg.Go(func() {
			sc, uid, gid, groups, release, err := connA.fwdSpawnerForConn(stallCtx)
			if err != nil {
				return
			}
			defer release()
			_, _ = sc.DialTCP(stallCtx, uid, gid, groups, sentinelAddr)
		})
		stalledPIDs[i], stalledSigs[i] = acceptHelperSignal(t, sigLn)
	}

	// A 3rd forward on connA must block on connA's per-connection limit
	// and honor cancellation immediately.
	qCtx, qCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer qCancel()
	if _, _, _, _, release, err := connA.fwdSpawnerForConn(qCtx); err == nil {
		release()
		t.Fatal("3rd concurrent forward on connA unexpectedly bypassed per-conn limit")
	}

	// Meanwhile, connB on the same server must still forward immediately.
	ctxB, cancelB := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelB()
	scB, uidB, gidB, groupsB, releaseB, err := connB.fwdSpawnerForConn(ctxB)
	if err != nil {
		t.Fatalf("connB fwdSpawnerForConn blocked by connA: %v", err)
	}
	tc, err := scB.DialTCP(ctxB, uidB, gidB, groupsB, ln.Addr().String())
	releaseB()
	if err != nil {
		t.Fatalf("connB DialTCP failed while connA saturated: %v", err)
	}
	tc.Close()

	stallCancel()
	stallWg.Wait()
	for i := range 2 {
		waitHelperExited(t, stalledPIDs[i], stalledSigs[i])
	}
}
