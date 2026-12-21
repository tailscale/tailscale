// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build (linux && !android) || (darwin && !ios) || freebsd || openbsd

package tailssh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"tailscale.com/hostinfo"
)

// fwdSpawnerSpawnPrefix is the argv prefix following the executable
// path when spawning ssh-fwd-spawner. Tests override it to re-exec
// the test binary and dispatch to beFwdSpawner.
var fwdSpawnerSpawnPrefix = []string{"be-child", "ssh-fwd-spawner"}

// fwdSpawnerCtrlWriteTimeout bounds asynchronous opCancel and opFdAck writes.
const fwdSpawnerCtrlWriteTimeout = 2 * time.Second

// fwdSpawnerMinWriteTimeout floors per-call RPC write deadlines when a
// caller context has a very small positive remaining budget. It prevents
// scheduling jitter on one nearly-expired caller from closing the shared
// server-wide spawner channel.
const fwdSpawnerMinWriteTimeout = 100 * time.Millisecond

type fwdSpawnerResult struct {
	f   fwdSpawnFrame
	fds []int
}

// fwdSpawnerClient is tailscaled's RPC client for one
// ssh-fwd-spawner process.
type fwdSpawnerClient struct {
	c        *net.UnixConn
	rpc      *rpcConn
	cmd      *exec.Cmd
	pid      int // immutable copy of cmd.Process.Pid; Process.Release mutates cmd.Process.Pid
	killCh   chan struct{}
	killOnce sync.Once
	waitDone chan struct{}

	// writeSem is a 1-buffered semaphore serializing RPC writes so
	// callers can select on ctx.Done while waiting to write.
	writeSem chan struct{}

	// ctrlMu guards queued async opFdAck and opCancel IDs drained by
	// ctrlLoop so readLoop never blocks on writeSem and cancel bursts
	// cannot overflow a fixed channel.
	ctrlMu         sync.Mutex
	ctrlWake       chan struct{}
	pendingAcks    []int64
	pendingCancels []int64

	closeMu sync.Mutex

	mu      sync.Mutex
	nextID  int64
	pending map[int64]chan *fwdSpawnerResult
	closed  bool

	done chan struct{}
}

func newFwdSpawnerClient(parentConn *net.UnixConn, cmd *exec.Cmd) *fwdSpawnerClient {
	var pid int
	if cmd != nil && cmd.Process != nil {
		pid = cmd.Process.Pid
	}
	sc := &fwdSpawnerClient{
		c:        parentConn,
		rpc:      newRPCConn(parentConn),
		cmd:      cmd,
		pid:      pid,
		killCh:   make(chan struct{}),
		waitDone: make(chan struct{}),
		writeSem: make(chan struct{}, 1),
		ctrlWake: make(chan struct{}, 1),
		pending:  make(map[int64]chan *fwdSpawnerResult),
		done:     make(chan struct{}),
	}
	if cmd != nil {
		go sc.reapLoop(cmd, pid)
	} else {
		close(sc.waitDone)
	}
	go sc.readLoop()
	go sc.ctrlLoop()
	return sc
}

// reapLoop is the sole owner of Wait4 and SIGKILL escalation for the
// spawner child process. Waiting via non-blocking Wait4(WNOHANG) and
// re-checking before signaling prevents signaling a recycled PID on
// platforms without pidfd/waitid (Darwin and OpenBSD).
func (sc *fwdSpawnerClient) reapLoop(cmd *exec.Cmd, pid int) {
	defer close(sc.waitDone)
	defer cmd.Process.Release()

	// Wait until the RPC channel closes (crash or shutdown) or Close
	// explicitly asks to kill the spawner.
	select {
	case <-sc.done:
	case <-sc.killCh:
	}

	if tryReapPID(pid) {
		return
	}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	// Bound reaping even if the spawner ignores RPC EOF and Close is
	// not called promptly (for example while the server is idle).
	escalate := time.NewTimer(monTeardownReap + 5*time.Second)
	defer escalate.Stop()
	killed := false
	killOnce := func() bool {
		if killed {
			return false
		}
		killed = true
		if tryReapPID(pid) {
			return true
		}
		_ = unix.Kill(pid, unix.SIGKILL)
		return false
	}
	killCh := sc.killCh
	for {
		select {
		case <-killCh:
			killCh = nil
			if killOnce() {
				return
			}
		case <-escalate.C:
			if killOnce() {
				return
			}
		case <-ticker.C:
			if tryReapPID(pid) {
				return
			}
		}
	}
}

func spawnFwdSpawner(exe string) (*fwdSpawnerClient, error) {
	argv := append(slices.Clone(fwdSpawnerSpawnPrefix), "--rpc-fd=3")
	cmd, parentConn, err := spawnRPCChild("ssh-fwd-spawner", exe, argv,
		sshHelperRuntimeEnv(hostinfo.EnvironWithoutSystemdServiceVars(nil)), &syscall.SysProcAttr{Setsid: true})
	if err != nil {
		return nil, err
	}
	return newFwdSpawnerClient(parentConn, cmd), nil
}

func (sc *fwdSpawnerClient) Pid() int {
	return sc.pid
}

func (sc *fwdSpawnerClient) Gone() <-chan struct{} {
	return sc.done
}

func (sc *fwdSpawnerClient) enqueueAck(id int64) {
	sc.ctrlMu.Lock()
	sc.pendingAcks = append(sc.pendingAcks, id)
	sc.ctrlMu.Unlock()
	select {
	case sc.ctrlWake <- struct{}{}:
	default:
	}
}

func (sc *fwdSpawnerClient) enqueueCancel(id int64) {
	sc.ctrlMu.Lock()
	sc.pendingCancels = append(sc.pendingCancels, id)
	sc.ctrlMu.Unlock()
	select {
	case sc.ctrlWake <- struct{}{}:
	default:
	}
}

func (sc *fwdSpawnerClient) nextCtrlFrame() (fwdSpawnFrame, bool) {
	sc.ctrlMu.Lock()
	defer sc.ctrlMu.Unlock()
	if len(sc.pendingAcks) > 0 {
		id := sc.pendingAcks[0]
		sc.pendingAcks = sc.pendingAcks[1:]
		if len(sc.pendingAcks) == 0 {
			sc.pendingAcks = nil
		}
		return fwdSpawnFrame{ID: id, Op: opFdAck}, true
	}
	if len(sc.pendingCancels) > 0 {
		id := sc.pendingCancels[0]
		sc.pendingCancels = sc.pendingCancels[1:]
		if len(sc.pendingCancels) == 0 {
			sc.pendingCancels = nil
		}
		return fwdSpawnFrame{ID: id, Op: opCancel}, true
	}
	return fwdSpawnFrame{}, false
}

func (sc *fwdSpawnerClient) ctrlLoop() {
	for {
		for {
			f, ok := sc.nextCtrlFrame()
			if !ok {
				break
			}
			select {
			case sc.writeSem <- struct{}{}:
			case <-sc.done:
				return
			}
			_ = writeFwdSpawnFrameWithTimeout(sc.rpc, f, fwdSpawnerCtrlWriteTimeout)
			<-sc.writeSem
		}
		select {
		case <-sc.done:
			return
		case <-sc.ctrlWake:
		}
	}
}

func (sc *fwdSpawnerClient) readLoop() {
	defer close(sc.done)
	defer sc.c.Close()
	for {
		f, fds, err := readFwdSpawnFrame(sc.rpc)
		if err != nil {
			return
		}
		if scmRightsNeedsFdAck && len(fds) > 0 {
			// Queue asynchronously so readLoop never blocks on writeSem.
			sc.enqueueAck(f.ID)
		}
		sc.dispatch(f, fds)
	}
}

func (sc *fwdSpawnerClient) dispatch(f fwdSpawnFrame, fds []int) {
	if f.ID == 0 {
		closeFds(fds)
		return
	}
	sc.mu.Lock()
	ch, ok := sc.pending[f.ID]
	delete(sc.pending, f.ID)
	if ok {
		ch <- &fwdSpawnerResult{f: f, fds: fds}
	} else {
		closeFds(fds)
	}
	sc.mu.Unlock()
}

func (sc *fwdSpawnerClient) removePending(id int64, ch chan *fwdSpawnerResult) (drained bool) {
	sc.mu.Lock()
	delete(sc.pending, id)
	sc.mu.Unlock()
	select {
	case r := <-ch:
		closeFds(r.fds)
		return true
	default:
		return false
	}
}

func (sc *fwdSpawnerClient) writeTimeoutFor(ctx context.Context) (time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	timeout := sc.rpc.writeTimeout
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			return 0, context.DeadlineExceeded
		}
		if rem < fwdSpawnerMinWriteTimeout {
			rem = fwdSpawnerMinWriteTimeout
		}
		if rem < timeout {
			return rem, nil
		}
	}
	return timeout, nil
}

func (sc *fwdSpawnerClient) call(ctx context.Context, f fwdSpawnFrame) (fwdSpawnFrame, []int, error) {
	var zero fwdSpawnFrame
	if err := ctx.Err(); err != nil {
		return zero, nil, err
	}
	sc.mu.Lock()
	if sc.closed {
		sc.mu.Unlock()
		return zero, nil, errors.New("ssh-fwd-spawner: client closed")
	}
	sc.nextID++
	id := sc.nextID
	f.ID = id
	ch := make(chan *fwdSpawnerResult, 1)
	sc.pending[id] = ch
	sc.mu.Unlock()

	select {
	case sc.writeSem <- struct{}{}:
	case <-ctx.Done():
		sc.removePending(id, ch)
		return zero, nil, fmt.Errorf("ssh-fwd-spawner: op %q: %w", f.Op, ctx.Err())
	case <-sc.done:
		sc.removePending(id, ch)
		return zero, nil, errors.New("ssh-fwd-spawner: RPC channel closed")
	}
	timeout, err := sc.writeTimeoutFor(ctx)
	if err == nil {
		err = writeFwdSpawnFrameWithTimeout(sc.rpc, f, timeout)
	}
	<-sc.writeSem
	if err != nil {
		sc.removePending(id, ch)
		return zero, nil, fmt.Errorf("ssh-fwd-spawner: write %q: %w", f.Op, err)
	}

	select {
	case r := <-ch:
		if !r.f.OK {
			closeFds(r.fds)
			return r.f, nil, errors.New("ssh-fwd-spawner: " + r.f.Err)
		}
		return r.f, r.fds, nil
	case <-ctx.Done():
		if !sc.removePending(id, ch) {
			sc.enqueueCancel(id)
		}
		return zero, nil, fmt.Errorf("ssh-fwd-spawner: op %q: %w", f.Op, ctx.Err())
	case <-sc.done:
		sc.removePending(id, ch)
		return zero, nil, errors.New("ssh-fwd-spawner: RPC channel closed")
	}
}

func (sc *fwdSpawnerClient) Ping(ctx context.Context) error {
	_, _, err := sc.call(ctx, fwdSpawnFrame{Op: opPing})
	return err
}

func (sc *fwdSpawnerClient) DialTCP(ctx context.Context, uid, gid uint32, groups []uint32, addr string) (*net.TCPConn, error) {
	_, fds, err := sc.call(ctx, fwdSpawnFrame{
		Op:     opDial,
		UID:    uid,
		GID:    gid,
		Groups: groups,
		Net:    "tcp",
		Addr:   addr,
	})
	if err != nil {
		return nil, err
	}
	if len(fds) != 1 {
		closeFds(fds)
		return nil, fmt.Errorf("ssh-fwd-spawner: TCP dial reply carried %d fds, want 1", len(fds))
	}
	f := os.NewFile(uintptr(fds[0]), "ssh-fwd-tcp")
	defer f.Close()
	nc, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	tc, ok := nc.(*net.TCPConn)
	if !ok {
		nc.Close()
		return nil, fmt.Errorf("ssh-fwd-spawner: TCP dial returned %T", nc)
	}
	return tc, nil
}

func (sc *fwdSpawnerClient) Listen(ctx context.Context, uid, gid uint32, groups []uint32, network, addr string, unlink bool) (net.Listener, error) {
	r, fds, err := sc.call(ctx, fwdSpawnFrame{
		Op:     opListen,
		UID:    uid,
		GID:    gid,
		Groups: groups,
		Net:    network,
		Addr:   addr,
		Unlink: unlink,
	})
	if err != nil {
		return nil, err
	}
	if len(fds) != 1 {
		closeFds(fds)
		return nil, fmt.Errorf("ssh-fwd-spawner: listen reply carried %d fds, want 1", len(fds))
	}
	ln, err := wrapListenerFD(fds[0], r.Path)
	if err != nil {
		return nil, err
	}
	switch network {
	case "tcp":
		if _, ok := ln.(*net.TCPListener); !ok {
			ln.Close()
			return nil, fmt.Errorf("ssh-fwd-spawner: tcp listen returned %T", ln)
		}
	case "unix":
		if _, ok := ln.(*net.UnixListener); !ok {
			ln.Close()
			return nil, fmt.Errorf("ssh-fwd-spawner: unix listen returned %T", ln)
		}
	}
	return ln, nil
}

func (sc *fwdSpawnerClient) ListenAgent(ctx context.Context, uid, gid uint32, groups []uint32) (net.Listener, string, error) {
	r, fds, err := sc.call(ctx, fwdSpawnFrame{
		Op:     opListen,
		UID:    uid,
		GID:    gid,
		Groups: groups,
		Agent:  true,
	})
	if err != nil {
		return nil, "", err
	}
	if r.Path == "" {
		closeFds(fds)
		return nil, "", errors.New("ssh-fwd-spawner: agent listen reply carried no path")
	}
	if err := checkAgentSocketPath(r.Path); err != nil {
		closeFds(fds)
		return nil, "", err
	}
	if len(fds) != 1 {
		closeFds(fds)
		return nil, "", fmt.Errorf("ssh-fwd-spawner: agent listen reply carried %d fds, want 1", len(fds))
	}
	ln, err := wrapListenerFD(fds[0], r.Path)
	if err != nil {
		return nil, "", err
	}
	if _, ok := ln.(*net.UnixListener); !ok {
		ln.Close()
		return nil, "", fmt.Errorf("ssh-fwd-spawner: agent listen returned %T", ln)
	}
	return ln, r.Path, nil
}

// wrapListenerFD wraps a raw listener descriptor in a net.Listener. fd is
// consumed. net.FileListener dups it into the returned listener with
// close-on-exec set, and the original is closed here exactly once.
func wrapListenerFD(fd int, name string) (net.Listener, error) {
	f := os.NewFile(uintptr(fd), name)
	ln, err := net.FileListener(f)
	f.Close() // exactly-once close of the raw descriptor. The dup in ln is unaffected
	if err != nil {
		return nil, err
	}
	return ln, nil
}

func (sc *fwdSpawnerClient) Close() error {
	sc.closeMu.Lock()
	defer sc.closeMu.Unlock()
	sc.mu.Lock()
	if sc.closed {
		sc.mu.Unlock()
		return nil
	}
	sc.mu.Unlock()

	// Bound Close even if a wedged peer stops draining the socket and
	// blocks the opClose write or writeSem acquisition.
	forceClose := time.AfterFunc(monTeardownReap, func() { sc.c.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), monTeardownReap)
	_, _, _ = sc.call(ctx, fwdSpawnFrame{Op: opClose})
	cancel()
	forceClose.Stop()

	sc.mu.Lock()
	sc.closed = true
	sc.mu.Unlock()
	sc.c.Close()
	<-sc.done
	if sc.cmd == nil {
		return nil
	}
	timer := time.NewTimer(monTeardownReap + 5*time.Second)
	defer timer.Stop()
	select {
	case <-sc.waitDone:
		return nil
	case <-timer.C:
		sc.killOnce.Do(func() { close(sc.killCh) })
		escTimer := time.NewTimer(monTeardownReap)
		defer escTimer.Stop()
		select {
		case <-sc.waitDone:
			return nil
		case <-escTimer.C:
			return errors.New("ssh-fwd-spawner: timed out waiting for spawner exit")
		}
	}
}

// fwdSpawnerState owns a server's lazy ssh-fwd-spawner process.
type fwdSpawnerState struct {
	mu     sync.Mutex
	client *fwdSpawnerClient
	closed bool
}

// fwdSpawnerClient returns the server's live fwdSpawnerClient. It
// starts the spawner on first use, replaces a dead spawner, and
// returns an error after server.closeFwdSpawner has run.
func (srv *server) fwdSpawnerClient() (*fwdSpawnerClient, error) {
	srv.fwdSpawner.mu.Lock()
	defer srv.fwdSpawner.mu.Unlock()
	if srv.fwdSpawner.closed {
		return nil, errors.New("ssh-fwd-spawner closed at server shutdown")
	}
	if sc := srv.fwdSpawner.client; sc != nil {
		select {
		case <-sc.Gone():
			// Reap the dead spawner asynchronously and start a replacement.
			srv.fwdSpawner.client = nil
			go sc.Close()
		default:
			return sc, nil
		}
	}
	exe := srv.tailscaledPath
	if exe == "" {
		var err error
		exe, err = os.Executable()
		if err != nil {
			return nil, fmt.Errorf("ssh-fwd-spawner: executable: %w", err)
		}
	}
	sc, err := spawnFwdSpawner(exe)
	if err != nil {
		return nil, fmt.Errorf("spawning ssh-fwd-spawner: %w", err)
	}
	srv.fwdSpawner.client = sc
	return sc, nil
}

// fwdSpawnerIfAny returns the server's live fwdSpawnerClient, or
// nil if none is running. It does not start one.
func (srv *server) fwdSpawnerIfAny() *fwdSpawnerClient {
	srv.fwdSpawner.mu.Lock()
	defer srv.fwdSpawner.mu.Unlock()
	sc := srv.fwdSpawner.client
	if sc == nil {
		return nil
	}
	select {
	case <-sc.Gone():
		return nil
	default:
		return sc
	}
}

// closeFwdSpawner stops the server's ssh-fwd-spawner, if any, and
// prevents future spawns.
func (srv *server) closeFwdSpawner() {
	srv.fwdSpawner.mu.Lock()
	sc := srv.fwdSpawner.client
	srv.fwdSpawner.client = nil
	srv.fwdSpawner.closed = true
	srv.fwdSpawner.mu.Unlock()
	if sc == nil {
		return
	}
	if err := sc.Close(); err != nil && srv.logf != nil {
		srv.logf("ssh: closing forwarding spawner: %v", err)
	}
}
