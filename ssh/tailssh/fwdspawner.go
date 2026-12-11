// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build (linux && !android) || (darwin && !ios) || freebsd || openbsd

// Server-wide privileged forwarding spawner invoked as "tailscaled
// be-child ssh-fwd-spawner".
//
// The spawner handles one-shot forwarding operations:
// direct-tcpip TCP dials, reverse TCP and Unix listeners, and
// agent-forwarding listeners. Each operation runs in a short-lived
// ssh-fwd child created with the connection user's UID, GID, and
// supplementary groups. Once the child returns the socket descriptor
// over SCM_RIGHTS, the child exits and tailscaled owns the socket.
//
// The spawner scrubs inherited descriptors at entry, bounds concurrent
// spawns relative to RLIMIT_NOFILE, and kills in-flight children on
// request cancellation or teardown. Long-lived per-connection children,
// including sessions and persistent Unix -L relay children, run under
// the per-connection ssh-monitor.

package tailssh

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	opListen = "listen"
	opCancel = "cancel"

	// fwdSpawnerMaxErrLen caps wire error strings so an invalid request
	// near rpcMaxLine cannot produce an unsendable oversized error reply.
	fwdSpawnerMaxErrLen = 4096

	// fwdSpawnerFixedFDOverhead reserves descriptors for stdio, the RPC
	// socket, runtime netpoll, and transient spawn descriptors before
	// computing the concurrent spawn budget from RLIMIT_NOFILE.
	fwdSpawnerFixedFDOverhead = 16

	// fwdSpawnerMaxLimit caps the server-wide admission limit derived
	// from RLIMIT_NOFILE.
	fwdSpawnerMaxLimit = 1024

	// fwdPerConnMaxLimit caps the per-connection admission limit so one
	// multiplexed connection cannot exhaust all server slots.
	fwdPerConnMaxLimit = 64
)

// fwdSpawnerAdmissionLimits derives server-wide and per-connection
// limits on simultaneous ssh-fwd spawns from RLIMIT_NOFILE.
func fwdSpawnerAdmissionLimits() (serverLimit, perConnLimit int) {
	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &rl); err != nil || rl.Cur == unix.RLIM_INFINITY {
		return fwdSpawnerAdmissionLimitsFor(mathMaxNofile)
	}
	if rl.Cur <= 0 {
		return fwdSpawnerAdmissionLimitsFor(0)
	}
	return fwdSpawnerAdmissionLimitsFor(uint64(rl.Cur))
}

const mathMaxNofile = ^uint64(0)

func fwdSpawnerAdmissionLimitsFor(nofile uint64) (serverLimit, perConnLimit int) {
	if nofile <= fwdSpawnerFixedFDOverhead {
		return 1, 1
	}
	avail := nofile - fwdSpawnerFixedFDOverhead
	// Each active child uses a socketpair end and transiently a received
	// socket descriptor; reserve 4 descriptors per admitted child.
	serverLimit = int(min(avail/4, fwdSpawnerMaxLimit))
	if serverLimit < 1 {
		serverLimit = 1
	}
	perConnLimit = min(max(serverLimit/8, 1), fwdPerConnMaxLimit)
	return serverLimit, perConnLimit
}

// fwdSpawnFrame is the wire frame spoken between tailscaled and
// ssh-fwd-spawner. It is kept separate from rpcFrame so
// per-connection monitor RPC frames carry no identity fields.
type fwdSpawnFrame struct {
	ID     int64    `json:"id,omitzero"`
	Op     string   `json:"op"`
	UID    uint32   `json:"uid,omitzero"`
	GID    uint32   `json:"gid,omitzero"`
	Groups []uint32 `json:"groups,omitempty"`
	Net    string   `json:"net,omitempty"`
	Addr   string   `json:"addr,omitempty"`
	Unlink bool     `json:"unlink,omitzero"`
	Agent  bool     `json:"agent,omitzero"`

	OK   bool   `json:"ok,omitzero"`
	Err  string `json:"err,omitempty"`
	Path string `json:"path,omitempty"`
}

func (f fwdSpawnFrame) checkFds(n int) error {
	var maxFds int
	switch f.Op {
	case opDial, opListen:
		maxFds = 1
	}
	if n > maxFds {
		return fmt.Errorf("ssh-fwd-spawner rpc: op %q carried %d fds; protocol allows at most %d", f.Op, n, maxFds)
	}
	return nil
}

func readFwdSpawnFrame(rc *rpcConn) (f fwdSpawnFrame, fds []int, err error) {
	line, lfds, err := rc.readRawFrame()
	if err != nil {
		return f, nil, err
	}
	if err := json.Unmarshal(line, &f); err != nil {
		closeFds(lfds)
		rc.discardQueued()
		return f, nil, fmt.Errorf("ssh-fwd-spawner rpc: bad frame: %w", err)
	}
	if err := f.checkFds(len(lfds)); err != nil {
		closeFds(lfds)
		rc.discardQueued()
		return f, nil, err
	}
	return f, lfds, nil
}

func writeFwdSpawnFrame(rc *rpcConn, f fwdSpawnFrame, fds ...int) error {
	return writeFwdSpawnFrameWithTimeout(rc, f, rc.writeTimeout, fds...)
}

func writeFwdSpawnFrameWithTimeout(rc *rpcConn, f fwdSpawnFrame, timeout time.Duration, fds ...int) error {
	if err := f.checkFds(len(fds)); err != nil {
		return err
	}
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return rc.writeRawFrameWithTimeout(b, timeout, fds...)
}

type fwdSpawnerArgs struct {
	rpcFD int
}

func parseFwdSpawnerArgs(args []string) (fwdSpawnerArgs, error) {
	var sa fwdSpawnerArgs
	flags := flag.NewFlagSet("ssh-fwd-spawner", flag.ContinueOnError)
	flags.IntVar(&sa.rpcFD, "rpc-fd", -1, "inherited AF_UNIX stream fd of the RPC channel")
	if err := flags.Parse(args); err != nil {
		return sa, err
	}
	if sa.rpcFD < 3 {
		return sa, fmt.Errorf("invalid --rpc-fd %d: must be >= 3 (an ExtraFiles fd)", sa.rpcFD)
	}
	return sa, nil
}

// beFwdSpawner is the entrypoint of the "tailscaled be-child
// ssh-fwd-spawner" subcommand.
func beFwdSpawner(args []string) error {
	sa, err := parseFwdSpawnerArgs(args)
	if err != nil {
		return err
	}
	if err := scrubFds(); err != nil {
		return fmt.Errorf("ssh-fwd-spawner: scrub fds: %w", err)
	}
	conn, err := wrapUnixConn(sa.rpcFD) // consumes the raw fd
	if err != nil {
		return fmt.Errorf("ssh-fwd-spawner: rpc fd: %w", err)
	}

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, unix.SIGHUP)
	defer signal.Stop(hup)

	limit, _ := fwdSpawnerAdmissionLimits()
	if v := os.Getenv("TS_TEST_SSH_FWD_SPAWNER_LIMIT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}

	s := newFwdSpawner(conn, limit, hup)
	return s.loop()
}

func newFwdSpawner(conn *net.UnixConn, maxConcurrent int, hup chan os.Signal) *fwdSpawner {
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	return &fwdSpawner{
		conn:       newRPCConn(conn),
		sem:        make(chan struct{}, maxConcurrent),
		maxPending: max(2*maxConcurrent, 16),
		hup:        hup,
		reapWake:   make(chan struct{}, 1),
		needsFdAck: scmRightsNeedsFdAck,
		inflight:   make(map[int64]*fwdSpawnerOp),
		pendingFds: make(map[int64]*pendingFdEntry),
		unreaped:   make(map[int]struct{}),
	}
}

// fwdSpawnerOp coordinates cancellation between the spawner event
// loop and the single runOp goroutine that owns the child process.
// abort never sends OS signals directly; runOp is the sole owner of
// process signaling and Wait so a reaped PID/PGID cannot be signaled.
type fwdSpawnerOp struct {
	abortCh   chan struct{}
	abortOnce sync.Once

	mu     sync.Mutex
	result *net.UnixConn
}

func newFwdSpawnerOp() *fwdSpawnerOp {
	return &fwdSpawnerOp{abortCh: make(chan struct{})}
}

func (o *fwdSpawnerOp) abort() {
	o.abortOnce.Do(func() {
		close(o.abortCh)
		o.mu.Lock()
		res := o.result
		o.result = nil
		o.mu.Unlock()
		if res != nil {
			res.Close()
		}
	})
}

func (o *fwdSpawnerOp) attachResult(res *net.UnixConn) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.isAborted() {
		return false
	}
	o.result = res
	return true
}

func (o *fwdSpawnerOp) clearResult() {
	o.mu.Lock()
	o.result = nil
	o.mu.Unlock()
}

func (o *fwdSpawnerOp) isAborted() bool {
	select {
	case <-o.abortCh:
		return true
	default:
		return false
	}
}

// pendingFdEntry tracks descriptors held open until opFdAck arrives
// on platforms where needsFdAck is true. writing guards fds while
// writeFwdSpawnFrame is in flight so a concurrent opFdAck or teardown
// defers closing them until sendmsg returns.
type pendingFdEntry struct {
	fds     []int
	writing bool
	close   bool
}

type fwdSpawnerEvent struct {
	f   fwdSpawnFrame
	fds []int
	err error
}

type fwdSpawner struct {
	conn       *rpcConn
	sem        chan struct{}
	maxPending int
	hup        chan os.Signal
	reapWake   chan struct{}
	needsFdAck bool

	writeMu sync.Mutex

	mu         sync.Mutex
	closing    bool
	inflight   map[int64]*fwdSpawnerOp
	pendingFds map[int64]*pendingFdEntry
	unreaped   map[int]struct{}
	wg         sync.WaitGroup
}

func (s *fwdSpawner) loop() error {
	events := make(chan fwdSpawnerEvent, 8)
	stopRead := make(chan struct{})
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			f, fds, err := readFwdSpawnFrame(s.conn)
			select {
			case events <- fwdSpawnerEvent{f: f, fds: fds, err: err}:
			case <-stopRead:
				closeFds(fds)
				return
			}
			if err != nil {
				return
			}
		}
	}()
	defer func() {
		close(stopRead)
		s.conn.c.Close()
		<-readerDone
		for {
			select {
			case ev := <-events:
				closeFds(ev.fds)
			default:
				return
			}
		}
	}()

	sigchld := make(chan os.Signal, 1)
	signal.Notify(sigchld, syscall.SIGCHLD)
	defer signal.Stop(sigchld)

	for {
		select {
		case <-s.hup:
			s.teardown()
			return nil
		case <-sigchld:
			s.sweepUnreaped()
		case <-s.reapWake:
			s.sweepUnreaped()
		case ev := <-events:
			if ev.err != nil {
				s.teardown()
				return nil
			}
			closeFds(ev.fds) // requests to ssh-fwd-spawner carry no fds
			if s.dispatch(ev.f) {
				s.teardown()
				return nil
			}
		}
	}
}

// dispatch handles one inbound request frame and reports whether the
// spawner should enter teardown.
func (s *fwdSpawner) dispatch(f fwdSpawnFrame) (stop bool) {
	if f.ID == 0 {
		return false
	}
	switch f.Op {
	case opPing:
		s.reply(fwdSpawnFrame{ID: f.ID, Op: opPing, OK: true})
		return false
	case opClose:
		s.reply(fwdSpawnFrame{ID: f.ID, Op: opClose, OK: true})
		return true
	case opFdAck:
		s.ackPendingFds(f.ID)
		return false
	case opCancel:
		s.mu.Lock()
		op := s.inflight[f.ID]
		s.mu.Unlock()
		if op != nil {
			op.abort()
		}
		return false
	case opDial, opListen:
		s.startOp(f)
		return false
	default:
		s.reply(fwdSpawnErr(f.ID, f.Op, fmt.Errorf("unknown op %q", f.Op)))
		return false
	}
}

func (s *fwdSpawner) ackPendingFds(id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.pendingFds[id]
	if !ok {
		return
	}
	if e.writing {
		e.close = true
		return
	}
	delete(s.pendingFds, id)
	closeFds(e.fds)
}

func fwdSpawnErr(id int64, op string, err error) fwdSpawnFrame {
	msg := fmt.Sprint(err)
	if len(msg) > fwdSpawnerMaxErrLen {
		msg = msg[:fwdSpawnerMaxErrLen] + "... (truncated)"
	}
	return fwdSpawnFrame{ID: id, Op: op, Err: msg}
}

func (s *fwdSpawner) reply(f fwdSpawnFrame) {
	s.writeMu.Lock()
	err := writeFwdSpawnFrame(s.conn, f)
	s.writeMu.Unlock()
	if err != nil {
		// Fail closed so the client observes RPC closure instead of
		// waiting indefinitely for a reply that could not be delivered.
		s.conn.c.Close()
	}
}

func (s *fwdSpawner) replyFD(f fwdSpawnFrame, fds ...int) {
	var entry *pendingFdEntry
	if s.needsFdAck {
		entry = &pendingFdEntry{fds: fds, writing: true}
		s.mu.Lock()
		if s.closing {
			s.mu.Unlock()
			closeFds(fds)
			return
		}
		// Publish ownership before writing so an immediate opFdAck from
		// the client cannot race ahead of registration and leak fds.
		s.pendingFds[f.ID] = entry
		s.mu.Unlock()
	}

	s.writeMu.Lock()
	err := writeFwdSpawnFrame(s.conn, f, fds...)
	s.writeMu.Unlock()

	if !s.needsFdAck {
		closeFds(fds)
		if err != nil {
			s.conn.c.Close()
		}
		return
	}

	s.mu.Lock()
	entry.writing = false
	if err != nil || entry.close || s.closing {
		if s.pendingFds[f.ID] == entry {
			delete(s.pendingFds, f.ID)
			closeFds(entry.fds)
		}
	}
	s.mu.Unlock()
	if err != nil {
		s.conn.c.Close()
	}
}

func validateFwdSpawnerOp(f fwdSpawnFrame) (fwdChildSpec, func(payload string) fwdSpawnFrame, error) {
	switch f.Op {
	case opDial:
		if f.Net != "tcp" {
			return fwdChildSpec{}, nil, fmt.Errorf("dial: spawner only supports tcp, got %q", f.Net)
		}
		if err := validateFwdDial(f.Net, f.Addr); err != nil {
			return fwdChildSpec{}, nil, err
		}
		return fwdChildSpec{op: "dial", net: "tcp", addr: f.Addr}, func(string) fwdSpawnFrame {
			return fwdSpawnFrame{ID: f.ID, Op: opDial, OK: true}
		}, nil

	case opListen:
		spec := fwdChildSpec{op: "listen"}
		switch {
		case f.Agent:
			spec.agent = true
		case f.Net == "unix":
			if f.Addr == "" || !filepath.IsAbs(f.Addr) {
				return fwdChildSpec{}, nil, errors.New("listen unix: addr must be an absolute socket path")
			}
			spec.net, spec.addr, spec.unlink = "unix", f.Addr, f.Unlink
		case f.Net == "tcp":
			if f.Addr == "" {
				return fwdChildSpec{}, nil, errors.New("listen tcp: addr is required")
			}
			spec.net, spec.addr = "tcp", f.Addr
		default:
			return fwdChildSpec{}, nil, fmt.Errorf("listen: network %q not supported (unix, tcp, or agent)", f.Net)
		}
		return spec, func(payload string) fwdSpawnFrame {
			rl := fwdSpawnFrame{ID: f.ID, Op: opListen, OK: true}
			switch {
			case f.Agent:
				if err := checkAgentSocketPath(payload); err != nil {
					return fwdSpawnErr(f.ID, opListen, err)
				}
				rl.Path = payload
			case f.Net == "unix":
				rl.Path = f.Addr
			case f.Net == "tcp":
				rl.Addr = payload
			}
			return rl
		}, nil

	default:
		return fwdChildSpec{}, nil, fmt.Errorf("unknown op %q", f.Op)
	}
}

// checkAgentSocketPath validates the socket path a forwarding child
// reports for the agent-forwarding listen op. The child runs as the
// connection's user, and tailscaled removes the socket's directory as
// root when the session closes, so a misbehaving child must not be able
// to steer that removal elsewhere: the path must be a listener.sock
// directly inside an auth-agent temp directory directly inside
// agentDirRoot.
func checkAgentSocketPath(p string) error {
	if !filepath.IsAbs(p) {
		return fmt.Errorf("agent socket path %q is not absolute", p)
	}
	if filepath.Base(p) != "listener.sock" {
		return fmt.Errorf("agent socket path %q does not name listener.sock", p)
	}
	dir := filepath.Dir(p)
	if filepath.Dir(dir) != agentDirRoot {
		return fmt.Errorf("agent socket %q is not directly inside %s", p, agentDirRoot)
	}
	if base := filepath.Base(dir); !strings.HasPrefix(base, "auth-agent") {
		return fmt.Errorf("agent socket %q is not inside an auth-agent directory", p)
	}
	return nil
}

func (s *fwdSpawner) startOp(f fwdSpawnFrame) {
	spec, buildReply, err := validateFwdSpawnerOp(f)
	if err != nil {
		s.reply(fwdSpawnErr(f.ID, f.Op, err))
		return
	}
	op := newFwdSpawnerOp()
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		s.reply(fwdSpawnErr(f.ID, f.Op, errors.New("spawner closing")))
		return
	}
	if len(s.inflight) >= s.maxPending {
		s.mu.Unlock()
		s.reply(fwdSpawnErr(f.ID, f.Op, errors.New("too many pending forwarding requests")))
		return
	}
	if _, dup := s.inflight[f.ID]; dup {
		s.mu.Unlock()
		s.reply(fwdSpawnErr(f.ID, f.Op, fmt.Errorf("duplicate request ID %d", f.ID)))
		return
	}
	s.inflight[f.ID] = op
	s.wg.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.wg.Done()
		defer func() {
			s.mu.Lock()
			if s.inflight[f.ID] == op {
				delete(s.inflight, f.ID)
			}
			s.mu.Unlock()
		}()
		s.runOp(op, f, spec, buildReply)
	}()
}

func (s *fwdSpawner) runOp(op *fwdSpawnerOp, f fwdSpawnFrame, spec fwdChildSpec, buildReply func(payload string) fwdSpawnFrame) {
	if op.isAborted() {
		s.reply(fwdSpawnErr(f.ID, f.Op, context.Canceled))
		return
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-op.abortCh:
		s.reply(fwdSpawnErr(f.ID, f.Op, context.Canceled))
		return
	}
	if op.isAborted() {
		s.reply(fwdSpawnErr(f.ID, f.Op, context.Canceled))
		return
	}

	start := time.Now()
	ma := monitorArgs{
		uid:  f.UID,
		gid:  f.GID,
		gids: f.Groups,
	}
	cmd, result, err := fwdSpawnChildCreds(ma, spec)
	if err != nil {
		s.reply(fwdSpawnErr(f.ID, f.Op, err))
		return
	}
	pid := cmd.Process.Pid
	defer cmd.Process.Release()
	if !op.attachResult(result) {
		// Wait4 has not been called yet, so pid/pgid is still reserved.
		_ = killGroup(pid, unix.SIGKILL)
		result.Close()
		if !reapPIDNonBlocking(pid, 500*time.Millisecond) {
			s.trackUnreaped(pid)
		}
		s.reply(fwdSpawnErr(f.ID, f.Op, context.Canceled))
		return
	}

	ok, payload, fds, rerr := fwdReadResult(result, start.Add(monFwdOpDeadline), 1)
	op.clearResult()
	result.Close()

	if rerr != nil || op.isAborted() {
		closeFds(fds)
		// Wait4 has not been called yet, so pid/pgid is still reserved.
		_ = killGroup(pid, unix.SIGKILL)
		if !reapPIDNonBlocking(pid, 500*time.Millisecond) {
			s.trackUnreaped(pid)
		}
		if op.isAborted() {
			s.reply(fwdSpawnErr(f.ID, f.Op, context.Canceled))
		} else {
			s.reply(fwdSpawnErr(f.ID, f.Op, fmt.Errorf("%s: %w", f.Op, rerr)))
		}
		return
	}
	if !ok {
		s.reply(fwdSpawnErr(f.ID, f.Op, errors.New(payload)))
		s.reapOneShotPID(pid, op.abortCh)
		return
	}
	rf := buildReply(payload)
	if !rf.OK {
		closeFds(fds)
		s.reply(rf)
		s.reapOneShotPID(pid, op.abortCh)
		return
	}
	// Deliver the socket to tailscaled before waiting for the one-shot
	// child's exit so callers do not pay child-teardown latency.
	s.replyFD(rf, fds...)
	s.reapOneShotPID(pid, op.abortCh)
}

// trackUnreaped hands a child PID that has already been SIGKILLed by
// its sole owner runOp goroutine to loop's SIGCHLD reaper when the
// bounded reap wait expires. Tracked PIDs are never signaled again.
func (s *fwdSpawner) trackUnreaped(pid int) {
	s.mu.Lock()
	s.unreaped[pid] = struct{}{}
	s.mu.Unlock()
	select {
	case s.reapWake <- struct{}{}:
	default:
	}
}

// sweepUnreaped reaps any previously SIGKILLed children that outlived
// their initial reap window. It runs only on loop's goroutine so
// Wait4 calls on a tracked PID never race.
func (s *fwdSpawner) sweepUnreaped() {
	s.mu.Lock()
	if len(s.unreaped) == 0 {
		s.mu.Unlock()
		return
	}
	pids := make([]int, 0, len(s.unreaped))
	for pid := range s.unreaped {
		pids = append(pids, pid)
	}
	s.mu.Unlock()

	for _, pid := range pids {
		if tryReapPID(pid) {
			s.mu.Lock()
			delete(s.unreaped, pid)
			s.mu.Unlock()
		}
	}
}

// tryReapPID attempts a non-blocking wait4 on pid and reports whether
// pid has been reaped or is no longer a child.
func tryReapPID(pid int) bool {
	var ws unix.WaitStatus
	for {
		wpid, err := unix.Wait4(pid, &ws, unix.WNOHANG, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return err != nil || wpid == pid
	}
}

// reapPIDNonBlocking polls wait4(WNOHANG) on pid for up to budget.
func reapPIDNonBlocking(pid int, budget time.Duration) bool {
	if tryReapPID(pid) {
		return true
	}
	deadline := time.Now().Add(budget)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for time.Now().Before(deadline) {
		<-ticker.C
		if tryReapPID(pid) {
			return true
		}
	}
	return tryReapPID(pid)
}

// reapOneShotPID reaps pid from a single owner goroutine using
// non-blocking wait4(WNOHANG). If pid does not exit within
// monTeardownReap or if abortCh closes, it re-checks wait4(WNOHANG)
// before calling killGroup(pid, SIGKILL) so it can never signal a
// recycled PID or process group on any Unix platform.
func (s *fwdSpawner) reapOneShotPID(pid int, abortCh <-chan struct{}) {
	if tryReapPID(pid) {
		return
	}
	deadline := time.NewTimer(monTeardownReap)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if tryReapPID(pid) {
				return
			}
		case <-abortCh:
			if tryReapPID(pid) {
				return
			}
			_ = killGroup(pid, unix.SIGKILL)
			if !reapPIDNonBlocking(pid, 500*time.Millisecond) {
				s.trackUnreaped(pid)
			}
			return
		case <-deadline.C:
			if tryReapPID(pid) {
				return
			}
			_ = killGroup(pid, unix.SIGKILL)
			if !reapPIDNonBlocking(pid, 500*time.Millisecond) {
				s.trackUnreaped(pid)
			}
			return
		}
	}
}

func (s *fwdSpawner) teardown() {
	s.mu.Lock()
	s.closing = true
	for id, e := range s.pendingFds {
		if e.writing {
			e.close = true
			continue
		}
		delete(s.pendingFds, id)
		closeFds(e.fds)
	}
	ops := make([]*fwdSpawnerOp, 0, len(s.inflight))
	for _, op := range s.inflight {
		ops = append(ops, op)
	}
	s.mu.Unlock()

	for _, op := range ops {
		op.abort()
	}

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(monTeardownReap)
	select {
	case <-done:
	case <-timer.C:
	}
	timer.Stop()
	s.sweepUnreaped()
	s.conn.c.Close()
}
