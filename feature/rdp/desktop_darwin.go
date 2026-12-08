// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin && !ios && cgo

package rdp

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
	"time"

	"github.com/tailscale/yardparty/deskipc"
	"github.com/tailscale/yardparty/macdesk"
	"github.com/tailscale/yardparty/notify"
	"github.com/tailscale/yardparty/rdp"
	"tailscale.com/cmd/tailscaled/childproc"
)

func registerChildProc() {
	childproc.Add("rdp-helper", runRDPHelper)
}

type platformState struct {
	hub      *deskipc.Hub
	cmd      *exec.Cmd
	client   *deskipc.Client
	waitDone chan struct{}
}

type stdioPair struct {
	r io.ReadCloser
	w io.WriteCloser
}

func (p stdioPair) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p stdioPair) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p stdioPair) Close() error {
	_ = p.r.Close()
	return p.w.Close()
}

func (p *platformState) start(e *extension) {
	if p.hub != nil {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		e.logf("failed to locate tailscaled executable for macOS helper: %v", err)
		return
	}

	var cmd *exec.Cmd
	if os.Geteuid() == 0 {
		uid, gid, err := consoleUserID()
		if err != nil {
			e.logf("cannot start macOS desktop helper: %v", err)
			return
		}
		uidStr := strconv.FormatUint(uint64(uid), 10)
		gidStr := strconv.FormatUint(uint64(gid), 10)
		cmd = exec.Command("/bin/launchctl", "asuser", uidStr, exe, "be-child", "rdp-helper", "-uid", uidStr, "-gid", gidStr)
		if u, err := user.LookupId(uidStr); err == nil {
			cmd.Env = append(os.Environ(), "HOME="+u.HomeDir, "USER="+u.Username)
		}
	} else {
		cmd = exec.Command(exe, "be-child", "rdp-helper")
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		e.logf("macOS desktop helper stdin pipe: %v", err)
		return
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		stdin.Close()
		e.logf("macOS desktop helper stdout pipe: %v", err)
		return
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		stdin.Close()
		stdout.Close()
		e.logf("macOS desktop helper stderr pipe: %v", err)
		return
	}
	if err := cmd.Start(); err != nil {
		stdin.Close()
		stdout.Close()
		stderr.Close()
		e.logf("failed to start macOS desktop helper: %v", err)
		return
	}

	hub := deskipc.NewHub()
	client := deskipc.NewClient(stdioPair{r: stdout, w: stdin})
	hub.Set(client)

	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			e.logf("helper: %s", sc.Text())
		}
	}()

	waitDone := make(chan struct{})
	go func() {
		defer close(waitDone)
		if err := cmd.Wait(); err != nil {
			e.logf("macOS desktop helper exited: %v", err)
		}
		hub.Set(nil)
	}()

	p.hub = hub
	p.cmd = cmd
	p.client = client
	p.waitDone = waitDone
}

func (p *platformState) detach() func() {
	hub := p.hub
	cmd := p.cmd
	client := p.client
	waitDone := p.waitDone
	p.hub = nil
	p.cmd = nil
	p.client = nil
	p.waitDone = nil
	if hub == nil {
		return nil
	}
	return func() {
		hub.Set(nil)
		if client != nil {
			client.Close()
		}
		if waitDone == nil {
			return
		}
		select {
		case <-waitDone:
		case <-time.After(2 * time.Second):
			if cmd != nil && cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-waitDone
		}
	}
}

func (p *platformState) newDesktop(e *extension) (rdp.Desktop, error) {
	e.mu.Lock()
	hub := p.hub
	e.mu.Unlock()
	if hub == nil {
		return nil, errors.New("macOS desktop helper is not running (no interactive console user logged in?)")
	}
	return hub.NewDesktop()
}

// consoleUserID returns the UID and GID of the active macOS GUI console user
// by inspecting /dev/console.
func consoleUserID() (uid, gid uint32, err error) {
	fi, err := os.Stat("/dev/console")
	if err != nil {
		return 0, 0, fmt.Errorf("stat /dev/console: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, errors.New("unexpected stat type for /dev/console")
	}
	if st.Uid == 0 {
		return 0, 0, errors.New("no interactive console user logged in")
	}
	return st.Uid, st.Gid, nil
}

// runRDPHelper implements the "tailscaled be-child rdp-helper" child process
// on macOS. It runs AppKit's NSApplication loop on the main thread via
// [notify.RunMain] so [notify.Observe] can display a persistent, click-through,
// capture-excluded NSPanel, while serving [macdesk] over stdin/stdout via
// [deskipc.Serve].
func runRDPHelper(args []string) error {
	fs := flag.NewFlagSet("rdp-helper", flag.ContinueOnError)
	uid := fs.Int("uid", -1, "target UID to drop privileges to when started as root")
	gid := fs.Int("gid", -1, "target GID to drop privileges to when started as root")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if os.Geteuid() == 0 && *uid >= 0 {
		if err := dropPrivileges(*uid, *gid); err != nil {
			return fmt.Errorf("rdp-helper: drop privileges: %w", err)
		}
	}

	// Duplicate stdout for the binary deskipc stream and redirect fd 1 to
	// stderr so any stray C/AppKit stdout output cannot corrupt the protocol.
	outFD, err := syscall.Dup(int(os.Stdout.Fd()))
	if err != nil {
		return fmt.Errorf("rdp-helper: dup stdout: %w", err)
	}
	_ = syscall.Dup2(int(os.Stderr.Fd()), int(os.Stdout.Fd()))
	out := os.NewFile(uintptr(outFD), "ipc-out")
	defer out.Close()

	var serveErr error
	notify.RunMain(func() {
		if screen, ax := macdesk.Permissions(); !screen || !ax {
			log.Printf("macdesk permissions: Screen Recording=%v, Accessibility=%v", screen, ax)
		}
		desk, err := macdesk.New()
		if err != nil {
			serveErr = fmt.Errorf("rdp-helper: %w", err)
			return
		}
		defer desk.Close()
		log.Printf("rdp-helper %d serving macOS desktop", os.Getpid())
		err = deskipc.Serve(struct {
			io.Reader
			io.Writer
		}{os.Stdin, out}, desk)
		log.Printf("rdp-helper %d exiting: %v", os.Getpid(), err)
	})
	return serveErr
}

func dropPrivileges(uid, gid int) error {
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		if gids, err := u.GroupIds(); err == nil {
			groups := make([]int, 0, len(gids))
			for _, gs := range gids {
				if g, err := strconv.Atoi(gs); err == nil {
					groups = append(groups, g)
				}
			}
			if len(groups) > 0 {
				_ = syscall.Setgroups(groups)
			}
		}
	}
	if gid >= 0 {
		if err := syscall.Setgid(gid); err != nil {
			return fmt.Errorf("setgid(%d): %w", gid, err)
		}
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("setuid(%d): %w", uid, err)
	}
	return nil
}
