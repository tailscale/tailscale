// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build (linux && !android) || (darwin && !ios) || freebsd || openbsd

package tailssh

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	gliderssh "github.com/tailscale/gliderssh"
	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
	"tailscale.com/tailcfg"
)

// TestSessionMonitorMandatedTerminationThenDisconnect checks that duration
// and recording failures terminate the target after an immediate disconnect
// while preserving unrelated jobs.
func TestSessionMonitorMandatedTerminationThenDisconnect(t *testing.T) {
	for _, mode := range []string{"duration", "recording"} {
		t.Run(mode, func(t *testing.T) {
			action := &tailcfg.SSHAction{Accept: true}
			message := "Session timeout"
			release := func() {}
			if mode == "duration" {
				action.SessionDuration = 2 * time.Second
			} else {
				message = "recording failed"
				released := make(chan struct{})
				release = sync.OnceFunc(func() { close(released) })
				// Release the upload before waiting for recorder handlers during cleanup.
				recorder := mockRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
					w.(http.Flusher).Flush()
					if _, err := bufio.NewReader(r.Body).ReadBytes('\n'); err != nil {
						return
					}
					<-released
					io.WriteString(w, "{invalid ack}\n")
					w.(http.Flusher).Flush()
				})
				t.Cleanup(release)
				action.Recorders = []netip.AddrPort{netip.MustParseAddrPort(recorder.Listener.Addr().String())}
				action.OnRecordingFailure = &tailcfg.SSHRecorderFailureAction{TerminateSessionWithMessage: message}
			}
			connCh := make(chan *conn, 1)
			addr := newMonitorSessionServerFor(t, nil, nil, &tailcfg.SSHRule{
				SSHUsers: map[string]string{},
				Action:   action,
			}, false, func(c *conn, s gliderssh.Session) {
				connCh <- c
				c.newSSHSession(s).run()
			})
			cl, err := gossh.Dial("tcp", addr, &gossh.ClientConfig{
				HostKeyCallback: gossh.InsecureIgnoreHostKey(),
				Timeout:         10 * time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer cl.Close()
			s, err := cl.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			stdout, err := s.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			stderr, err := s.StderrPipe()
			if err != nil {
				t.Fatal(err)
			}
			fifoPath := filepath.Join(t.TempDir(), "target-alive")
			if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
				t.Fatal(err)
			}
			// Open with O_NONBLOCK so open does not block before the target
			// opens the write end, then switch to blocking mode before wrapping
			// in os.NewFile so Read blocks until the target exits (avoiding
			// Darwin kqueue FIFO issues).
			fifoFD, err := unix.Open(fifoPath, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			if err := unix.SetNonblock(fifoFD, false); err != nil {
				unix.Close(fifoFD)
				t.Fatal(err)
			}
			targetAlive := os.NewFile(uintptr(fifoFD), fifoPath)
			t.Cleanup(func() { targetAlive.Close() })
			quotedFIFO := "'" + strings.ReplaceAll(fifoPath, "'", `'\''`) + "'"
			if err := s.Start(fmt.Sprintf("trap '' HUP; exec 3>%s; echo $$; exec sleep 300", quotedFIFO)); err != nil {
				t.Fatal(err)
			}
			targetCh := make(chan int, 1)
			go func() {
				line, _ := bufio.NewReader(stdout).ReadString('\n')
				pid, _ := strconv.Atoi(strings.TrimSpace(line))
				targetCh <- pid
			}()
			var target int
			select {
			case target = <-targetCh:
				if target <= 1 {
					t.Fatalf("invalid target PID %d", target)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("session did not start")
			}
			// target opened the write end (fd 3) before echoing its PID, so
			// Read blocks while target is alive and returns EOF on exit (or
			// immediately if target has already exited).
			targetDied := make(chan error, 1)
			fifoDone := make(chan struct{})
			go func() {
				defer close(fifoDone)
				var b [1]byte
				_, err := targetAlive.Read(b[:])
				if err == io.EOF {
					err = nil
				}
				targetDied <- err
			}()
			targetExited := false
			t.Cleanup(func() { <-fifoDone })
			t.Cleanup(func() {
				if !targetExited {
					_ = unix.Kill(target, unix.SIGKILL)
				}
			})
			c := <-connCh
			mc := c.connMonitorIfAny()
			if mc == nil {
				t.Fatal("session has no monitor")
			}
			sibInR, sibInW, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				sibInR.Close()
				sibInW.Close()
			})
			sibOutR, sibOutW, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				sibOutR.Close()
				sibOutW.Close()
			})
			null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { null.Close() })
			// The unrelated job uses default SIGHUP handling and stays blocked
			// on stdin until pinged after graceful monitor close.
			sibling, err := mc.Exec(mustCtx(t), []string{"/bin/sh", "-c", "echo ready; read line; echo pong"}, nil, "/", false, nil, sibInR, sibOutW, null)
			if err != nil {
				t.Fatal(err)
			}
			sibInR.Close()
			sibOutW.Close()
			siblingExited := false
			t.Cleanup(func() {
				if !siblingExited {
					_ = unix.Kill(-sibling.PID, unix.SIGKILL)
				}
			})
			sibOut := bufio.NewReader(sibOutR)
			if err := sibOutR.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if line, err := sibOut.ReadString('\n'); err != nil || line != "ready\n" {
				t.Fatalf("unrelated job %d did not start: %q, %v", sibling.PID, line, err)
			}
			messageCh := make(chan bool, 1)
			go func() {
				r := bufio.NewReader(stderr)
				for {
					line, err := r.ReadString('\n')
					if strings.Contains(line, message) {
						messageCh <- true
						return
					}
					if err != nil {
						messageCh <- false
						return
					}
				}
			}()
			release()
			select {
			case ok := <-messageCh:
				if !ok {
					t.Fatal("session ended without its termination message")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("termination message did not arrive")
			}
			cl.Close()
			c.closeConnMonitor()
			select {
			case err := <-targetDied:
				if err != nil {
					t.Fatal(err)
				}
				targetExited = true
			case <-time.After(5 * time.Second):
				t.Fatalf("mandated target %d survived disconnect", target)
			}
			if _, err := io.WriteString(sibInW, "ping\n"); err != nil {
				t.Fatalf("unrelated job %d died on graceful close: %v", sibling.PID, err)
			}
			if err := sibOutR.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if line, err := sibOut.ReadString('\n'); err != nil || line != "pong\n" {
				t.Fatalf("unrelated job %d killed on graceful close: %q, %v", sibling.PID, line, err)
			}
			siblingExited = true
		})
	}
}
