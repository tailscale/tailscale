// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_dbus

package webbrowser

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	dbus "github.com/godbus/dbus/v5"
	"tailscale.com/util/cibuild"
)

// privateBusConfig has no service directories or includes, so no name on
// the bus can be activated, the real desktop portal included.
const privateBusConfig = `<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path=%DIR%/bus</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
`

// waitTimeout bounds waits for events that should happen promptly.
const waitTimeout = time.Minute

type openURICall struct {
	parent, uri string
	options     int
}

// fakePortal implements org.freedesktop.portal.OpenURI.OpenURI.
type fakePortal struct {
	err      *dbus.Error
	block    chan struct{} // if non-nil, OpenURI waits until it is closed
	received chan struct{} // if non-nil, OpenURI sends to it on each call

	mu      sync.Mutex
	calls   []openURICall
	senders []dbus.Sender
}

func (p *fakePortal) OpenURI(sender dbus.Sender, parent, uri string, options map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
	p.mu.Lock()
	p.calls = append(p.calls, openURICall{parent, uri, len(options)})
	p.senders = append(p.senders, sender)
	p.mu.Unlock()
	if p.received != nil {
		p.received <- struct{}{}
	}
	if p.block != nil {
		<-p.block
	}
	if p.err != nil {
		return "", p.err
	}
	return "/org/freedesktop/portal/desktop/request/1_1/t", nil
}

func (p *fakePortal) got() []openURICall {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.calls)
}

func (p *fakePortal) gotSenders() []dbus.Sender {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.senders)
}

// noOpenURI is exported on the portal interface but lacks OpenURI.
type noOpenURI struct{}

func (noOpenURI) OpenFile() *dbus.Error { return nil }

// newTestBus starts a private bus with no activatable services and returns
// its address, the directory holding its socket "bus", and a connection that
// may own the portal name.
func newTestBus(t *testing.T) (addr, dir string, server *dbus.Conn) {
	t.Helper()
	if _, err := exec.LookPath("dbus-daemon"); err != nil {
		if cibuild.On() {
			t.Fatal("dbus-daemon not found in PATH; install the dbus package so CI runs this test")
		}
		t.Skip("dbus-daemon not found in PATH")
	}
	dir = t.TempDir()
	config := filepath.Join(dir, "bus.conf")
	if err := os.WriteFile(config, []byte(strings.ReplaceAll(privateBusConfig, "%DIR%", dir)), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("dbus-daemon", "--nofork", "--print-address=1", "--config-file="+config)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting dbus-daemon: %v", err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
	})
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("reading dbus-daemon address: %v", err)
	}
	addr = strings.TrimSpace(line)
	server, err = dbus.Connect(addr)
	if err != nil {
		t.Fatalf("connecting to private bus: %v", err)
	}
	t.Cleanup(func() { server.Close() })
	return addr, dir, server
}

func exportPortal(t *testing.T, conn *dbus.Conn, v any) {
	t.Helper()
	if err := conn.Export(v, "/org/freedesktop/portal/desktop", "org.freedesktop.portal.OpenURI"); err != nil {
		t.Fatalf("exporting portal: %v", err)
	}
	reply, err := conn.RequestName("org.freedesktop.portal.Desktop", dbus.NameFlagDoNotQueue)
	if err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("requesting portal name: reply=%v err=%v", reply, err)
	}
}

// resetPortalConn closes and forgets the cached connection now and when t
// ends.
func resetPortalConn(t *testing.T) {
	reset := func() {
		portalMu.Lock()
		conn := portalConn
		portalConn = nil
		portalMu.Unlock()
		if conn != nil {
			conn.Close()
		}
	}
	reset()
	t.Cleanup(reset)
}

func setPortalTimeout(t *testing.T, d time.Duration) {
	old := portalTimeout
	portalTimeout = d
	t.Cleanup(func() { portalTimeout = old })
}

func setConnectTimeout(t *testing.T, d time.Duration) {
	old := connectTimeout
	connectTimeout = d
	t.Cleanup(func() { connectTimeout = old })
}

// setEnv sets the environment Open looks at, with no SSH session, no
// display and no session bus unless env says otherwise. It points PATH at an
// empty directory, so call it after newTestBus.
func setEnv(t *testing.T, env map[string]string) {
	for _, k := range []string{"SSH_CLIENT", "SSH_TTY", "DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS"} {
		t.Setenv(k, env[k])
	}
	if v, ok := env["XDG_RUNTIME_DIR"]; ok {
		t.Setenv("XDG_RUNTIME_DIR", v)
	} else {
		t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	}
	t.Setenv("PATH", t.TempDir())
}

func TestOpen(t *testing.T) {
	portalErr := &dbus.Error{
		Name: "org.freedesktop.portal.Error.Failed",
		Body: []any{"cannot open https://login.tailscale.com/a/abc123"},
	}
	hostileErr := &dbus.Error{
		Name: "org.example.abc123",
		Body: []any{"cannot open https://login.tailscale.com/a/abc123"},
	}
	xdgErr := errors.New("xdg-open failed")
	oneCall := []openURICall{{parent: "", uri: "https://login.tailscale.com/a/abc123", options: 0}}
	tests := []struct {
		name       string
		portal     any // nil: no portal on the bus
		env        map[string]string
		runtimeBus bool          // if true, XDG_RUNTIME_DIR holds the bus socket
		timeout    time.Duration // if non-zero, replaces portalTimeout
		xdgErr     error
		wantErr    string // exact error text
		wantErrIs  error
		wantCalls  []openURICall // checked if portal is a *fakePortal
		wantXDG    []browserCall
		wantErrHas string
	}{
		{
			name:      "portal-ok",
			portal:    &fakePortal{},
			wantCalls: oneCall,
		},
		{
			name:    "no-portal-display",
			env:     map[string]string{"DISPLAY": ":0"},
			wantXDG: []browserCall{{"xdg-open", "https://login.tailscale.com/a/abc123"}},
		},
		{
			name:    "no-portal-no-display",
			wantErr: "webbrowser: desktop portal: org.freedesktop.DBus.Error.ServiceUnknown; no display for xdg-open",
		},
		{
			name:      "portal-error",
			portal:    &fakePortal{err: portalErr},
			env:       map[string]string{"WAYLAND_DISPLAY": "wayland-0"},
			wantErr:   "webbrowser: desktop portal: request failed",
			wantCalls: oneCall,
		},
		{
			name:      "portal-hostile-name",
			portal:    &fakePortal{err: hostileErr},
			env:       map[string]string{"WAYLAND_DISPLAY": "wayland-0"},
			wantErr:   "webbrowser: desktop portal: request failed",
			wantCalls: oneCall,
		},
		{
			name:       "unknown-method-fallback-fails",
			portal:     noOpenURI{},
			env:        map[string]string{"WAYLAND_DISPLAY": "wayland-0"},
			xdgErr:     xdgErr,
			wantErrIs:  xdgErr,
			wantErrHas: "org.freedesktop.DBus.Error.UnknownMethod",
			wantXDG:    []browserCall{{"xdg-open", "https://login.tailscale.com/a/abc123"}},
		},
		{
			name:      "portal-timeout",
			portal:    &fakePortal{block: make(chan struct{})},
			env:       map[string]string{"WAYLAND_DISPLAY": "wayland-0"},
			timeout:   10 * time.Millisecond,
			wantErrIs: context.DeadlineExceeded,
		},
		{
			name:    "no-bus",
			env:     map[string]string{"DBUS_SESSION_BUS_ADDRESS": ""},
			wantErr: "webbrowser: desktop portal: no session bus; no display for xdg-open",
		},
		{
			name:    "no-bus-display",
			env:     map[string]string{"DISPLAY": ":0", "DBUS_SESSION_BUS_ADDRESS": ""},
			wantXDG: []browserCall{{"xdg-open", "https://login.tailscale.com/a/abc123"}},
		},
		{
			name:    "autolaunch-no-runtime-bus",
			env:     map[string]string{"DBUS_SESSION_BUS_ADDRESS": "autolaunch:"},
			wantErr: "webbrowser: desktop portal: no session bus; no display for xdg-open",
		},
		{
			name:       "runtime-dir-bus",
			portal:     &fakePortal{},
			env:        map[string]string{"DISPLAY": ":0", "DBUS_SESSION_BUS_ADDRESS": ""},
			runtimeBus: true,
			wantCalls:  oneCall,
		},
		{
			name:       "autolaunch-runtime-dir-bus",
			portal:     &fakePortal{},
			env:        map[string]string{"DISPLAY": ":0", "DBUS_SESSION_BUS_ADDRESS": "autolaunch:"},
			runtimeBus: true,
			wantCalls:  oneCall,
		},
		{
			name:    "ssh-gate",
			portal:  &fakePortal{},
			env:     map[string]string{"SSH_TTY": "/dev/pts/0", "DISPLAY": ":0"},
			wantErr: "webbrowser: not opening a browser from an SSH session",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr, dir, server := newTestBus(t)
			env := map[string]string{"DBUS_SESSION_BUS_ADDRESS": addr}
			if tt.runtimeBus {
				env["XDG_RUNTIME_DIR"] = dir
			}
			for k, v := range tt.env {
				env[k] = v
			}
			setEnv(t, env)
			resetPortalConn(t)
			if tt.portal != nil {
				exportPortal(t, server, tt.portal)
			}
			if p, ok := tt.portal.(*fakePortal); ok && p.block != nil {
				t.Cleanup(func() { close(p.block) })
			}
			if tt.timeout != 0 {
				setPortalTimeout(t, tt.timeout)
			}
			xdgCalls := stubStartBrowser(t, map[string]error{"xdg-open": tt.xdgErr})

			err := Open(testAuthURL)
			switch {
			case tt.wantErr != "":
				if err == nil || err.Error() != tt.wantErr {
					t.Errorf("Open error = %v, want %q", err, tt.wantErr)
				}
			case tt.wantErrIs != nil:
				if !errors.Is(err, tt.wantErrIs) {
					t.Fatalf("Open error = %v, want one wrapping %v", err, tt.wantErrIs)
				}
			case err != nil:
				t.Errorf("Open: %v", err)
			}
			if tt.wantErrHas != "" && !strings.Contains(err.Error(), tt.wantErrHas) {
				t.Errorf("Open error = %q, want it to contain %q", err, tt.wantErrHas)
			}
			if err != nil && strings.Contains(err.Error(), testAuthURL) {
				t.Errorf("Open error %q contains the URL", err)
			}
			// A timed-out call may or may not have reached the fake.
			if p, ok := tt.portal.(*fakePortal); ok && tt.timeout == 0 {
				if got := p.got(); !slices.Equal(got, tt.wantCalls) {
					t.Errorf("portal calls = %+v, want %+v", got, tt.wantCalls)
				}
			}
			if got := xdgCalls(); !slices.Equal(got, tt.wantXDG) {
				t.Errorf("xdg-open calls = %q, want %q", got, tt.wantXDG)
			}
		})
	}
	t.Run("reconnect", testOpenReconnect)
	t.Run("reuse", testOpenReuse)
	t.Run("conn-error-closes", testOpenConnErrorCloses)
	t.Run("stale-cleared", testOpenStaleCleared)
	t.Run("connect-timeout", testOpenConnectTimeout)
}

// testOpenConnectTimeout checks that Open gives up on a session bus that
// accepts the connection but stops answering, closes the connection and falls
// back to xdg-open, since the URL never reached a portal.
func testOpenConnectTimeout(t *testing.T) {
	tests := []struct {
		name    string
		authOK  bool // if true, the bus completes auth and then ignores Hello
		wantLog []string
	}{
		{name: "auth", wantLog: []string{"AUTH"}},
		{name: "hello", authOK: true, wantLog: []string{"AUTH", "AUTH EXTERNAL", "NEGOTIATE_UNIX_FD", "BEGIN"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Not t.TempDir: its path may be too long for a unix socket.
			dir, err := os.MkdirTemp("", "webbrowser")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(dir) })
			ln, err := net.Listen("unix", filepath.Join(dir, "bus"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { ln.Close() })

			var log []string
			closed := make(chan error, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					closed <- err
					return
				}
				defer c.Close()
				closed <- fakeHungBus(c, tt.authOK, &log)
			}()

			setEnv(t, map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:path=" + filepath.Join(dir, "bus"), "DISPLAY": ":0"})
			resetPortalConn(t)
			setConnectTimeout(t, 10*time.Millisecond)
			xdgCalls := stubStartBrowser(t, nil)

			if err := Open(testAuthURL); err != nil {
				t.Fatalf("Open: %v", err)
			}
			select {
			case err := <-closed:
				if err != nil {
					t.Fatalf("fake bus: %v", err)
				}
			case <-time.After(waitTimeout):
				t.Fatal("Open did not close its connection to the bus")
			}
			if !slices.Equal(log, tt.wantLog) {
				t.Errorf("fake bus got %q, want %q", log, tt.wantLog)
			}
			want := []browserCall{{"xdg-open", "https://login.tailscale.com/a/abc123"}}
			if got := xdgCalls(); !slices.Equal(got, want) {
				t.Errorf("xdg-open calls = %q, want %q", got, want)
			}
			portalMu.Lock()
			cached := portalConn
			portalMu.Unlock()
			if cached != nil {
				t.Error("connection cached after a connect timeout")
			}
		})
	}
}

// fakeHungBus reads the client's auth lines from c and appends each one,
// without arguments, to log. If authOK, it accepts EXTERNAL auth; otherwise
// it never answers. It returns nil once the client closes c.
func fakeHungBus(c net.Conn, authOK bool, log *[]string) error {
	r := bufio.NewReader(c)
	if b, err := r.ReadByte(); err != nil || b != 0 {
		return fmt.Errorf("reading leading NUL: %q, %v", b, err)
	}
	for {
		line, err := r.ReadString('\n')
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		line = strings.TrimSuffix(line, "\r\n")
		if strings.HasPrefix(line, "AUTH EXTERNAL ") {
			line = "AUTH EXTERNAL"
		}
		*log = append(*log, line)
		if !authOK {
			continue
		}
		var reply string
		switch line {
		case "AUTH":
			reply = "REJECTED EXTERNAL"
		case "AUTH EXTERNAL":
			reply = "OK 0123456789abcdef0123456789abcdef"
		case "NEGOTIATE_UNIX_FD":
			reply = "AGREE_UNIX_FD"
		case "BEGIN":
			// The client now sends Hello. Ignore it and everything after.
			_, err := io.Copy(io.Discard, r)
			return err
		}
		if _, err := io.WriteString(c, reply+"\r\n"); err != nil {
			return err
		}
	}
}

// cachedConn opens testAuthURL through the portal and returns the connection
// it cached.
func cachedConn(t *testing.T) *dbus.Conn {
	t.Helper()
	if reason, err := openPortal(testAuthURL); reason != "" || err != nil {
		t.Fatalf("openPortal = %q, %v; want success", reason, err)
	}
	portalMu.Lock()
	defer portalMu.Unlock()
	if portalConn == nil || !portalConn.Connected() {
		t.Fatal("no connected cached connection after a successful call")
	}
	return portalConn
}

func testOpenConnErrorCloses(t *testing.T) {
	addr, _, server := newTestBus(t)
	setEnv(t, map[string]string{"DBUS_SESSION_BUS_ADDRESS": addr})
	resetPortalConn(t)
	p := &fakePortal{}
	exportPortal(t, server, p)
	conn := cachedConn(t)

	// godbus fails to encode a string that isn't UTF-8 and leaves the
	// connection up.
	reason, err := openPortal("https://login.tailscale.com/a/\xff")
	if reason != "" || err == nil || err.Error() != "webbrowser: desktop portal: connection error" {
		t.Fatalf("openPortal = %q, %v; want %q", reason, err, "webbrowser: desktop portal: connection error")
	}
	portalMu.Lock()
	cached := portalConn
	portalMu.Unlock()
	if cached != nil {
		t.Error("connection still cached after a connection error")
	}
	if conn.Connected() {
		t.Error("dropped connection not closed")
	}
	if got := len(p.got()); got != 1 {
		t.Errorf("portal got %d calls, want 1", got)
	}
}

func testOpenStaleCleared(t *testing.T) {
	addr, _, server := newTestBus(t)
	setEnv(t, map[string]string{"DBUS_SESSION_BUS_ADDRESS": addr})
	resetPortalConn(t)
	exportPortal(t, server, &fakePortal{})
	cachedConn(t).Close()

	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	if reason, err := openPortal(testAuthURL); reason != "no session bus" || err != nil {
		t.Fatalf("openPortal = %q, %v; want %q, nil", reason, err, "no session bus")
	}
	portalMu.Lock()
	cached := portalConn
	portalMu.Unlock()
	if cached != nil {
		t.Error("disconnected connection still cached")
	}
}

func testOpenReconnect(t *testing.T) {
	addr, _, server := newTestBus(t)
	setEnv(t, map[string]string{"DBUS_SESSION_BUS_ADDRESS": addr, "WAYLAND_DISPLAY": "wayland-0"})
	resetPortalConn(t)
	setPortalTimeout(t, waitTimeout)
	p := &fakePortal{block: make(chan struct{}), received: make(chan struct{}, 2)}
	var unblockOnce sync.Once
	unblock := func() { unblockOnce.Do(func() { close(p.block) }) }
	t.Cleanup(unblock)
	exportPortal(t, server, p)
	xdgCalls := stubStartBrowser(t, nil)

	errc := make(chan error, 1)
	go func() { errc <- Open(testAuthURL) }()
	select {
	case <-p.received:
	case <-time.After(waitTimeout):
		t.Fatal("portal got no call")
	}
	portalMu.Lock()
	conn := portalConn
	portalMu.Unlock()
	if conn == nil {
		t.Fatal("no cached connection while the call is pending")
	}
	conn.Close()
	var err error
	select {
	case err = <-errc:
	case <-time.After(waitTimeout):
		t.Fatal("Open did not return after the connection closed")
	}
	if err == nil || err.Error() != "webbrowser: desktop portal: connection error" {
		t.Fatalf("Open error = %v, want %q", err, "webbrowser: desktop portal: connection error")
	}
	if got := xdgCalls(); len(got) != 0 {
		t.Errorf("xdg-open calls = %q, want none", got)
	}

	unblock()
	if err := Open(testAuthURL); err != nil {
		t.Fatalf("second Open: %v", err)
	}
	senders := p.gotSenders()
	if len(senders) != 2 || senders[0] == senders[1] {
		t.Errorf("portal senders = %q, want two different connections", senders)
	}
}

func testOpenReuse(t *testing.T) {
	addr, _, server := newTestBus(t)
	setEnv(t, map[string]string{"DBUS_SESSION_BUS_ADDRESS": addr})
	resetPortalConn(t)
	p := &fakePortal{}
	exportPortal(t, server, p)
	stubStartBrowser(t, nil)

	for range 2 {
		if err := Open(testAuthURL); err != nil {
			t.Fatalf("Open: %v", err)
		}
	}
	senders := p.gotSenders()
	if len(senders) != 2 || senders[0] != senders[1] {
		t.Errorf("portal senders = %q, want the same connection twice", senders)
	}
}
