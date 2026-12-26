// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_dbus

package webbrowser

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	dbus "github.com/godbus/dbus/v5"
)

var portalTimeout = 5 * time.Second

var connectTimeout = 5 * time.Second

var (
	portalMu sync.Mutex
	// portalConn is kept open after a call, since closing it may cancel a
	// chooser the portal shows.
	portalConn *dbus.Conn // or nil
)

// fallbackErrors are the D-Bus errors saying there is no portal to deliver
// the request to.
var fallbackErrors = []string{
	"org.freedesktop.DBus.Error.ServiceUnknown",
	"org.freedesktop.DBus.Error.NameHasNoOwner",
	"org.freedesktop.DBus.Error.UnknownMethod",
	"org.freedesktop.DBus.Error.UnknownInterface",
	"org.freedesktop.DBus.Error.UnknownObject",
}

// openPortal asks the desktop portal to open s. If there is no portal to
// deliver the request to, it returns a non-empty fallbackReason and a nil
// error.
func openPortal(s string) (fallbackReason string, err error) {
	conn, reason := sessionConn()
	if conn == nil {
		return reason, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), portalTimeout)
	defer cancel()
	obj := conn.Object("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop")
	err = obj.CallWithContext(ctx, "org.freedesktop.portal.OpenURI.OpenURI", 0, "", s, map[string]dbus.Variant{}).Err
	if err == nil {
		return "", nil
	}
	// Peer-supplied error names and bodies may contain the URL; only local
	// literals go into the returned error.
	name, isDBus := "", false
	if e, ok := errors.AsType[dbus.Error](err); ok {
		name, isDBus = e.Name, true
	} else if e, ok := errors.AsType[*dbus.Error](err); ok && e != nil {
		name, isDBus = e.Name, true
	}
	switch {
	case isDBus:
		for _, n := range fallbackErrors {
			if name == n {
				return n, nil
			}
		}
		return "", errors.New("webbrowser: desktop portal: request failed")
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "", fmt.Errorf("webbrowser: desktop portal: %w", err)
	}
	portalMu.Lock()
	dropped := portalConn == conn
	if dropped {
		portalConn = nil
	}
	portalMu.Unlock()
	if dropped {
		conn.Close()
	}
	return "", errors.New("webbrowser: desktop portal: connection error")
}

func sessionConn() (_ *dbus.Conn, reason string) {
	portalMu.Lock()
	conn := portalConn
	connected := conn != nil && conn.Connected()
	if conn != nil && !connected {
		portalConn = nil
	}
	portalMu.Unlock()
	if connected {
		return conn, ""
	}
	if conn != nil {
		conn.Close()
	}
	addr := sessionBusAddress()
	if addr == "" {
		return nil, "no session bus"
	}
	conn, err := connect(addr)
	if err != nil {
		return nil, "cannot connect to session bus"
	}
	var loser *dbus.Conn
	portalMu.Lock()
	if portalConn != nil && portalConn.Connected() {
		// Another Open connected first.
		loser, conn = conn, portalConn
	} else {
		loser, portalConn = portalConn, conn
	}
	portalMu.Unlock()
	if loser != nil {
		loser.Close()
	}
	return conn, ""
}

// connect is dbus.Connect, but gives up after connectTimeout.
func connect(addr string) (*dbus.Conn, error) {
	conn, err := dbus.Dial(addr)
	if err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() {
		err := conn.Auth(nil)
		if err == nil {
			err = conn.Hello()
		}
		done <- err
	}()
	timer := time.NewTimer(connectTimeout)
	defer timer.Stop()
	select {
	case err = <-done:
	case <-timer.C:
		// Closing the connection makes a blocked Auth or Hello return.
		conn.Close()
		<-done
		err = errors.New("timed out")
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// sessionBusAddress returns the session bus address, or "" if there is none.
// Unlike godbus, it never runs dbus-launch or sets environment variables.
func sessionBusAddress() string {
	if addr := os.Getenv("DBUS_SESSION_BUS_ADDRESS"); addr != "" && addr != "autolaunch:" {
		return addr
	}
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		path := filepath.Join(dir, "bus")
		if _, err := os.Stat(path); err == nil {
			return "unix:path=" + dbus.EscapeBusAddressValue(path)
		}
	}
	return ""
}
