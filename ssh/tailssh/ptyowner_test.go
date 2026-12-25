// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build (linux && !android) || freebsd || openbsd

package tailssh

import (
	"os"
	"os/user"
	"syscall"
	"testing"

	"github.com/creack/pty"
	"tailscale.com/types/logger"
)

func TestResolvePTYOwner(t *testing.T) {
	lu := &userMeta{User: user.User{Uid: "1000", Gid: "1000"}}
	lookupGroup := func(name string) (*user.Group, error) {
		if name != "tty" {
			t.Fatalf("LookupGroup(%q), want tty", name)
		}
		return &user.Group{Gid: "5"}, nil
	}

	owner, err := resolvePTYOwner(lu, lookupGroup)
	if err != nil {
		t.Fatal(err)
	}
	if owner.uid != 1000 || owner.gid != 5 || owner.mode != 0620 {
		t.Fatalf("resolvePTYOwner = %+v, want uid 1000, gid 5, mode 0620", owner)
	}
}

func TestResolvePTYOwnerFallbackWithoutTTYGroup(t *testing.T) {
	lu := &userMeta{User: user.User{Uid: "1000", Gid: "1000"}}
	owner, err := resolvePTYOwner(lu, func(string) (*user.Group, error) {
		return nil, user.UnknownGroupError("tty")
	})
	if err != nil {
		t.Fatal(err)
	}
	if owner.uid != 1000 || owner.gid != 1000 || owner.mode != 0600 {
		t.Fatalf("resolvePTYOwner = %+v, want uid 1000, gid 1000, mode 0600", owner)
	}
}

func TestSetPTYOwner(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "tty")
	if err != nil {
		t.Fatal(err)
	}
	path := f.Name()
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	uid, gid := os.Getuid(), os.Getgid()
	if err := setPTYOwner(path, uid, gid, 0620); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0620 {
		t.Errorf("mode = %o, want 620", got)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("stat type %T, want *syscall.Stat_t", fi.Sys())
	}
	if st.Uid != uint32(uid) || st.Gid != uint32(gid) {
		t.Errorf("owner = %d:%d, want %d:%d", st.Uid, st.Gid, uid, gid)
	}
}

func TestFixupPTYOwnerAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-only test: chowning a PTY to another user requires root")
	}
	u, err := user.Lookup("nobody")
	if err != nil {
		t.Skipf("nobody user unavailable: %v", err)
	}
	lu := &userMeta{User: *u}
	want, err := resolvePTYOwner(lu, user.LookupGroup)
	if err != nil {
		t.Fatal(err)
	}

	ptyFile, tty, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer ptyFile.Close()
	defer tty.Close()

	fixupPTYOwner(tty.Name(), lu, logger.Discard)
	fi, err := os.Stat(tty.Name())
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != want.mode {
		t.Errorf("mode = %o, want %o", got, want.mode)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("stat type %T, want *syscall.Stat_t", fi.Sys())
	}
	if st.Uid != uint32(want.uid) || st.Gid != uint32(want.gid) {
		t.Errorf("owner = %d:%d, want %d:%d", st.Uid, st.Gid, want.uid, want.gid)
	}
}
