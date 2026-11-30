// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build (linux && !android) || freebsd || openbsd

package tailssh

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"strconv"

	"tailscale.com/types/logger"
)

type ptyOwner struct {
	uid  int
	gid  int
	mode os.FileMode
}

// resolvePTYOwner returns the owner, group, and mode for a session PTY,
// matching sshd: the user's uid, the tty group with mode 0620 when present,
// or the user's primary group with mode 0600 otherwise.
func resolvePTYOwner(lu *userMeta, lookupGroup func(string) (*user.Group, error)) (ptyOwner, error) {
	if lu == nil {
		return ptyOwner{}, errors.New("nil local user")
	}
	uid, err := strconv.ParseInt(lu.Uid, 10, 32)
	if err != nil {
		return ptyOwner{}, fmt.Errorf("parse uid %q: %w", lu.Uid, err)
	}
	gid, err := strconv.ParseInt(lu.Gid, 10, 32)
	if err != nil {
		return ptyOwner{}, fmt.Errorf("parse gid %q: %w", lu.Gid, err)
	}

	owner := ptyOwner{uid: int(uid), gid: int(gid), mode: 0600}
	if group, err := lookupGroup("tty"); err == nil {
		if ttyGID, err := strconv.ParseInt(group.Gid, 10, 32); err == nil {
			owner.gid = int(ttyGID)
			owner.mode = 0620
		}
	}
	return owner, nil
}

func setPTYOwner(path string, uid, gid int, mode os.FileMode) error {
	if err := os.Chown(path, uid, gid); err != nil {
		return fmt.Errorf("chown: %w", err)
	}
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("chmod: %w", err)
	}
	return nil
}

// fixupPTYOwner best-effort sets the session PTY's ownership and mode for the
// logged-in user. Failure leaves the session usable in environments where
// tailscaled lacks chown permission, so it is logged rather than returned.
func fixupPTYOwner(path string, lu *userMeta, logf logger.Logf) {
	if os.Geteuid() != 0 || lu == nil {
		return
	}
	owner, err := resolvePTYOwner(lu, user.LookupGroup)
	if err != nil {
		logf("ssh: unable to resolve PTY owner for %q: %v", lu.Username, err)
		return
	}
	if err := setPTYOwner(path, owner.uid, owner.gid, owner.mode); err != nil {
		logf("ssh: unable to set PTY owner for %q on %s: %v", lu.Username, path, err)
	}
}
