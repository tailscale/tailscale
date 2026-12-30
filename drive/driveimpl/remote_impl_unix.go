// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package driveimpl

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

func configureUserServerCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return signalUserServerGroup(cmd, syscall.SIGTERM)
	}
}

func signalUserServerGroup(cmd *exec.Cmd, sig syscall.Signal) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	err := syscall.Kill(-cmd.Process.Pid, sig)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	if err != nil {
		fallbackErr := cmd.Process.Signal(sig)
		if fallbackErr == nil || errors.Is(fallbackErr, os.ErrProcessDone) {
			return nil
		}
		return fallbackErr
	}
	return nil
}

func killUserServerGroup(cmd *exec.Cmd) error {
	return signalUserServerGroup(cmd, syscall.SIGKILL)
}
