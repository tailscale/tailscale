// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
)

func init() {
	cleanupProfileHost = func(logf logger.Logf) error {
		opts := ipnServerOpts()
		return tsnet.CleanupHost(tsnet.HostOptions{StatePath: statePathOrDefault(), StateDir: opts.VarRoot, Logf: logf, PreserveOnFailure: preserveProfileHostRecovery(os.Getenv("SERVICE_RESULT"), os.Getenv("EXIT_CODE"))})
	}
	runProfileHost = func(logf logger.Logf) error {
		if args.cleanUp {
			return cleanupProfileHost(logf)
		}
		if args.socksAddr != "" || args.httpProxyAddr != "" || args.birdSocketPath != "" {
			return errors.New("experimental host mode does not support proxy or BIRD flags")
		}
		if args.verbose == 0 {
			logf = logger.Filtered(logf, func(s string) bool { return !strings.Contains(s, "[v1]") && !strings.Contains(s, "[v2]") })
		}
		if args.confFile != "" || args.hardwareAttestation.v || args.encryptState.v {
			return errors.New("experimental profile networking does not support declarative config or hardware-backed state")
		}
		if args.tunname == "userspace-networking" {
			return errors.New("experimental profile host mode requires a TUN interface")
		}
		opts := ipnServerOpts()
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		return tsnet.ServeHost(ctx, tsnet.HostOptions{StatePath: statePathOrDefault(), StateDir: opts.VarRoot, Socket: args.socketpath, TunName: args.tunname, Port: args.port, Logf: logf})
	}
}

// systemd passes these values to ExecStopPost even before Restart=on-failure.
// Failed processes normally retain DNS capture and routing guards for restart.
// CleanupHost also checks durable orderly-stop intent before choosing retention.
// SERVICE_RESULT takes precedence over EXIT_CODE: SIGTERM can be "success".
func preserveProfileHostRecovery(result, code string) bool {
	if result != "" {
		return result != "success"
	}
	return code == "killed" || code == "dumped"
}
