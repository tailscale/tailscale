// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package rdp

import (
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"

	"github.com/tailscale/yardparty/deskipc"
	"github.com/tailscale/yardparty/rdp"
	"github.com/tailscale/yardparty/windesk"
	"github.com/tailscale/yardparty/winsvc"
	"tailscale.com/cmd/tailscaled/childproc"
	"tailscale.com/util/winutil"
)

func registerChildProc() {
	childproc.Add("rdp-helper", runRDPHelper)
}

type platformState struct {
	sup *winsvc.Supervisor
}

func (p *platformState) start(e *extension) {
	if !winutil.IsCurrentProcessLocalSystem() {
		e.logf("running as regular Windows user; serving current desktop directly (secure lock screen capture unavailable)")
		return
	}
	if p.sup != nil {
		return
	}
	varRoot := e.varRoot
	sup, err := winsvc.NewSupervisor(winsvc.SupervisorConfig{
		Logf: e.logf,
		HelperArgs: func(readHandle, writeHandle uintptr) []string {
			args := []string{
				"be-child", "rdp-helper",
				"-ipc", fmt.Sprintf("%d,%d", readHandle, writeHandle),
			}
			if varRoot != "" {
				args = append(args, "-logfile", filepath.Join(varRoot, "rdp-helper.log"))
			}
			return args
		},
	})
	if err != nil {
		e.logf("failed to start Windows desktop helper supervisor: %v", err)
		return
	}
	sup.Start()
	p.sup = sup
}

func (p *platformState) detach() func() {
	sup := p.sup
	p.sup = nil
	if sup == nil {
		return nil
	}
	return sup.Close
}

func (p *platformState) newDesktop(e *extension) (rdp.Desktop, error) {
	e.mu.Lock()
	sup := p.sup
	e.mu.Unlock()
	if sup != nil {
		return sup.Hub().NewDesktop()
	}
	windesk.Verbose = debugRDP()
	return windesk.New()
}

// runRDPHelper implements the "tailscaled be-child rdp-helper" child process.
// It runs as SYSTEM in the active Windows console session, captures the
// console desktop (including the secure Winlogon desktop), and serves it back
// to tailscaled over inherited anonymous pipe handles.
func runRDPHelper(args []string) error {
	fs := flag.NewFlagSet("rdp-helper", flag.ContinueOnError)
	ipc := fs.String("ipc", "", "read,write pipe handles inherited from tailscaled")
	logFile := fs.String("logfile", "", "optional log file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *logFile != "" {
		if f, err := os.OpenFile(*logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
			log.SetOutput(f)
			os.Stderr = f
		}
	}
	var rh, wh uintptr
	if _, err := fmt.Sscanf(*ipc, "%d,%d", &rh, &wh); err != nil {
		return fmt.Errorf("rdp-helper: bad -ipc %q: %w", *ipc, err)
	}
	r := os.NewFile(rh, "ipc-in")
	w := os.NewFile(wh, "ipc-out")
	desk, err := windesk.New()
	if err != nil {
		return fmt.Errorf("rdp-helper: %w", err)
	}
	defer desk.Close()
	log.Printf("rdp-helper %d serving desktop", os.Getpid())
	err = deskipc.Serve(struct {
		io.Reader
		io.Writer
	}{r, w}, desk)
	log.Printf("rdp-helper %d exiting: %v", os.Getpid(), err)
	return nil
}
