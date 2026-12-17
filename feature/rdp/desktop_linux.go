// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

package rdp

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/tailscale/yardparty/fbdesk"
	"github.com/tailscale/yardparty/gnomedesk"
	"github.com/tailscale/yardparty/kdetrust"
	"github.com/tailscale/yardparty/kwindesk"
	"github.com/tailscale/yardparty/portaldesk"
	"github.com/tailscale/yardparty/rdp"
	"github.com/tailscale/yardparty/wldesk"
)

func registerChildProc() {}

type platformState struct{}

func (*platformState) start(*extension) {}

func (*platformState) detach() func() { return nil }

func (*platformState) newDesktop(e *extension) (rdp.Desktop, error) {
	backend := rdpBackend()
	if backend == "" {
		backend = "auto"
	}
	switch {
	case backend == "gnome" || (backend == "auto" && isDesktop("GNOME")):
		return gnomedesk.New(gnomedesk.Options{})
	case backend == "kwin":
		return kwindesk.New(kwindesk.Options{})
	case backend == "auto" && isDesktop("KDE"):
		d, err := kwindesk.New(kwindesk.Options{})
		if err == nil {
			return d, nil
		}
		e.logf("kwindesk failed (%v); falling back to portal", err)
		return e.newPortalDesktop()
	case backend == "portal":
		return e.newPortalDesktop()
	case backend == "wayland" || (backend == "auto" && os.Getenv("WAYLAND_DISPLAY") != ""):
		return wldesk.New(wldesk.Options{})
	case backend == "fb" || backend == "auto":
		return fbdesk.New("/dev/fb0")
	default:
		return nil, fmt.Errorf("unknown TS_RDP_BACKEND %q", backend)
	}
}

func (e *extension) newPortalDesktop() (rdp.Desktop, error) {
	tokenFile := portaldesk.DefaultRestoreTokenFile()
	if e.varRoot != "" {
		tokenFile = filepath.Join(e.varRoot, "rdp", "portal-restore-token")
	}
	return portaldesk.New(portaldesk.Options{
		RestoreTokenFile: tokenFile,
		AppID:            kdetrust.DefaultAppID,
	})
}

func isDesktop(desktop string) bool {
	for d := range strings.SplitSeq(os.Getenv("XDG_CURRENT_DESKTOP"), ":") {
		if strings.EqualFold(d, desktop) {
			return true
		}
	}
	return false
}
