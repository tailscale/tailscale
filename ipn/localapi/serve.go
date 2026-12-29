// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_serve

package localapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime"

	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/util/httpm"
	"tailscale.com/version"
)

func init() {
	Register("serve-config", AccessReadWrite, (*Handler).serveServeConfig)
}

func (h *Handler) serveServeConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case httpm.GET:
		if !h.PermitRead {
			http.Error(w, "serve config denied", http.StatusForbidden)
			return
		}
		config, etag, err := h.b.ServeConfigETag()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		bts, err := json.Marshal(config)
		if err != nil {
			http.Error(w, "error encoding config: "+err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Etag", etag)
		w.Header().Set("Content-Type", "application/json")
		w.Write(bts)
	case httpm.POST:
		if !h.PermitWrite {
			http.Error(w, "serve config denied", http.StatusForbidden)
			return
		}
		configIn := new(ipn.ServeConfig)
		if err := json.NewDecoder(r.Body).Decode(configIn); err != nil {
			WriteErrorJSON(w, fmt.Errorf("decoding config: %w", err))
			return
		}

		// require a local admin when setting a path handler or serving a Unix
		// domain socket
		// TODO: roll-up this Windows-specific check into either PermitWrite
		// or a global admin escalation check.
		if err := authorizeServeConfigForGOOSAndUserContext(runtime.GOOS, version.IsSandboxedMacOS(), configIn, h); err != nil {
			status := http.StatusUnauthorized
			if errors.Is(err, errServeUnsupportedOnSandboxedMacOS) {
				// No caller can do this here, so don't imply escalating helps.
				status = http.StatusNotImplemented
			}
			http.Error(w, err.Error(), status)
			return
		}

		etag := r.Header.Get("If-Match")
		if err := h.b.SetServeConfig(configIn, etag); err != nil {
			if errors.Is(err, ipnlocal.ErrETagMismatch) {
				http.Error(w, err.Error(), http.StatusPreconditionFailed)
				return
			}
			WriteErrorJSON(w, fmt.Errorf("updating config: %w", err))
			return
		}
		w.WriteHeader(http.StatusOK)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// errServeUnsupportedOnSandboxedMacOS is distinct from the local-admin errors
// below so the HTTP layer does not report it as an authorization failure.
var errServeUnsupportedOnSandboxedMacOS = errors.New("serving a path or Unix socket is not supported on sandboxed macOS builds")

// goos and sandboxedMacOS are parameters rather than read from the environment
// so that tests can cover every combination.
func authorizeServeConfigForGOOSAndUserContext(goos string, sandboxedMacOS bool, configIn *ipn.ServeConfig, h *Handler) error {
	switch goos {
	case "windows", "linux", "darwin", "illumos", "solaris":
	default:
		return nil
	}
	if !configIn.HasPathHandler() && !configIn.IsServingUnixAny() {
		return nil
	}
	// These variants serve the LocalAPI over loopback TCP with a shared token,
	// which carries no peer credentials, so IsLocalAdmin below is always false
	// and an admin is indistinguishable from any other token holder. The
	// extension runs as root on macsys and its sandbox permits reading
	// root-owned files, so an attacker-supplied path was an arbitrary root read.
	if goos == "darwin" && sandboxedMacOS {
		if envknob.Bool("TS_MACOS_DANGEROUSLY_ENABLE_SERVE_SET_PATH") {
			return nil
		}
		return errServeUnsupportedOnSandboxedMacOS
	}
	if h.Actor.IsLocalAdmin(h.b.OperatorUserID()) {
		return nil
	}
	switch goos {
	case "windows":
		return errors.New("must be a Windows local admin to serve a path or Unix socket")
	case "linux", "darwin", "illumos", "solaris":
		return errors.New("must be root to serve a path or Unix socket")
	default:
		// We filter goos at the start of the func, this default case
		// should never happen.
		panic("unreachable")
	}
}
