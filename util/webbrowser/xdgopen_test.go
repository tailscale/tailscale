// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build (linux && !android) || freebsd || openbsd || netbsd

package webbrowser

import (
	"errors"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
)

const testAuthURL = "https://login.tailscale.com/a/abc123"

type browserCall struct{ name, url string }

// stubStartBrowser replaces startBrowser with a func that records each call
// and returns errs[name]. The returned func reports all calls recorded so far.
func stubStartBrowser(t *testing.T, errs map[string]error) func() []browserCall {
	var mu sync.Mutex
	var got []browserCall
	old := startBrowser
	startBrowser = func(name, s string) error {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, browserCall{name, s})
		return errs[name]
	}
	t.Cleanup(func() { startBrowser = old })
	return func() []browserCall {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(got)
	}
}

func TestXDGOpenNotFound(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	err := startBrowser("xdg-open", testAuthURL)
	if !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("startBrowser error = %v, want one wrapping %v", err, exec.ErrNotFound)
	}
	if strings.Contains(err.Error(), testAuthURL) {
		t.Errorf("error %q contains the URL", err)
	}
}
