// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package webbrowser opens URLs in the user's default web browser.
package webbrowser

import (
	"errors"
	"net/url"
	"os"
	"runtime"
)

var (
	errInvalidURL = errors.New("webbrowser: invalid URL")
	errSSH        = errors.New("webbrowser: not opening a browser from an SSH session")
)

// Open opens rawURL, which must be an http or https URL, in the user's
// default browser. It returns once the launch is handed off to the system,
// not when the page loads.
func Open(rawURL string) error {
	s, err := validate(rawURL)
	if err != nil {
		return err
	}
	if (runtime.GOOS == "linux" || runtime.GOOS == "darwin") && (os.Getenv("SSH_CLIENT") != "" || os.Getenv("SSH_TTY") != "") {
		return errSSH
	}
	return open(s)
}

// validate returns the normalized form of rawURL, or errInvalidURL if it is
// not a plain http or https URL safe to hand to a launcher.
func validate(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		// The parse error quotes the input.
		return "", errInvalidURL
	}
	// url.Parse lowercases the scheme.
	if (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" || u.Hostname() == "" || u.User != nil {
		return "", errInvalidURL
	}
	s := u.String()
	for i := range len(s) {
		if c := s[i]; c <= 0x20 || c >= 0x7f || c == '"' || c == '\\' {
			return "", errInvalidURL
		}
	}
	return s, nil
}
