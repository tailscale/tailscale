// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_mdnsrelay

package cli

import (
	"flag"
	"testing"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
)

func TestSetMDNSRelayFlag(t *testing.T) {
	// Present on the platforms that can run the relay.
	for _, goos := range []string{"linux", "darwin", "windows", "freebsd"} {
		var args setArgsT
		fs := newSetFlagSet(goos, &args)
		if fs.Lookup("mdns-relay") == nil {
			t.Errorf("%s: no --mdns-relay flag", goos)
		}
	}
	// Absent where the OS doesn't allow it.
	for _, goos := range []string{"ios", "android"} {
		var args setArgsT
		if newSetFlagSet(goos, &args).Lookup("mdns-relay") != nil {
			t.Errorf("%s: unexpected --mdns-relay flag", goos)
		}
	}

	for _, tc := range []struct {
		args []string
		want bool
	}{
		{[]string{"--mdns-relay"}, true},
		{[]string{"--mdns-relay=true"}, true},
		{[]string{"--mdns-relay=false"}, false},
		{nil, false},
	} {
		var args setArgsT
		fs := newSetFlagSet("linux", &args)
		if err := fs.Parse(tc.args); err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		if args.mdnsRelay != tc.want {
			t.Errorf("%v: mdnsRelay = %v; want %v", tc.args, args.mdnsRelay, tc.want)
		}
	}
}

// TestMDNSRelayFlagMask checks that only a flag the user actually passed
// ends up in the prefs edit, so that "tailscale set --hostname=x" can't turn
// the relay off, and "tailscale set --mdns-relay=false" can.
func TestMDNSRelayFlagMask(t *testing.T) {
	var args setArgsT
	fs := newSetFlagSet("linux", &args)
	if err := fs.Parse([]string{"--hostname=x"}); err != nil {
		t.Fatal(err)
	}
	var mp ipn.MaskedPrefs
	fs.Visit(func(f *flag.Flag) { updateMaskedPrefsFromUpOrSetFlag(&mp, f.Name) })
	if mp.MDNSRelaySet {
		t.Error("MDNSRelaySet is set though --mdns-relay wasn't passed")
	}

	args = setArgsT{}
	fs = newSetFlagSet("linux", &args)
	if err := fs.Parse([]string{"--mdns-relay=false"}); err != nil {
		t.Fatal(err)
	}
	mp = ipn.MaskedPrefs{}
	fs.Visit(func(f *flag.Flag) { updateMaskedPrefsFromUpOrSetFlag(&mp, f.Name) })
	if !mp.MDNSRelaySet {
		t.Error("MDNSRelaySet is not set though --mdns-relay=false was passed")
	}
}

func TestGetMDNSRelay(t *testing.T) {
	st := &ipnstate.Status{}
	if got := prefValue("mdns-relay", &ipn.Prefs{MDNSRelay: true}, st); got != true {
		t.Errorf("enabled: got %v; want true", got)
	}
	if got := prefValue("mdns-relay", &ipn.Prefs{}, st); got != false {
		t.Errorf("disabled: got %v; want false", got)
	}
}
