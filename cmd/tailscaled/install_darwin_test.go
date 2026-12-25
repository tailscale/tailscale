// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"encoding/xml"
	"io"
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

func parsePlistDict(t *testing.T, dec *xml.Decoder) map[string]any {
	t.Helper()
	dict := make(map[string]any)
	for {
		tok, err := dec.Token()
		if err != nil {
			t.Fatalf("unexpected error reading plist dict: %v", err)
		}
		switch el := tok.(type) {
		case xml.StartElement:
			if el.Name.Local != "key" {
				t.Fatalf("expected <key>, got <%s>", el.Name.Local)
			}
			var key string
			if err := dec.DecodeElement(&key, &el); err != nil {
				t.Fatalf("decoding <key>: %v", err)
			}
			dict[key] = parsePlistValue(t, dec)
		case xml.EndElement:
			if el.Name.Local == "dict" {
				return dict
			}
			t.Fatalf("unexpected closing tag </%s> in <dict>", el.Name.Local)
		}
	}
}

func parsePlistValue(t *testing.T, dec *xml.Decoder) any {
	t.Helper()
	for {
		tok, err := dec.Token()
		if err != nil {
			t.Fatalf("unexpected error reading plist value: %v", err)
		}
		el, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch el.Name.Local {
		case "string":
			var s string
			if err := dec.DecodeElement(&s, &el); err != nil {
				t.Fatalf("decoding <string>: %v", err)
			}
			return s
		case "true":
			if err := dec.Skip(); err != nil {
				t.Fatalf("skipping <true/>: %v", err)
			}
			return true
		case "false":
			if err := dec.Skip(); err != nil {
				t.Fatalf("skipping <false/>: %v", err)
			}
			return false
		case "array":
			var items []string
			for {
				inner, err := dec.Token()
				if err != nil {
					t.Fatalf("unexpected error reading <array>: %v", err)
				}
				switch iel := inner.(type) {
				case xml.StartElement:
					if iel.Name.Local != "string" {
						t.Fatalf("unexpected <%s> inside <array>", iel.Name.Local)
					}
					var s string
					if err := dec.DecodeElement(&s, &iel); err != nil {
						t.Fatalf("decoding array <string>: %v", err)
					}
					items = append(items, s)
				case xml.EndElement:
					if iel.Name.Local == "array" {
						return items
					}
				}
			}
		case "dict":
			return parsePlistDict(t, dec)
		default:
			t.Fatalf("unsupported plist value element <%s>", el.Name.Local)
		}
	}
}

func parseRootPlistDict(t *testing.T, data string) map[string]any {
	t.Helper()
	dec := xml.NewDecoder(strings.NewReader(data))
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			t.Fatal("plist missing root <dict>")
		}
		if err != nil {
			t.Fatalf("unexpected XML error: %v", err)
		}
		if el, ok := tok.(xml.StartElement); ok && el.Name.Local == "dict" {
			return parsePlistDict(t, dec)
		}
	}
}

func TestDarwinLaunchdPlist(t *testing.T) {
	if plutil, err := exec.LookPath("plutil"); err == nil {
		cmd := exec.Command(plutil, "-lint", "-s", "-")
		cmd.Stdin = strings.NewReader(darwinLaunchdPlist)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("plutil -lint failed: %v\n%s", err, out)
		}
	}

	dict := parseRootPlistDict(t, darwinLaunchdPlist)
	if got := dict["Label"]; got != service {
		t.Errorf("Label = %#v; want %q", got, service)
	}
	if got, want := dict["ProgramArguments"], []string{targetBin}; !reflect.DeepEqual(got, want) {
		t.Errorf("ProgramArguments = %#v; want %#v", got, want)
	}
	if got := dict["RunAtLoad"]; got != true {
		t.Errorf("RunAtLoad = %#v; want true", got)
	}
	keepAlive, ok := dict["KeepAlive"].(map[string]any)
	if !ok {
		t.Fatalf("KeepAlive = %#v (%T); want dict with SuccessfulExit=false", dict["KeepAlive"], dict["KeepAlive"])
	}
	if got, ok := keepAlive["SuccessfulExit"].(bool); !ok || got {
		t.Errorf("KeepAlive.SuccessfulExit = %#v; want false", keepAlive["SuccessfulExit"])
	}
}
