// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin && !ios

package driveimpl

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"os"
	"testing"

	"tailscale.com/drive/driveimpl/shared"
)

func TestVolumeIconDarwin(t *testing.T) {
	diskIcon, err := os.ReadFile("taildrive.icns")
	if err != nil {
		t.Fatalf("reading taildrive.icns: %v", err)
	}
	if !bytes.HasPrefix(defaultVolumeIcon, []byte("icns")) {
		t.Fatalf("embedded defaultVolumeIcon missing icns header")
	}
	if !bytes.Equal(defaultVolumeIcon, diskIcon) {
		t.Fatalf("embedded defaultVolumeIcon does not match taildrive.icns on disk")
	}

	s := newSystem(t)
	baseURL := "http://" + s.local.ln.Addr().String()
	tr := &http.Transport{DisableKeepAlives: true}
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr}

	domainPrefix := "/" + url.PathEscape(domain)

	checkIconFiles := func(phase, prefix string) {
		t.Helper()

		// GET <prefix>/.VolumeIcon.icns
		resp, err := client.Get(baseURL + prefix + "/.VolumeIcon.icns")
		if err != nil {
			t.Fatalf("%s: GET %s/.VolumeIcon.icns: %v", phase, prefix, err)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("%s: read %s/.VolumeIcon.icns: %v", phase, prefix, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: GET %s/.VolumeIcon.icns status = %d, want 200", phase, prefix, resp.StatusCode)
		}
		if !bytes.Equal(got, defaultVolumeIcon) {
			t.Fatalf("%s: GET %s/.VolumeIcon.icns body mismatch (got %d bytes, want %d)", phase, prefix, len(got), len(defaultVolumeIcon))
		}

		// GET <prefix>/._. and <prefix>/._.VolumeIcon.icns
		for _, suffix := range []string{"/._.", "/._.VolumeIcon.icns"} {
			p := prefix + suffix
			resp, err := client.Get(baseURL + p)
			if err != nil {
				t.Fatalf("%s: GET %s: %v", phase, p, err)
			}
			b, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatalf("%s: read %s: %v", phase, p, err)
			}
			if resp.StatusCode != http.StatusOK || len(b) != 4096 {
				t.Fatalf("%s: GET %s status=%d len=%d, want 200 len=4096", phase, p, resp.StatusCode, len(b))
			}
		}

		// PROPFIND <prefix>/._. Depth: 0
		req, err := http.NewRequest("PROPFIND", baseURL+prefix+"/._.", nil)
		if err != nil {
			t.Fatalf("%s: new PROPFIND: %v", phase, err)
		}
		req.Header.Set("Depth", "0")
		resp, err = client.Do(req)
		if err != nil {
			t.Fatalf("%s: PROPFIND %s/._.: %v", phase, prefix, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMultiStatus {
			t.Fatalf("%s: PROPFIND %s/._. status = %d, want 207", phase, prefix, resp.StatusCode)
		}
	}

	// Verify before any remote is added (StaticRoot is already set to domain by
	// newSystem's RemoteSource).
	s.checkDirList("root directory before remote should list domain and volume icon files", "/", domain, ".VolumeIcon.icns", "._.", "._.VolumeIcon.icns")
	checkIconFiles("before-remote-root", "")
	checkIconFiles("before-remote-domain", domainPrefix)

	// Verify with empty StaticRoot (mpl == 1, before RemoteSource is configured).
	s.local.fs.SetRemoteSource(nil)
	s.local.fs.h.SetChildren("")
	s.checkDirList("root directory with empty static root should list volume icon files", "/", ".VolumeIcon.icns", "._.", "._.VolumeIcon.icns")
	checkIconFiles("empty-static-root", "")

	// Restore source and add a remote (mpl == 2).
	s.local.fs.SetRemoteSource(s)
	s.addRemote(remote1)
	s.checkDirList("root directory after remote should list domain and volume icon files", "/", domain, ".VolumeIcon.icns", "._.", "._.VolumeIcon.icns")
	s.checkDirList("domain directory after remote should list remote and volume icon files", shared.Join(domain), remote1, ".VolumeIcon.icns", "._.", "._.VolumeIcon.icns")
	checkIconFiles("after-remote-root", "")
	checkIconFiles("after-remote-domain", domainPrefix)

	// Verify PUT on volume icon files is rejected as read-only
	// (xnet/webdav maps OpenFile's os.ErrPermission to 404).
	for _, p := range []string{"/.VolumeIcon.icns", domainPrefix + "/.VolumeIcon.icns"} {
		req, err := http.NewRequest(http.MethodPut, baseURL+p, bytes.NewReader([]byte("override")))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("PUT %s status = %d, want 404", p, resp.StatusCode)
		}
	}
}
