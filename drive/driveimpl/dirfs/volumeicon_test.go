// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package dirfs

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/tailscale/xnet/webdav"
	"tailscale.com/tstest"
)

type propfindMultistatus struct {
	Responses []propfindResponse `xml:"response"`
}

type propfindResponse struct {
	Href      string `xml:"href"`
	ContentLn string `xml:"propstat>prop>getcontentlength"`
}

func doPropfind(t *testing.T, url, depth string) (int, propfindMultistatus) {
	t.Helper()
	req, err := http.NewRequest("PROPFIND", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Depth", depth)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var ms propfindMultistatus
	if resp.StatusCode == http.StatusMultiStatus {
		if err := xml.Unmarshal(body, &ms); err != nil {
			t.Fatalf("unmarshal PROPFIND XML failed: %v\nbody:\n%s", err, body)
		}
	}
	return resp.StatusCode, ms
}

func TestVolumeIcon(t *testing.T) {
	testICNS := append([]byte("icns"), bytes.Repeat([]byte{0xab}, 64)...)
	vi := NewVolumeIcon(testICNS)
	clk := tstest.NewClock(tstest.ClockOpts{Start: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)})

	h := &webdav.Handler{
		LockSystem: webdav.NewMemLS(),
		FileSystem: &FS{
			Clock:      clk,
			StaticRoot: "domain",
			Children:   []*Child{{Name: "remote1"}},
			VolumeIcon: vi,
		},
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	// 1. GET /.VolumeIcon.icns
	resp, err := http.Get(srv.URL + "/.VolumeIcon.icns")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /.VolumeIcon.icns status = %d, want 200", resp.StatusCode)
	}
	if !bytes.Equal(body, testICNS) {
		t.Fatalf("GET /.VolumeIcon.icns body mismatch: got %d bytes, want %d", len(body), len(testICNS))
	}
	if resp.ContentLength != int64(len(testICNS)) {
		t.Fatalf("GET /.VolumeIcon.icns Content-Length = %d, want %d", resp.ContentLength, len(testICNS))
	}

	// 2. GET /._. (4096-byte AppleDouble v2 with kHasCustomIcon)
	resp, err = http.Get(srv.URL + "/._.")
	if err != nil {
		t.Fatal(err)
	}
	rootAD, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /._. status = %d, want 200", resp.StatusCode)
	}
	checkAppleDoubleLayout(t, rootAD, 42)
	if rootAD[58] != 0x04 {
		t.Fatalf("root sidecar finderInfo[8] = 0x%02x, want 0x04 (kHasCustomIcon)", rootAD[58])
	}

	// 3. GET /._.VolumeIcon.icns (4096-byte AppleDouble v2)
	resp, err = http.Get(srv.URL + "/._.VolumeIcon.icns")
	if err != nil {
		t.Fatal(err)
	}
	iconAD, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /._.VolumeIcon.icns status = %d, want 200", resp.StatusCode)
	}
	checkAppleDoubleLayout(t, iconAD, 41)
	if string(iconAD[50:58]) != "        " || iconAD[58] != 0x40 || iconAD[59] != 0x10 {
		t.Fatalf("icon sidecar finderInfo[0:10] = %q / 0x%02x 0x%02x, want 8 spaces and 0x40 0x10", iconAD[50:58], iconAD[58], iconAD[59])
	}

	// 4. PROPFIND / Depth: 1 lists domain + 3 volume icon files with matching sizes.
	status, ms := doPropfind(t, srv.URL+"/", "1")
	if status != http.StatusMultiStatus {
		t.Fatalf("PROPFIND / status = %d, want 207", status)
	}
	gotSizes := make(map[string]string)
	for _, r := range ms.Responses {
		gotSizes[r.Href] = r.ContentLn
	}
	wantSizes := map[string]string{
		"/":                   "",
		"/domain/":            "",
		"/.VolumeIcon.icns":   strconv.Itoa(len(testICNS)),
		"/._.":                strconv.Itoa(adTotalSize),
		"/._.VolumeIcon.icns": strconv.Itoa(adTotalSize),
	}
	for href, wantSz := range wantSizes {
		gotSz, ok := gotSizes[href]
		if !ok {
			t.Errorf("PROPFIND / missing href %q (got %v)", href, gotSizes)
			continue
		}
		if wantSz != "" && gotSz != wantSz {
			t.Errorf("PROPFIND / href %q getcontentlength = %q, want %q", href, gotSz, wantSz)
		}
	}

	// 5. PROPFIND /domain Depth: 1 lists remote1 + 3 volume icon files with matching sizes.
	status, ms = doPropfind(t, srv.URL+"/domain", "1")
	if status != http.StatusMultiStatus {
		t.Fatalf("PROPFIND /domain status = %d, want 207", status)
	}
	gotDomainSizes := make(map[string]string)
	for _, r := range ms.Responses {
		gotDomainSizes[r.Href] = r.ContentLn
	}
	wantDomainSizes := map[string]string{
		"/domain/":                   "",
		"/domain/remote1/":           "",
		"/domain/.VolumeIcon.icns":   strconv.Itoa(len(testICNS)),
		"/domain/._.":                strconv.Itoa(adTotalSize),
		"/domain/._.VolumeIcon.icns": strconv.Itoa(adTotalSize),
	}
	for href, wantSz := range wantDomainSizes {
		gotSz, ok := gotDomainSizes[href]
		if !ok {
			t.Errorf("PROPFIND /domain missing href %q (got %v)", href, gotDomainSizes)
			continue
		}
		if wantSz != "" && gotSz != wantSz {
			t.Errorf("PROPFIND /domain href %q getcontentlength = %q, want %q", href, gotSz, wantSz)
		}
	}

	// 5b. GET and PROPFIND /domain/<icon files> succeed; deeper paths are never intercepted.
	resp, err = http.Get(srv.URL + "/domain/.VolumeIcon.icns")
	if err != nil {
		t.Fatal(err)
	}
	domainIconBody, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || !bytes.Equal(domainIconBody, testICNS) {
		t.Fatalf("GET /domain/.VolumeIcon.icns status=%d len=%d, want 200 len=%d", resp.StatusCode, len(domainIconBody), len(testICNS))
	}
	for _, tc := range []struct {
		path     string
		debugTag uint32
	}{
		{"/domain/._.", 42},
		{"/domain/._.VolumeIcon.icns", 41},
	} {
		resp, err := http.Get(srv.URL + tc.path)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", tc.path, resp.StatusCode)
		}
		checkAppleDoubleLayout(t, b, tc.debugTag)
	}
	status, ms = doPropfind(t, srv.URL+"/domain/._.", "0")
	if status != http.StatusMultiStatus {
		t.Fatalf("PROPFIND /domain/._. status = %d, want 207", status)
	}
	if len(ms.Responses) != 1 || ms.Responses[0].Href != "/domain/._." {
		t.Fatalf("PROPFIND /domain/._. responses = %+v, want single /domain/._. entry", ms.Responses)
	}
	if IsVolumeIconPath("/domain/remote1/.VolumeIcon.icns", "domain") {
		t.Errorf("IsVolumeIconPath unexpectedly matched nested remote path")
	}
	if IsVolumeIconPath("/other/.VolumeIcon.icns", "domain") {
		t.Errorf("IsVolumeIconPath unexpectedly matched non-staticRoot path")
	}

	// 6. PROPFIND /._. Depth: 0 succeeds (regression test for dot-stripping bug).
	status, ms = doPropfind(t, srv.URL+"/._.", "0")
	if status != http.StatusMultiStatus {
		t.Fatalf("PROPFIND /._. status = %d, want 207", status)
	}
	if len(ms.Responses) != 1 || ms.Responses[0].Href != "/._." {
		t.Fatalf("PROPFIND /._. responses = %+v, want single /._. entry", ms.Responses)
	}

	// 7. PUT is rejected because volume icon files are read-only
	// (xnet/webdav maps OpenFile's os.ErrPermission to 404).
	for _, p := range []string{"/.VolumeIcon.icns", "/._.", "/._.VolumeIcon.icns", "/domain/.VolumeIcon.icns"} {
		req, err := http.NewRequest(http.MethodPut, srv.URL+p, bytes.NewReader([]byte("overwrite")))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("PUT %s status = %d, want 404", p, resp.StatusCode)
		}
	}
}

func TestVolumeIconDisabled(t *testing.T) {
	h := &webdav.Handler{
		LockSystem: webdav.NewMemLS(),
		FileSystem: &FS{
			StaticRoot: "domain",
			Children:   []*Child{{Name: "remote1"}},
		},
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	// dirfs.OpenFile returns a virtual DirFile for unknown non-root paths, so
	// webdav responds 405 Method Not Allowed on GET; Stat returns 404 on PROPFIND.
	status, _ := doPropfind(t, srv.URL+"/.VolumeIcon.icns", "0")
	if status != http.StatusNotFound {
		t.Fatalf("PROPFIND /.VolumeIcon.icns when disabled: status = %d, want 404", status)
	}

	resp, err := http.Get(srv.URL + "/.VolumeIcon.icns")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatalf("GET /.VolumeIcon.icns when disabled unexpectedly returned 200 OK")
	}

	status, ms := doPropfind(t, srv.URL+"/", "1")
	if status != http.StatusMultiStatus {
		t.Fatalf("PROPFIND / status = %d, want 207", status)
	}
	for _, r := range ms.Responses {
		if IsVolumeIconPath(r.Href, "domain") {
			t.Errorf("PROPFIND / unexpectedly listed %q when disabled", r.Href)
		}
	}
}

func checkAppleDoubleLayout(t *testing.T, buf []byte, wantDebugTag uint32) {
	t.Helper()
	if len(buf) != adTotalSize {
		t.Fatalf("AppleDouble length = %d, want %d", len(buf), adTotalSize)
	}
	if got := binary.BigEndian.Uint32(buf[0:4]); got != adMagic {
		t.Errorf("magic = 0x%08x, want 0x%08x", got, adMagic)
	}
	if got := binary.BigEndian.Uint32(buf[4:8]); got != adVersion {
		t.Errorf("version = 0x%08x, want 0x%08x", got, adVersion)
	}
	if got := string(buf[8:24]); got != "Mac OS X        " {
		t.Errorf("filler = %q, want %q", got, "Mac OS X        ")
	}
	if got := binary.BigEndian.Uint16(buf[24:26]); got != 2 {
		t.Errorf("entry count = %d, want 2", got)
	}
	if got := string(buf[adAttrOffset : adAttrOffset+4]); got != "ATTR" {
		t.Errorf("attr magic = %q, want ATTR", got)
	}
	if got := binary.BigEndian.Uint32(buf[adAttrOffset+4 : adAttrOffset+8]); got != wantDebugTag {
		t.Errorf("attr debugTag = %d, want %d", got, wantDebugTag)
	}
	if got := binary.BigEndian.Uint32(buf[adAttrOffset+8 : adAttrOffset+12]); got != adResourceOffset {
		t.Errorf("attr total_size = %d, want %d", got, adResourceOffset)
	}
	if got := binary.BigEndian.Uint32(buf[adAttrOffset+12 : adAttrOffset+16]); got != adAttrOffset+36 {
		t.Errorf("attr data_start = %d, want %d", got, adAttrOffset+36)
	}
	rsrc := buf[adResourceOffset : adResourceOffset+adResourceLength]
	if got := binary.BigEndian.Uint32(rsrc[0:4]); got != 256 {
		t.Errorf("rsrc data offset = %d, want 256", got)
	}
	if got := binary.BigEndian.Uint16(rsrc[284:286]); got != 0xffff {
		t.Errorf("rsrc type list sentinel = 0x%04x, want 0xffff", got)
	}
}
