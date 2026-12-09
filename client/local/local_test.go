// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build go1.19

package local

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tstest/deptest"
	"tailscale.com/tstest/nettest"
	"tailscale.com/types/key"
	"tailscale.com/util/httpm"
)

func TestGetServeConfigFromJSON(t *testing.T) {
	sc, err := getServeConfigFromJSON([]byte("null"))
	if sc != nil {
		t.Errorf("want nil for null")
	}
	if err != nil {
		t.Errorf("reading null: %v", err)
	}

	sc, err = getServeConfigFromJSON([]byte(`{"TCP":{}}`))
	if err != nil {
		t.Errorf("reading object: %v", err)
	} else if sc == nil {
		t.Errorf("want non-nil for object")
	} else if sc.TCP == nil {
		t.Errorf("want non-nil TCP for object")
	}
}

func TestWhoIsPeerNotFound(t *testing.T) {
	nw := nettest.GetNetwork(t)
	ts := nettest.NewHTTPServer(nw, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
	}))
	defer ts.Close()

	lc := &Client{
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nw.Dial(ctx, network, ts.Listener.Addr().String())
		},
	}
	var k key.NodePublic
	if err := k.UnmarshalText([]byte("nodekey:5c8f86d5fc70d924e55f02446165a5dae8f822994ad26bcf4b08fd841f9bf261")); err != nil {
		t.Fatal(err)
	}
	res, err := lc.WhoIsNodeKey(context.Background(), k)
	if err != ErrPeerNotFound {
		t.Errorf("got (%v, %v), want ErrPeerNotFound", res, err)
	}
	res, err = lc.WhoIs(context.Background(), "1.2.3.4:5678")
	if err != ErrPeerNotFound {
		t.Errorf("got (%v, %v), want ErrPeerNotFound", res, err)
	}
}

func TestUserDialSelf(t *testing.T) {
	// Start a real TCP listener that the client should dial directly
	// when the server tells it to dial-self.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("hello"))
			c.Close()
		}
	}()
	targetAddr := ln.Addr().(*net.TCPAddr)

	// Mock LocalAPI server that returns Dial-Self response.
	nw := nettest.GetNetwork(t)
	ts := nettest.NewHTTPServer(nw, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Dial-Self", "true")
		w.Header().Set("Dial-Addr", targetAddr.String())
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	lc := &Client{
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nw.Dial(ctx, network, ts.Listener.Addr().String())
		},
	}

	conn, err := lc.UserDial(context.Background(), "tcp", targetAddr.IP.String(), uint16(targetAddr.Port))
	if err != nil {
		t.Fatalf("UserDial: %v", err)
	}
	defer conn.Close()

	buf := make([]byte, 5)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got := string(buf[:n]); got != "hello" {
		t.Errorf("got %q, want %q", got, "hello")
	}
}

func TestEffectivePolicyForCurrentUserUsesUnscopedEndpoint(t *testing.T) {
	nw := nettest.GetNetwork(t)

	var gotMethod, gotPath string
	ts := nettest.NewHTTPServer(nw, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{}`))
	}))
	defer ts.Close()

	lc := &Client{
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nw.Dial(ctx, network, ts.Listener.Addr().String())
		},
	}

	if _, err := lc.ReloadEffectivePolicyForCurrentUser(context.Background()); err != nil {
		t.Fatalf("ReloadEffectivePolicyForCurrentUser: %v", err)
	}

	if gotMethod != httpm.POST {
		t.Errorf("method = %q, want %q", gotMethod, httpm.POST)
	}
	if gotPath != "/localapi/v0/policy/" {
		t.Errorf("path = %q, want %q", gotPath, "/localapi/v0/policy/")
	}
}

// TestLocalServicesErrors verifies what the local services methods
// make of the response statuses of tailscaled.
func TestLocalServicesErrors(t *testing.T) {
	const name = "example.com/echo"
	var status int
	var body string
	nw := nettest.GetNetwork(t)
	ts := nettest.NewHTTPServer(nw, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	defer ts.Close()
	lc := &Client{
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nw.Dial(ctx, network, ts.Listener.Addr().String())
		},
	}
	ctx := context.Background()

	// A tailscaled without the feature.
	status, body = http.StatusNotFound, "404 page not found"
	if _, err := lc.RegisterLocalService(ctx, name, []string{"tcp"}, ""); !errors.Is(err, ErrLocalServicesNotSupported) {
		t.Errorf("RegisterLocalService on a 404 = %v, want %v", err, ErrLocalServicesNotSupported)
	}
	if _, err := lc.ResolveLocalService(ctx, name, "100.64.0.2"); !errors.Is(err, ErrLocalServicesNotSupported) {
		t.Errorf("ResolveLocalService on a 404 = %v, want %v", err, ErrLocalServicesNotSupported)
	}
	if _, err := lc.LocalServicePeers(ctx, name); !errors.Is(err, ErrLocalServicesNotSupported) {
		t.Errorf("LocalServicePeers on a 404 = %v, want %v", err, ErrLocalServicesNotSupported)
	}

	if _, err := lc.RegisterLocalServiceOnPort(ctx, name, 5210, []string{"tcp"}, ""); !errors.Is(err, ErrLocalServicesNotSupported) {
		t.Errorf("RegisterLocalServiceOnPort on a 404 = %v, want %v", err, ErrLocalServicesNotSupported)
	}
	if _, err := lc.RegisterLocalServiceOnPort(ctx, name, 0, []string{"tcp"}, ""); err == nil || errors.Is(err, ErrLocalServicesNotSupported) {
		t.Errorf("RegisterLocalServiceOnPort without a port = %v, want an error of its own", err)
	}

	// A caller that may not choose the port.
	status, body = http.StatusForbidden, "access denied: it requires an administrator"
	if _, err := lc.RegisterLocalServiceOnPort(ctx, name, 5210, []string{"tcp"}, ""); !IsAccessDeniedError(err) {
		t.Errorf("RegisterLocalServiceOnPort on a 403 = %v, want an access denied error", err)
	}

	status, body = http.StatusBadGateway, "peer could not be asked"
	if _, err := lc.ResolveLocalService(ctx, name, "100.64.0.2"); !errors.Is(err, ErrLocalServicePeerUnreachable) {
		t.Errorf("ResolveLocalService on a 502 = %v, want %v", err, ErrLocalServicePeerUnreachable)
	}

	for _, status = range []int{http.StatusBadRequest, http.StatusForbidden, http.StatusConflict} {
		body = "nope"
		_, err := lc.RegisterLocalService(ctx, name, []string{"tcp"}, "")
		if err == nil || errors.Is(err, ErrLocalServicesNotSupported) {
			t.Errorf("RegisterLocalService on a %d = %v, want another error", status, err)
		}
		_, err = lc.ResolveLocalService(ctx, name, "100.64.0.99")
		if err == nil || errors.Is(err, ErrLocalServicesNotSupported) || errors.Is(err, ErrLocalServicePeerUnreachable) {
			t.Errorf("ResolveLocalService on a %d = %v, want another error", status, err)
		}
	}

	// A device that does not offer the service is not an error.
	status, body = http.StatusOK, `{"Peer":{"StableID":"n2","Name":"n2.example.ts.net.","Addrs":["100.64.0.2"],"Online":true,"IsSelf":false,"Services":[]}}`
	p, err := lc.ResolveLocalService(ctx, name, "100.64.0.2")
	if err != nil {
		t.Fatalf("ResolveLocalService: %v", err)
	}
	if p.StableID != "n2" || len(p.Services) != 0 {
		t.Errorf("ResolveLocalService = %+v, want n2 with no services", p)
	}
}

// TestLocalServiceRelease verifies that a registration is released
// when asked to, and before its response is closed when it is closed.
func TestLocalServiceRelease(t *testing.T) {
	const name = "example.com/echo"
	var (
		mu       sync.Mutex
		nextID   int
		held     = make(map[string]chan struct{}) // by ID; closed on release
		released []string                         // the IDs asked for, in order
	)
	nw := nettest.GetNetwork(t)
	ts := nettest.NewHTTPServer(nw, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/localapi/v0/local-services/register":
			mu.Lock()
			nextID++
			id := fmt.Sprint("id", nextID)
			done := make(chan struct{})
			held[id] = done
			mu.Unlock()
			fmt.Fprintf(w, `{"ID":%q,"Port":50000}`+"\n", id)
			http.NewResponseController(w).Flush()
			select {
			case <-done:
			case <-r.Context().Done():
				// Closed without a release.
				mu.Lock()
				released = append(released, "closed:"+id)
				mu.Unlock()
			}
		case "/localapi/v0/local-services/release":
			var req apitype.LocalServiceReleaseRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			released = append(released, req.ID)
			done, ok := held[req.ID]
			if !ok {
				http.Error(w, "no such reservation", http.StatusNotFound)
				return
			}
			delete(held, req.ID)
			close(done)
			io.WriteString(w, "{}")
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	lc := &Client{
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nw.Dial(ctx, network, ts.Listener.Addr().String())
		},
	}
	ctx := context.Background()
	register := func() *LocalServiceRegistration {
		t.Helper()
		r, err := lc.RegisterLocalService(ctx, name, []string{"tcp"}, "")
		if err != nil {
			t.Fatalf("RegisterLocalService: %v", err)
		}
		t.Cleanup(func() { r.Close() })
		return r
	}
	wantReleased := func(want ...string) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if !slices.Equal(released, want) {
			t.Errorf("released = %q, want %q", released, want)
		}
		released = nil
	}
	waitDone := func(r *LocalServiceRegistration) {
		t.Helper()
		select {
		case <-r.Done():
		case <-time.After(10 * time.Second):
			t.Fatal("the registration is not done")
		}
	}

	// Release ends the registration, and with it the response.
	r := register()
	if err := r.Release(ctx); err != nil {
		t.Fatalf("Release: %v", err)
	}
	waitDone(r)
	if err := r.Release(ctx); err == nil {
		t.Error("the second Release succeeded, want an error")
	}
	wantReleased("id1", "id1")
	// There is nothing left for Close to release.
	if err := r.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	wantReleased()

	// Close releases the registration, once, rather than only close the response.
	r = register()
	for i := 0; i < 2; i++ {
		if err := r.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}
	waitDone(r)
	wantReleased("id2")

	// Close does not ask for the release of a registration
	// that it knows was released, even if the response has not ended yet.
	r = register()
	if err := r.Release(ctx); err != nil {
		t.Fatalf("Release: %v", err)
	}
	r.Close()
	wantReleased("id3")
}

func TestDeps(t *testing.T) {
	deptest.DepChecker{
		BadDeps: map[string]string{
			// Make sure we don't again accidentally bring in a dependency on
			// drive or its transitive dependencies
			"testing":                        "do not use testing package in production code",
			"tailscale.com/drive/driveimpl":  "https://github.com/tailscale/tailscale/pull/10631",
			"github.com/studio-b12/gowebdav": "https://github.com/tailscale/tailscale/pull/10631",
		},
	}.Check(t)
}
