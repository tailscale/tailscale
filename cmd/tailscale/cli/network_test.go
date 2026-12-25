// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
)

type networkTestTransport func(*http.Request) (*http.Response, error)

func (f networkTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestNetworkResolvesPendingDisconnect(t *testing.T) {
	for _, test := range []struct {
		command, selector, want string
		bad                     bool
		statusGets              int
	}{
		{command: "disconnect", selector: "missing", want: "missing", statusGets: 1},
		{command: "disconnect", selector: "work", want: "work"},
		{command: "disconnect", selector: "work-name", want: "work", statusGets: 1},
		{command: "disconnect", selector: "unknown", bad: true, statusGets: 1},
		{command: "connect", selector: "unknown", bad: true},
	} {
		t.Run(test.command+"/"+test.selector, func(t *testing.T) {
			gets, posts := 0, 0
			client := &local.Client{OmitAuth: true, Transport: networkTestTransport(func(request *http.Request) (*http.Response, error) {
				code, body := 200, ""
				switch request.Method + " " + request.URL.Path {
				case "GET /localapi/v0/profiles/current":
					body = `{"ID":"home"}`
				case "GET /localapi/v0/profiles/":
					body = `[{"ID":"home","Name":"personal"},{"ID":"work","Name":"work-name"},{"ID":"other","Name":"missing"}]`
				case "GET /localapi/v0/profile-network":
					gets++
					body = `{"profiles":[{"profile":{"ID":"home"}},{"profile":{"ID":"work","Name":"work-name"}},{"profile":{"ID":"missing"}}]}`
				case "POST /localapi/v0/profile-network":
					posts++
					var command struct {
						Command string
						Profile ipn.ProfileID
					}
					if err := json.NewDecoder(request.Body).Decode(&command); err != nil {
						t.Fatal(err)
					}
					if command.Command != test.command || string(command.Profile) != test.want {
						t.Fatalf("wrong selected identity: %+v", command)
					}
					code = 204
				default:
					t.Fatalf("unexpected LocalAPI request: %s %s", request.Method, request.URL.Path)
				}
				return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
			})}
			err := runNetworkWithClient(t.Context(), []string{test.command, test.selector}, client)
			if (err != nil) != test.bad {
				t.Fatal("CLI result", err)
			}
			wantPosts := 1
			if test.bad {
				wantPosts = 0
			}
			if posts != wantPosts || gets != test.statusGets {
				t.Fatalf("requests: posts=%d status=%d", posts, gets)
			}
		})
	}
}

func TestStatusForProfile(t *testing.T) {
	if statusCmd.FlagSet.Lookup("profile") == nil {
		t.Fatal("status --profile flag not registered in experimental build")
	}

	var gotPath, gotQuery string
	client := &local.Client{OmitAuth: true, Transport: networkTestTransport(func(request *http.Request) (*http.Response, error) {
		gotPath = request.URL.Path
		gotQuery = request.URL.RawQuery
		if request.URL.Query().Get("profile") == "missing" {
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("profile \"missing\" is not attached\n")),
				Request:    request,
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"BackendState":"Running","MagicDNSSuffix":"work.ts.net"}`)),
			Request:    request,
		}, nil
	})}

	st, err := statusForProfile(t.Context(), client, "work", true)
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/localapi/v0/status" || gotQuery != "profile=work" {
		t.Fatalf("request = %s?%s, want /localapi/v0/status?profile=work", gotPath, gotQuery)
	}
	if st.BackendState != "Running" || st.MagicDNSSuffix != "work.ts.net" {
		t.Fatalf("status = %+v", st)
	}

	if _, err := statusForProfile(t.Context(), client, "b57d", false); err != nil {
		t.Fatal(err)
	}
	if gotQuery != "peers=false&profile=b57d" {
		t.Fatalf("query = %q, want peers=false&profile=b57d", gotQuery)
	}

	if _, err := statusForProfile(t.Context(), client, "missing", true); err == nil || !strings.Contains(err.Error(), "not attached") {
		t.Fatalf("missing profile err = %v, want not attached error", err)
	}
}
