// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/peterbourgon/ff/v3/ffcli"
	"tailscale.com/client/local"
	"tailscale.com/ipn"
)

var networkCmd = &ffcli.Command{Name: "network", ShortUsage: "tailscale network <status|connect|disconnect|prefer> [profile]", ShortHelp: "Manage experimental simultaneous Linux profiles", Exec: runNetwork}

func runNetwork(ctx context.Context, args []string) error {
	return runNetworkWithClient(ctx, args, &localClient)
}

func runNetworkWithClient(ctx context.Context, args []string, client *local.Client) error {
	if len(args) == 0 {
		args = []string{"status"}
	}
	command := args[0]
	method := "GET"
	var body io.Reader
	if command != "status" {
		if command != "connect" && command != "disconnect" && command != "prefer" {
			return errors.New("expected status, connect, disconnect or prefer")
		}
		if len(args) != 2 {
			return errors.New("expected one saved profile ID or exact name")
		}
		_, profiles, err := client.ProfileStatus(ctx)
		if err != nil {
			return err
		}
		var id ipn.ProfileID
		for _, p := range profiles {
			if string(p.ID) == args[1] {
				id = p.ID
				break
			}
		}
		if id == "" && command == "disconnect" {
			// Selected pending owners can outlive their catalog entry. An exact
			// selected ID takes precedence over a saved account's matching nickname.
			raw, err := requestNetwork(ctx, client, "GET", nil)
			if err != nil {
				return err
			}
			var selection struct {
				Profiles []struct{ Profile ipn.LoginProfile }
			}
			if err := json.Unmarshal(raw, &selection); err != nil {
				return err
			}
			for _, member := range selection.Profiles {
				if string(member.Profile.ID) == args[1] {
					id = member.Profile.ID
					break
				}
			}
		}
		if id == "" {
			for _, p := range profiles {
				if p.Name == args[1] {
					if id != "" {
						return errors.New("profile name is ambiguous; use its ID")
					}
					id = p.ID
				}
			}
		}
		if id == "" {
			return errors.New("unknown profile; use tailscale switch --list or tailscale network status")
		}
		bs, _ := json.Marshal(struct {
			Command string        `json:"command"`
			Profile ipn.ProfileID `json:"profile"`
		}{command, id})
		body = bytes.NewReader(bs)
		method = "POST"
	} else if len(args) != 1 {
		return errors.New("status takes no arguments")
	}
	bs, err := requestNetwork(ctx, client, method, body)
	if err != nil {
		return err
	}
	if command == "status" {
		var formatted bytes.Buffer
		if err := json.Indent(&formatted, bs, "", "  "); err != nil {
			return err
		}
		fmt.Fprintln(Stdout, formatted.String())
	}
	return nil
}

func requestNetwork(ctx context.Context, client *local.Client, method string, body io.Reader) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, "http://local-tailscaled.sock/localapi/v0/profile-network", body)
	if err != nil {
		return nil, err
	}
	res, err := client.DoLocalRequest(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	bs, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if res.StatusCode/100 != 2 {
		return nil, fmt.Errorf("profile network: %s", bytes.TrimSpace(bs))
	}
	return bs, nil
}
