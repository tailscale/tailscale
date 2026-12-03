// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/netlink"
	"tailscale.com/client/local"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/types/logger"
)

// Peer removal waits for the encrypted receive routine. Packet hooks must not
// acquire the backend mutex held by the control update performing that removal.
func TestHostNetworkUDPPeerRemoval(t *testing.T) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" {
		t.Skip("requires isolated host test wrapper")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	homeURL, control := startControl(t)
	workURL, _ := startControl(t)
	peer, _, peerKey := startServer(t, ctx, homeURL, "streaming-peer")
	primary, _, _, homeKey, _, state := savedNetworkFixture(t, ctx, homeURL, workURL)
	dir := primary.Dir
	if err := primary.Close(); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	hostCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	var process *exec.Cmd
	netns.SetEnabled(true)
	if daemon := os.Getenv("HOST_TEST_DAEMON"); daemon != "" {
		process = exec.Command(daemon, "--experimental-multi-profile", "--state="+state, "--statedir="+dir, "--socket="+socket, "--tun=tschurn0", "--port=0", "--encrypt-state=false", "--no-logs-no-support")
		// Exercise the CLI opt-out itself rather than the wrapper's inherited
		// environment setting. This namespace has no external connectivity.
		for _, variable := range os.Environ() {
			if !strings.HasPrefix(variable, "TS_NO_LOGS_NO_SUPPORT=") {
				process.Env = append(process.Env, variable)
			}
		}
		output, err := os.CreateTemp(t.TempDir(), "daemon-log")
		if err != nil {
			t.Fatal(err)
		}
		defer output.Close()
		process.Stdout, process.Stderr = output, output
		if err := process.Start(); err != nil {
			t.Fatal(err)
		}
		go func() { done <- process.Wait() }()
	} else {
		go func() {
			done <- ServeHost(hostCtx, HostOptions{StatePath: state, StateDir: dir, Socket: socket, TunName: "tschurn0", Logf: logger.Discard})
		}()
	}
	defer func() {
		stop()
		if process != nil {
			_ = process.Process.Signal(os.Interrupt)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(10 * time.Second):
			if process != nil {
				_ = process.Process.Kill()
				<-done
			}
			t.Error("host did not stop after peer removal")
		}
	}()
	client := &local.Client{Socket: socket, UseSocketOnly: true}
	var hostIP string
	if err := tstest.WaitFor(10*time.Second, func() error {
		c, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		status, err := client.Status(c)
		if err != nil {
			return err
		}
		if status.BackendState != "Running" || len(status.TailscaleIPs) == 0 {
			return fmt.Errorf("host not running")
		}
		hostIP = status.TailscaleIPs[0].String()
		link, err := netlink.LinkByName("tschurn0")
		if err != nil {
			return err
		}
		addresses, err := netlink.AddrList(link, netlink.FAMILY_V4)
		if err != nil {
			return err
		}
		if len(addresses) == 0 {
			return fmt.Errorf("host address not installed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenPacket("udp4", net.JoinHostPort(hostIP, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var received atomic.Int64
	go func() {
		buffer := make([]byte, 2048)
		for {
			if _, _, err := listener.ReadFrom(buffer); err != nil {
				return
			}
			received.Add(1)
		}
	}()
	conn, err := peer.Dial(ctx, "udp4", listener.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	trafficCtx, stopTraffic := context.WithCancel(ctx)
	defer stopTraffic()
	go func() {
		payload := make([]byte, 1000)
		for trafficCtx.Err() == nil {
			if _, err := conn.Write(payload); err != nil {
				return
			}
		}
	}()
	if err := tstest.WaitFor(5*time.Second, func() error {
		if received.Load() < 100 {
			return fmt.Errorf("only %d UDP datagrams received", received.Load())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !control.AddRawMapResponse(homeKey, &tailcfg.MapResponse{PeersRemoved: []tailcfg.NodeID{control.Node(peerKey).ID}}) {
		t.Fatal("peer removal not queued")
	}
	if err := tstest.WaitFor(5*time.Second, func() error {
		c, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		status, err := client.Status(c)
		if err != nil {
			return err
		}
		if _, present := status.Peer[peerKey]; present {
			return fmt.Errorf("peer removal not applied")
		}
		return nil
	}); err != nil {
		t.Fatal("control/packet lock inversion", err)
	}
	if process != nil {
		if err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if strings.HasPrefix(entry.Name(), "tailscaled.log") {
				return fmt.Errorf("log upload artifact despite --no-logs-no-support: %s", path)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}
