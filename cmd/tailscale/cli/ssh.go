// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/peterbourgon/ff/v3/ffcli"
	"tailscale.com/atomicfile"
	"tailscale.com/envknob"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/tsaddr"
	"tailscale.com/paths"
	"tailscale.com/version"
)

var sshCmd = &ffcli.Command{
	Name:       "ssh",
	ShortUsage: "tailscale ssh [user@]<host> [args...]",
	ShortHelp:  "SSH to a Tailscale machine",
	LongHelp: strings.TrimSpace(`

The 'tailscale ssh' command is an optional wrapper around the system 'ssh'
command that's useful in some cases. Tailscale SSH does not require its use;
most users running the Tailscale SSH server will prefer to just use the normal
'ssh' command or their normal SSH client.

The 'tailscale ssh' wrapper adds a few things:

* It resolves the destination server name in its arguments using MagicDNS,
  even if --accept-dns=false.
* It works in userspace-networking mode, by supplying a ProxyCommand to the
  system 'ssh' command that connects via a pipe through tailscaled.
* It automatically checks the destination server's SSH host key against the
  node's SSH host key as advertised via the Tailscale coordination server.
`),
	Exec: runSSH,
}

func runSSH(ctx context.Context, args []string) error {
	if runtime.GOOS == "darwin" && version.IsMacAppStore() && !envknob.UseWIPCode() {
		return errors.New("The 'tailscale ssh' subcommand is not available on macOS builds distributed through the App Store or TestFlight.\nInstall the Standalone variant of Tailscale (download it from https://pkgs.tailscale.com), or use the regular 'ssh' client instead.")
	}
	if len(args) == 0 {
		return errors.New("usage: tailscale ssh [user@]<host>")
	}
	arg, argRest := args[0], args[1:]
	username, host, ok := strings.Cut(arg, "@")
	if !ok {
		host = arg
		username = ""
	}

	var planned *ipnstate.ProfileSSHPeer
	var err error
	if maybeNetworkCmd != nil {
		planned, err = localClient.ProfileSSHPeer(ctx, host)
		if err != nil {
			return err
		}
	}
	var knownHostsFile string
	hostForSSH := host
	if planned != nil {
		if !planned.IP.IsValid() || planned.IP.Zone() != "" || planned.Node.IsZero() || planned.Profile == "" ||
			strings.ContainsFunc(planned.Profile, func(r rune) bool {
				return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_')
			}) {
			return errors.New("invalid multi-profile SSH peer")
		}
		hostForSSH = planned.IP.String()
		knownHostsFile, err = writeProfileSSHKnownHosts(planned)
		if err != nil {
			return err
		}
	} else {
		st, err := localClient.Status(ctx)
		if err != nil {
			return err
		}
		prefs, err := localClient.GetPrefs(ctx)
		if err != nil {
			return err
		}
		if ps, ok := peerStatusFromArg(st, host); ok {
			hostForSSH = ps.DNSName
			if !prefs.CorpDNS {
				if ip, found := ipFromPeerStatus(ps); found {
					hostForSSH = ip
				}
			}
		}
		knownHostsFile, err = writeKnownHosts(st)
		if err != nil {
			return err
		}
	}
	ssh, err := findSSH()
	if err != nil {
		return fmt.Errorf("no system 'ssh' command found: %w", err)
	}

	argv := []string{ssh}

	if envknob.Bool("TS_DEBUG_SSH_EXEC") {
		argv = append(argv, "-vvv")
	}
	argv = append(argv,
		// Only trust SSH hosts that we know about.
		"-o", fmt.Sprintf("UserKnownHostsFile %q", knownHostsFile),
		"-o", "UpdateHostKeys no",
		"-o", "StrictHostKeyChecking yes",
		"-o", "CanonicalizeHostname no", // https://github.com/tailscale/tailscale/issues/10348
	)

	if planned != nil {
		// Do not reuse a connection established with the same IP on a
		// different profile. Trust only this peer's advertised keys.
		argv = append(argv, "-o", "ControlPath none",
			"-o", "GlobalKnownHostsFile none",
			"-o", "VerifyHostKeyDNS no", "-o", "HostKeyAlias "+hostForSSH)
		// OpenSSH before 8.5 rejects KnownHostsCommand and cannot use it.
		// Probe without the user's configuration to avoid running Match exec.
		probe := exec.CommandContext(ctx, ssh, "-G", "-F", os.DevNull, "-o", "KnownHostsCommand=none", "localhost")
		probe.Env = append(os.Environ(), "LC_ALL=C")
		out, err := probe.CombinedOutput()
		switch {
		case err == nil:
			argv = append(argv, "-o", "KnownHostsCommand none")
		case !bytes.Contains(bytes.ToLower(out), []byte("bad configuration option: knownhostscommand")):
			return fmt.Errorf("checking OpenSSH host-key options: %w", err)
		}
	}

	// MagicDNS is usually working on macOS anyway and they're not in userspace
	// mode, so 'nc' isn't very useful.
	if runtime.GOOS != "darwin" {
		socketArg := ""
		if localClient.Socket != "" && localClient.Socket != paths.DefaultTailscaledSocket() {
			socketArg = fmt.Sprintf("--socket=%q", localClient.Socket)
		}

		destination := "%h %p"
		if planned != nil {
			destination = fmt.Sprintf("%s %%p %s %s", hostForSSH, planned.Profile, planned.Node)
		}
		argv = append(argv,
			"-o", fmt.Sprintf("ProxyCommand %q %s nc %s",
				// os.Executable() would return the real running binary but in case tailscale is built with the ts_include_cli tag,
				// we need to return the started symlink instead
				os.Args[0],
				socketArg, destination,
			))
	}

	// Explicitly rebuild the user@host argument rather than
	// passing it through.  In general, the use of OpenSSH's ssh
	// binary is a crutch for now.  We don't want to be
	// Hyrum-locked into passing through all OpenSSH flags to the
	// OpenSSH client forever. We try to make our flags and args
	// be compatible, but only a subset. The "tailscale ssh"
	// command should be a simple and portable one. If they want
	// to use a different one, we'll later be making stock ssh
	// work well by default too. (doing things like automatically
	// setting known_hosts, etc)
	if username == "" {
		argv = append(argv, hostForSSH)
	} else {
		argv = append(argv, username+"@"+hostForSSH)
	}

	argv = append(argv, argRest...)

	if envknob.Bool("TS_DEBUG_SSH_EXEC") {
		log.Printf("Running: %q, %q ...", ssh, argv)
	}

	return execSSH(ssh, argv)
}

func writeProfileSSHKnownHosts(peer *ipnstate.ProfileSSHPeer) (string, error) {
	var buf bytes.Buffer
	for _, k := range peer.Keys {
		k = strings.TrimSpace(k)
		if k != "" && !strings.ContainsAny(k, "\n\r") {
			fmt.Fprintf(&buf, "%s %s\n", peer.IP, k)
		}
	}
	if buf.Len() == 0 {
		return "", errors.New("peer has no usable SSH host keys")
	}
	confDir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(confDir, "tailscale")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	// Distinct key sets must not overwrite one another under concurrent SSHs.
	path := filepath.Join(dir, fmt.Sprintf("ssh_known_hosts-%x", sha256.Sum256(buf.Bytes())))
	if cur, err := os.ReadFile(path); err != nil || !bytes.Equal(cur, buf.Bytes()) {
		if err := atomicfile.WriteFile(path, buf.Bytes(), 0600); err != nil {
			return "", err
		}
	}
	return path, nil
}

func writeKnownHosts(st *ipnstate.Status) (knownHostsFile string, err error) {
	confDir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	tsConfDir := filepath.Join(confDir, "tailscale")
	if err := os.MkdirAll(tsConfDir, 0700); err != nil {
		return "", err
	}
	knownHostsFile = filepath.Join(tsConfDir, "ssh_known_hosts")
	want := genKnownHosts(st)
	if cur, err := os.ReadFile(knownHostsFile); err != nil || !bytes.Equal(cur, want) {
		if err := os.WriteFile(knownHostsFile, want, 0644); err != nil {
			return "", err
		}
	}
	return knownHostsFile, nil
}

func genKnownHosts(st *ipnstate.Status) []byte {
	var buf bytes.Buffer
	for _, k := range st.Peers() {
		ps := st.Peer[k]
		for _, hk := range ps.SSH_HostKeys {
			hostKey := strings.TrimSpace(hk)
			if strings.ContainsAny(hostKey, "\n\r") { // invalid
				continue
			}
			fmt.Fprintf(&buf, "%s %s\n", ps.DNSName, hostKey)
			for _, ip := range ps.TailscaleIPs {
				fmt.Fprintf(&buf, "%s %s\n", ip.String(), hostKey)
			}
		}
	}
	return buf.Bytes()
}

// peerStatusFromArg returns the PeerStatus that matches
// the input arg which can be a base name, full DNS name, or an IP.
func peerStatusFromArg(st *ipnstate.Status, arg string) (*ipnstate.PeerStatus, bool) {
	if arg == "" {
		return nil, false
	}
	argIP, _ := netip.ParseAddr(arg)
	for _, ps := range st.Peer {
		if argIP.IsValid() {
			if slices.Contains(ps.TailscaleIPs, argIP) {
				return ps, true
			}
			continue
		}
		if strings.EqualFold(strings.TrimSuffix(arg, "."), strings.TrimSuffix(ps.DNSName, ".")) {
			return ps, true
		}
		if base, _, ok := strings.Cut(ps.DNSName, "."); ok && strings.EqualFold(base, arg) {
			return ps, true
		}
	}
	return nil, false
}

// nodeDNSNameFromArg returns the PeerStatus.DNSName value from a peer
// in st that matches the input arg which can be a base name, full
// DNS name, or an IP.
func nodeDNSNameFromArg(st *ipnstate.Status, arg string) (dnsName string, ok bool) {
	if arg == "" {
		return
	}
	argIP, _ := netip.ParseAddr(arg)
	for _, ps := range st.Peer {
		dnsName = ps.DNSName
		if argIP.IsValid() {
			if slices.Contains(ps.TailscaleIPs, argIP) {
				return dnsName, true
			}
			continue
		}
		if strings.EqualFold(strings.TrimSuffix(arg, "."), strings.TrimSuffix(dnsName, ".")) {
			return dnsName, true
		}
		if base, _, ok := strings.Cut(ps.DNSName, "."); ok && strings.EqualFold(base, arg) {
			return dnsName, true
		}
	}
	return "", false
}

func ipFromPeerStatus(ps *ipnstate.PeerStatus) (string, bool) {
	if len(ps.TailscaleIPs) < 1 {
		return "", false
	}

	// Look for a IPv4 address or default to the first IP of the list
	for _, ip := range ps.TailscaleIPs {
		if ip.Is4() {
			return ip.String(), true
		}
	}
	return ps.TailscaleIPs[0].String(), true
}

// getSSHClientEnvVar returns the "SSH_CLIENT" environment variable
// for the current process group, if any.
var getSSHClientEnvVar = func() string {
	return ""
}

// isSSHOverTailscale checks if the invocation is in a SSH session over Tailscale.
// It is used to detect if the user is about to take an action that might result in them
// disconnecting from the machine (e.g. disabling SSH)
func isSSHOverTailscale() bool {
	sshClient := getSSHClientEnvVar()
	if sshClient == "" {
		return false
	}
	ipStr, _, ok := strings.Cut(sshClient, " ")
	if !ok {
		return false
	}
	ip, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	return tsaddr.IsTailscaleIP(ip)
}
