// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package vmtest_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"tailscale.com/tstest"
	"tailscale.com/tstest/natlab/vmtest"
	"tailscale.com/tstest/natlab/vnet"
)

// tunStateCmd prints the kernel state that tailscaled's router configures:
// the Tailscale-range addresses on tailscale0, the routes in table 52, and
// the number of ts-* netfilter chains.
const tunStateCmd = `ip -o addr show dev tailscale0 | awk '{print $3, $4}' | grep -E '^inet6? (100\.|fd7a:)' | sort
echo "table 52:"
(ip -4 route show table 52; ip -6 route show table 52) | sort
echo "ts chains: $( (nft list ruleset 2>/dev/null; iptables-save 2>/dev/null; ip6tables-save 2>/dev/null) | grep -cE 'chain ts-|^:ts-')"`

// TestCleanupLeavesRunningDaemon checks that a second tailscaled process
// does not remove the configuration of a running tailscaled, and that a
// running tailscaled restores its tunnel addresses when another process
// removes them. See tailscale/tailscale#21904.
//
// tailscaled runs its DNS and router cleanup at every start and on
// --cleanup. That cleanup removes every Tailscale-range address from the
// tunnel interface. It must not run against an interface that a running
// tailscaled holds open. A start refuses to continue in that case, and
// --cleanup skips the cleanup.
func TestCleanupLeavesRunningDaemon(t *testing.T) {
	env := vmtest.New(t)

	net := env.AddNetwork("2.1.1.1", "192.168.1.1/24", vnet.EasyNAT)
	node := env.AddNode("ubuntu", net,
		vmtest.OS(vmtest.Ubuntu2404),
		vmtest.SystemdUnit())

	env.Start()

	tunState := func() string {
		t.Helper()
		out, err := env.SSHExec(node, tunStateCmd)
		if err != nil {
			t.Fatalf("reading tunnel state: %v\n%s", err, out)
		}
		return out
	}

	// The router applies its config shortly after the backend reports
	// Running, so wait for the state to be complete before recording it.
	// Two identical readings in a row rule out a reading taken while the
	// router was still applying the config.
	var want, prev string
	if err := tstest.WaitFor(30*time.Second, func() error {
		prev, want = want, tunState()
		if !strings.Contains(want, "inet 100.") {
			return fmt.Errorf("no tailnet IPv4 address on tailscale0:\n%s", want)
		}
		if !strings.Contains(want, "dev tailscale0") {
			return fmt.Errorf("no routes in table 52:\n%s", want)
		}
		if strings.Contains(want, "ts chains: 0") {
			return fmt.Errorf("no ts-* netfilter chains:\n%s", want)
		}
		if want != prev {
			return fmt.Errorf("tunnel state still changing:\n%s", want)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	t.Logf("tunnel state with tailscaled running:\n%s", want)

	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		out, err := env.SSHExec(node, "journalctl -u tailscaled --no-pager -o cat | grep -i 'router\\|cleanup\\|in use' | tail -40")
		t.Logf("tailscaled router log (err=%v)\n%s", err, out)
	})

	checkUnchanged := func(when string) {
		t.Helper()
		if got := tunState(); got != want {
			t.Errorf("tunnel state changed after %s\n got:\n%s\nwant:\n%s", when, got, want)
		}
	}

	// A second tailscaled on the same tunnel interface, as started by
	// tailscale/github-action on a host that already runs tailscaled. It
	// must exit with an error before it runs the cleanup, binds the
	// LocalAPI socket or opens the tunnel interface.
	const inUseMsg = "tailscale0 is in use by another process"
	out, err := env.SSHExec(node, `timeout 30 /usr/sbin/tailscaled --state=mem: --statedir=/tmp/second-tailscaled >/tmp/second-tailscaled.log 2>&1; echo "exit=$?"; tail -5 /tmp/second-tailscaled.log`)
	t.Logf("second tailscaled (err=%v):\n%s", err, out)
	if !strings.Contains(out, "exit=1\n") {
		t.Errorf("second tailscaled did not exit with status 1")
	}
	if !strings.Contains(out, inUseMsg) {
		t.Errorf("second tailscaled did not report %q", inUseMsg)
	}
	if strings.Contains(out, "address already in use") {
		t.Errorf("second tailscaled got as far as binding the LocalAPI socket")
	}
	checkUnchanged("a second tailscaled started")

	// The cleanup that the systemd unit of another tailscaled instance runs
	// in ExecStopPost. It does not pass --tun, so it targets tailscale0.
	// It must skip the cleanup and still exit 0, so that stopping one
	// instance does not fail because another is running.
	out, err = env.SSHExec(node, `/usr/sbin/tailscaled --cleanup >/tmp/cleanup.log 2>&1; echo "exit=$?"; tail -5 /tmp/cleanup.log`)
	t.Logf("tailscaled --cleanup (err=%v):\n%s", err, out)
	if !strings.Contains(out, "exit=0\n") {
		t.Errorf("tailscaled --cleanup did not exit with status 0")
	}
	if !strings.Contains(out, inUseMsg+"; skipping") {
		t.Errorf("tailscaled --cleanup did not report that it skipped the cleanup")
	}
	checkUnchanged("tailscaled --cleanup")

	// Another process removes the tunnel addresses. The kernel drops the
	// IPv4 routes in table 52 with the last IPv4 address. The router must
	// put the addresses and routes back.
	//
	// The command reads the addresses back in the same shell. The router
	// restores them within a fraction of a second, so a separate SSH
	// command could run after the restore and see nothing missing.
	const delAddrs = `ip -o addr show dev tailscale0 | awk '$4 ~ /^(100\.|fd7a:)/ {print $4}' | xargs -I{} ip addr del {} dev tailscale0
ip -o addr show dev tailscale0 | awk '{print $3, $4}'`
	out, err = env.SSHExec(node, delAddrs)
	if err != nil {
		t.Fatalf("removing tunnel addresses: %v\n%s", err, out)
	}
	if strings.Contains(out, "inet 100.") || strings.Contains(out, "inet6 fd7a:") {
		t.Fatalf("tunnel addresses were not removed:\n%s", out)
	}
	if err := tstest.WaitFor(20*time.Second, func() error {
		if got := tunState(); got != want {
			return fmt.Errorf("tunnel state not restored\n got:\n%s\nwant:\n%s", got, want)
		}
		return nil
	}); err != nil {
		t.Error(err)
	}

	// tailscaled crashes and systemd restarts it. systemd runs the unit's
	// ExecStopPost cleanup and the new tailscaled once the old process is
	// gone, so neither may find the tunnel interface in use.
	if out, err := env.SSHExec(node, "kill -KILL $(systemctl show -p MainPID --value tailscaled)"); err != nil {
		t.Fatalf("killing tailscaled: %v\n%s", err, out)
	}
	if err := tstest.WaitFor(60*time.Second, func() error {
		out, err := env.SSHExec(node, "systemctl show -p NRestarts --value tailscaled")
		if err != nil {
			return fmt.Errorf("reading restart count: %v\n%s", err, out)
		}
		if n := strings.TrimSpace(out); n == "0" {
			return fmt.Errorf("systemd has not restarted tailscaled yet")
		}
		if got := tunState(); got != want {
			return fmt.Errorf("tunnel state not back after a restart\n got:\n%s\nwant:\n%s", got, want)
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
	out, _ = env.SSHExec(node, "journalctl -u tailscaled --no-pager -o cat | grep -F 'in use by another process'")
	if strings.TrimSpace(out) != "" {
		t.Errorf("tailscaled.service found the tunnel interface in use across a restart:\n%s", out)
	}
}
