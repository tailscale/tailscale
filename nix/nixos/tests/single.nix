# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
#
# NixOS VM test: single Tailscale instance connecting to Headscale.
# Verifies the basic module functionality, unattended join through
# autoconnect with the units after it applied (at boot once a non-empty
# key file appears, on a start of autoconnect alone after logout, and on
# the tailscaled restart after key expiry), that stopping tailscaled ends
# autoconnect's retries, that boot reaches multi-user.target meanwhile,
# a unit ordered after the set and serve-config units included, set flags
# and Tailscale Services changed by a switch applied in place and the
# units applying them run when a switch adds them or after they failed or
# skipped, Tailscale Services as the node reports them, that a node
# stopped by hand stays stopped, connectivity through the kernel TUN
# device, and restart resilience.
{
  self,
  pkgs,
  lib,
  headscale,
}:
pkgs.testers.runNixOSTest {
  name = "tailscale-single-instance";

  nodes = {
    peer1 = {
      imports = [
        self.nixosModules.override
        headscale.nixosModules.testkit-peer
      ];
      services.tailscale.openFirewall = true;
    };

    # Joins unattended once the test drops the key in /tmp/shared.
    peer2 = {
      imports = [self.nixosModules.override];
      services.tailscale = {
        enable = true;
        openFirewall = true;
        authKeyFile = "/tmp/shared/authkey";
        extraUpFlags = ["--login-server=http://headscale"];
        # An up flag applied by set: re-auth must not trip `up`'s check
        # for unmentioned non-default settings.
        extraSetFlags = ["--accept-routes"];
        relayServerPort = 40000;
        services = {
          demo.endpoints."tcp:5432" = "tcp://localhost:5432";
          hidden = {
            endpoints."tcp:5433" = "tcp://localhost:5433";
            advertised = false;
          };
        };
      };
      # Differs in a set flag and a Service endpoint, to switch to.
      specialisation.exit-node.configuration.services.tailscale = {
        extraSetFlags = ["--advertise-exit-node"];
        services.demo.endpoints."tcp:5432" = lib.mkForce "tcp://localhost:6432";
      };
      # Without the set and serve-config units, to switch from.
      specialisation.bare.configuration.services.tailscale = {
        extraSetFlags = lib.mkForce [];
        relayServerPort = lib.mkForce null;
        services = lib.mkForce {};
      };
      environment.systemPackages = [pkgs.jq];
      # A unit of the user's ordered after the set unit, which must not
      # form a cycle with multi-user.target.
      systemd.services.uses-tailscale = {
        wantedBy = ["multi-user.target"];
        after = ["tailscaled-set.service" "tailscaled-serve-config.service"];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${pkgs.coreutils}/bin/true";
        };
      };
    };

    headscale.imports = [headscale.nixosModules.testkit];
  };

  testScript = ''
    headscale.start()
    peer1.start()

    authkey = headscale.succeed("hs-authkey testuser").strip()
    peer2.start()

    peer1.succeed(f"hs-join {authkey}")

    import json

    # A unit that never ran also reads Result=success, so key on its main
    # process having exited after SINCE. A (re)start resets the stamp to 0.
    def exit_stamp(machine, unit):
        return machine.succeed(
            f"systemctl show -p ExecMainExitTimestampMonotonic --value {unit}"
        ).strip()

    def ran_ok(machine, unit, since="0"):
        machine.wait_until_succeeds(
            f's=$(systemctl show -p ExecMainExitTimestampMonotonic --value {unit}); '
            f'test "$s" != 0 && test "$s" != {since}'
        )
        machine.succeed(f"systemctl show -p Result --value {unit} | grep -x success")

    # The units that turn peer2's config into node state, in order.
    units = [
        "tailscaled-autoconnect.service",
        "tailscaled-set.service",
        "tailscaled-serve-config.service",
    ]

    # set-config's result as get-config reads it back from the node.
    serve_config = {
        "version": "0.0.1",
        "services": {
            "svc:demo": {"endpoints": {"tcp:5432": "tcp://localhost:5432"}},
            "svc:hidden": {
                "endpoints": {"tcp:5433": "tcp://localhost:5433"},
                "advertised": False,
            },
        },
    }

    def stamps():
        return {u: exit_stamp(peer2, u) for u in units}

    def applied(since):
        """All of peer2's units re-ran after SINCE and their settings hold."""
        for u in units:
            ran_ok(peer2, u, since.get(u, "0"))
        peer2.succeed("tailscale status")
        peer2.succeed(
            "tailscale debug prefs | jq -e '.RouteAll and .RelayServerPort == 40000'"
        )
        # Active, so a switch restarts it on a config change.
        peer2.succeed("systemctl is-active tailscaled-serve-config")
        got = json.loads(peer2.succeed("tailscale serve get-config --all"))
        assert got == serve_config, f"serve config: {got}"

    def pid():
        return peer2.succeed("systemctl show -p MainPID --value tailscaled").strip()

    with subtest("boot: reaches multi-user.target while autoconnect retries, a unit after set started"):
        peer2.wait_until_succeeds(
            "test $(systemctl show -p NRestarts --value tailscaled-autoconnect.service) -ge 1"
        )
        peer2.wait_for_unit("multi-user.target")
        # A cycle through the target would lose one of their start jobs.
        peer2.succeed("systemctl is-active uses-tailscale.service")
        assert exit_stamp(peer2, "tailscaled-set.service") != "0", "set never ran"
        peer2.fail("journalctl -b -o cat | grep -i 'ordering cycle'")
        peer2.fail("systemctl show -p After --value multi-user.target | tr ' ' '\\n' | grep -x 'tailscaled-set.service\\|tailscaled-serve-config.service'")

    with subtest("boot: stopping tailscaled ends autoconnect's retries"):
        peer2.wait_until_succeeds(
            "test $(systemctl show -p NRestarts --value tailscaled-autoconnect.service) -ge 1"
        )
        peer2.succeed("systemctl stop tailscaled")
        # Past RestartSec, when a retry would have started tailscaled again.
        peer2.sleep(20)
        peer2.succeed("systemctl show -p ActiveState --value tailscaled-autoconnect | grep -x inactive")
        peer2.succeed("systemctl show -p ActiveState --value tailscaled | grep -x inactive")
        peer2.succeed("systemctl start tailscaled")

    with subtest("boot: an empty key file is refused, not an interactive login"):
        (peer2.shared_dir / "authkey").write_text("\n")
        peer2.wait_until_succeeds(
            "journalctl -b -u tailscaled-autoconnect -o cat | grep -x 'Auth key file is empty'",
            timeout=120,
        )
        peer2.fail("journalctl -b -u tailscaled-autoconnect -o cat | grep -F 'To authenticate'")

    with subtest("boot: autoconnect retries until the key appears, then the units after it apply"):
        # set ran at tailscaled's start, after a failed attempt, and
        # serve-config skipped; both must run after the attempt that enrolls,
        # whose up resets their prefs.
        peer2.wait_until_succeeds(
            'test "$(systemctl show -p ExecMainExitTimestampMonotonic --value tailscaled-set.service)" != 0'
        )
        before = stamps()
        (peer2.shared_dir / "authkey").write_text(authkey)
        # The failed runs left exit stamps, so wait for a clean finish.
        peer2.wait_until_succeeds(
            "systemctl show -p Result --value tailscaled-autoconnect.service | grep -x success"
            " && systemctl show -p ActiveState --value tailscaled-autoconnect.service | grep -x inactive"
        )
        applied(before)
        # The key went to `up` through a file that is gone with the unit.
        peer2.fail("test -e /run/tailscaled-autoconnect")

    with subtest("peer-to-peer connectivity"):
        peer1.wait_until_succeeds("tailscale ping peer2", timeout=60)
        peer2.wait_until_succeeds("tailscale ping peer1", timeout=60)
        # tailscale ping is magicsock's; this goes through tailscale0.
        peer1_ip = peer1.succeed("tailscale ip -4").strip()
        peer2.succeed(f"ip route get {peer1_ip} | grep -w 'dev tailscale0'")
        peer2.wait_until_succeeds(f"ping -c1 -W5 {peer1_ip}", timeout=60)

    with subtest("restart resilience"):
        peer1.succeed("systemctl restart tailscaled")
        peer1.wait_for_unit("tailscaled.service")
        peer1.wait_until_succeeds("tailscale ping peer2", timeout=60)

    # Inactive after its success, so a start runs it; the units after it
    # stay active, so only autoconnect's own restart of them re-runs them.
    with subtest("logout: starting autoconnect logs back in, state re-applied, tailscaled untouched"):
        before = stamps()
        daemon = pid()
        peer2.succeed("tailscale logout")
        peer2.succeed("systemctl start tailscaled-autoconnect")
        applied(before)
        assert pid() == daemon, "tailscaled restarted"
        peer2.wait_until_succeeds("tailscale ping peer1", timeout=60)

    # Prefs survive key expiry, unlike logout, so a plain `up` would refuse
    # over the set unit's --accept-routes.
    with subtest("key expiry: autoconnect re-authenticates, state re-applied"):
        nodes = json.loads(headscale.succeed("headscale nodes list -o json"))
        node_id = next(n["id"] for n in nodes if n["givenName"] == "peer2")
        headscale.succeed(f"headscale nodes expire --identifier {node_id}")
        peer2.wait_until_fails("tailscale status")
        before = stamps()
        peer2.succeed("systemctl restart tailscaled")
        applied(before)

    with subtest("switch: a changed set flag and Service apply without restarting tailscaled"):
        daemon = pid()
        since = exit_stamp(peer2, "tailscaled-serve-config.service")
        peer2.succeed("/run/booted-system/specialisation/exit-node/bin/switch-to-configuration test")
        peer2.succeed("tailscale debug prefs | jq -e '.AdvertiseRoutes | index(\"0.0.0.0/0\")'")
        ran_ok(peer2, "tailscaled-serve-config.service", since)
        got = json.loads(peer2.succeed("tailscale serve get-config --all"))
        switched = json.loads(json.dumps(serve_config))
        switched["services"]["svc:demo"]["endpoints"]["tcp:5432"] = "tcp://localhost:6432"
        assert got == switched, f"serve config after switch: {got}"
        assert pid() == daemon, "tailscaled restarted"

    # A switch starts the active targets, not what only an active
    # tailscaled wants.
    with subtest("switch: set and serve-config units it adds run"):
        peer2.succeed("/run/booted-system/specialisation/bare/bin/switch-to-configuration test")
        for u in units[1:]:
            peer2.succeed(f"systemctl show -p LoadState --value {u} | grep -x not-found")
        # Their settings stay; undo them, to see the units apply them again.
        peer2.succeed("tailscale set --accept-routes=false --relay-server-port=")
        peer2.succeed("tailscale serve clear svc:demo && tailscale serve clear svc:hidden")
        peer2.succeed("/run/booted-system/specialisation/exit-node/bin/switch-to-configuration test")
        for u in units[1:]:
            ran_ok(peer2, u)
        peer2.succeed("tailscale debug prefs | jq -e '.RouteAll and .RelayServerPort == 40000'")
        got = json.loads(peer2.succeed("tailscale serve get-config --all"))
        assert got == switched, f"serve config after adding the unit: {got}"

    with subtest("switch: a set unit that failed runs again"):
        # Without its socket, the CLI fails.
        peer2.succeed("mount --bind /dev/null /run/tailscale/tailscaled.sock")
        peer2.fail("systemctl restart tailscaled-set")
        peer2.succeed("umount /run/tailscale/tailscaled.sock")
        since = exit_stamp(peer2, "tailscaled-set.service")
        # The configuration it is in already.
        peer2.succeed("/run/booted-system/specialisation/exit-node/bin/switch-to-configuration test")
        ran_ok(peer2, "tailscaled-set.service", since)

    with subtest("down: a stopped node stays stopped, settings made by hand kept"):
        peer2.succeed("tailscale set --shields-up")
        peer2.succeed("tailscale down")
        before = stamps()
        peer2.succeed("systemctl restart tailscaled")
        for u in units[:-1]:
            ran_ok(peer2, u, before[u])
        # serve-config skips rather than waits or fails: set-config can't
        # apply to a stopped node. Checked before the switch, which resets Result.
        peer2.wait_until_succeeds(
            "systemctl show -p Result --value tailscaled-serve-config | grep -x exec-condition"
        )
        peer2.succeed("systemctl show -p ActiveState --value tailscaled-serve-config | grep -x inactive")
        peer2.succeed(
            "journalctl -b -u tailscaled-serve-config -o cat | grep -x 'Tailscale is Stopped, not applying Services'"
        )
        # A switch runs it again, the configuration it is in unchanged.
        invocation = peer2.succeed("systemctl show -p InvocationID --value tailscaled-serve-config").strip()
        peer2.succeed("/run/booted-system/specialisation/exit-node/bin/switch-to-configuration test")
        peer2.wait_until_succeeds(
            f'test "$(systemctl show -p InvocationID --value tailscaled-serve-config)" != {invocation}'
            " && systemctl show -p Result --value tailscaled-serve-config | grep -x exec-condition"
        )
        # Back to the config without --advertise-exit-node: set re-runs,
        # and leaves the setting of the flag it no longer passes alone.
        since = exit_stamp(peer2, "tailscaled-set.service")
        peer2.succeed("/run/booted-system/bin/switch-to-configuration test")
        ran_ok(peer2, "tailscaled-set.service", since)
        peer2.succeed(
            "tailscale debug prefs | jq -e '(.WantRunning | not) and .ShieldsUp and (.AdvertiseRoutes | index(\"0.0.0.0/0\"))'"
        )
  '';
}
