# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
#
# NixOS VM test: single Tailscale instance connecting to Headscale.
# Verifies the basic module functionality, unattended join through
# autoconnect with the units after it applied (at boot once a non-empty
# key file appears, on a start of autoconnect alone after logout, and on
# the tailscaled restart after key expiry), that stopping tailscaled ends
# autoconnect's retries, that boot reaches multi-user.target meanwhile,
# a unit ordered after the set unit included, set flags changed by a
# switch applied in place, the set unit run by a switch that adds it or
# follows its failure, that a node stopped by hand stays stopped,
# connectivity through the kernel TUN device, and restart resilience.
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
      };
      # Differs only in a set flag, to switch to.
      specialisation.exit-node.configuration.services.tailscale.extraSetFlags = ["--advertise-exit-node"];
      # Without the set unit, to switch from.
      specialisation.bare.configuration.services.tailscale = {
        extraSetFlags = lib.mkForce [];
        relayServerPort = lib.mkForce null;
      };
      environment.systemPackages = [pkgs.jq];
      # A unit of the user's ordered after the set unit, which must not
      # form a cycle with multi-user.target.
      systemd.services.uses-tailscale = {
        wantedBy = ["multi-user.target"];
        after = ["tailscaled-set.service"];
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
    ]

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
        peer2.fail("systemctl show -p After --value multi-user.target | tr ' ' '\\n' | grep -x tailscaled-set.service")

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
        # set ran at tailscaled's start, after a failed attempt; it must run
        # again after the one that enrolls, whose up resets its prefs.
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
        import json
        nodes = json.loads(headscale.succeed("headscale nodes list -o json"))
        node_id = next(n["id"] for n in nodes if n["givenName"] == "peer2")
        headscale.succeed(f"headscale nodes expire --identifier {node_id}")
        peer2.wait_until_fails("tailscale status")
        before = stamps()
        peer2.succeed("systemctl restart tailscaled")
        applied(before)

    with subtest("switch: a changed set flag applies without restarting tailscaled"):
        daemon = pid()
        peer2.succeed("/run/booted-system/specialisation/exit-node/bin/switch-to-configuration test")
        peer2.succeed("tailscale debug prefs | jq -e '.AdvertiseRoutes | index(\"0.0.0.0/0\")'")
        assert pid() == daemon, "tailscaled restarted"

    # A switch starts the active targets, not what only an active
    # tailscaled wants.
    with subtest("switch: a set unit it adds runs"):
        peer2.succeed("/run/booted-system/specialisation/bare/bin/switch-to-configuration test")
        peer2.succeed("systemctl show -p LoadState --value tailscaled-set | grep -x not-found")
        # Its settings stay; undo them, to see the unit apply them again.
        peer2.succeed("tailscale set --accept-routes=false --relay-server-port=")
        peer2.succeed("/run/booted-system/specialisation/exit-node/bin/switch-to-configuration test")
        ran_ok(peer2, "tailscaled-set.service")
        peer2.succeed("tailscale debug prefs | jq -e '.RouteAll and .RelayServerPort == 40000'")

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
        for u in units:
            ran_ok(peer2, u, before[u])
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
