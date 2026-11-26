# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
#
# NixOS VM test: a TUN and a userspace Tailscale instance on one host,
# joined to different Headscale servers. Verifies per-instance isolation
# (sockets, state dirs, service names), CLI wrappers, unattended join of
# a plural instance, Tailscale Services on a plural instance, and that
# stopping, starting or restarting either instance leaves the other
# running; in particular that the userspace instance never touches the
# TUN instance's address, routes, firewall chains or DNS.
{
  self,
  pkgs,
  lib,
  headscale,
}:
pkgs.testers.runNixOSTest {
  name = "tailscale-multi-instance";

  nodes = let
    # Distinct prefixes so the client's two instances can't be handed the
    # same address by their independent control servers.
    mkHeadscaleNode = ipv4Prefix: {
      imports = [headscale.nixosModules.testkit];
      services.headscale.settings.prefixes.v4 = ipv4Prefix;
    };
  in {
    headscale1 = mkHeadscaleNode "100.64.0.0/24";
    headscale2 = mkHeadscaleNode "100.64.1.0/24";

    # net1 in TUN mode, joined by hand; net2 userspace, joining unattended
    # once the test drops its key in /tmp/shared.
    client = {
      imports = [self.nixosModules.override];
      services.tailscales = {
        net1 = {
          enable = true;
          networkingMode = "tun";
        };
        net2 = {
          enable = true;
          authKeyFile = "/tmp/shared/authkey2";
          extraUpFlags = ["--login-server=http://headscale2"];
          services.demo.endpoints."tcp:5432" = "tcp://localhost:5432";
        };
      };
      # An upstream for MagicDNS to wrap; without one net1 leaves the host's
      # DNS alone and there'd be no DNS state to watch.
      networking.nameservers = ["192.0.2.53"];
    };

    # A peer on headscale1's network (TUN mode, single instance)
    peer1 = {
      imports = [self.nixosModules.override];
      services.tailscale = {
        enable = true;
        openFirewall = true;
      };
    };
  };

  testScript = ''
    import json

    headscale1.start()
    headscale2.start()
    peer1.start()

    authkey1 = headscale1.succeed("hs-authkey user1").strip()
    authkey2 = headscale2.succeed("hs-authkey user2").strip()
    (client.shared_dir / "authkey2").write_text(authkey2)
    client.start()

    client.wait_for_unit("tailscaled-net1.service")
    client.wait_for_unit("tailscaled-net2.service")
    peer1.wait_for_unit("tailscaled.service")

    # net1 joins by hand through its CLI wrapper.
    client.succeed(
        f"tailscale-net1 up --login-server http://headscale1 --auth-key {authkey1}"
    )

    # net2's autoconnect must have run on its own socket. A unit that never
    # ran also reads Result=success, so key on its main process exiting.
    client.wait_until_succeeds(
        'test "$(systemctl show -p ExecMainExitTimestampMonotonic --value tailscaled-net2-autoconnect)" != 0'
    )
    client.succeed("systemctl show -p Result --value tailscaled-net2-autoconnect | grep -x success")

    # net2's serve-config runs after its autoconnect, on its own socket.
    client.wait_until_succeeds(
        'test "$(systemctl show -p ExecMainExitTimestampMonotonic --value tailscaled-net2-serve-config)" != 0'
    )
    client.succeed("systemctl show -p Result --value tailscaled-net2-serve-config | grep -x success")
    got = json.loads(client.succeed("tailscale-net2 serve get-config --all"))
    assert got == {
        "version": "0.0.1",
        "services": {"svc:demo": {"endpoints": {"tcp:5432": "tcp://localhost:5432"}}},
    }, f"net2 serve config: {got}"

    # Join peer1 to headscale1. Not hs-join: it hardcodes http://headscale
    # and the tailscale CLI rejects a repeated --login-server.
    peer1.succeed(
        f"tailscale up --timeout=60s --login-server http://headscale1 --auth-key {authkey1}"
    )

    client.wait_until_succeeds("tailscale-net1 status", timeout=60)
    client.wait_until_succeeds("tailscale-net2 status", timeout=60)

    with subtest("isolation: sockets, state, addresses"):
        client.succeed("test -S /run/tailscale-net1/tailscaled.sock")
        client.succeed("test -S /run/tailscale-net2/tailscaled.sock")
        client.succeed("test -d /var/lib/tailscale-net1")
        client.succeed("test -d /var/lib/tailscale-net2")
        ip_net1 = client.succeed("tailscale-net1 ip -4").strip()
        ip_net2 = client.succeed("tailscale-net2 ip -4").strip()
        assert ip_net1 != ip_net2, f"Expected different IPs, got {ip_net1} for both"
        # Userspace: no interface of its own; net1's is the only TUN.
        client.succeed("test $(ip -o link show type tun | wc -l) = 1")

    peer1_ip = peer1.succeed("tailscale ip -4").strip()

    def tun_state():
        """net1's host state: address, routes, rules, firewall rules, DNS."""
        client.succeed(f"ip -4 addr show dev tailscale0 | grep -F {ip_net1}")
        client.succeed("ip route show table 52 | grep -F 'dev tailscale0'")
        client.succeed("ip -6 route show table 52 | grep -F 'dev tailscale0'")
        client.succeed("${pkgs.iptables}/bin/iptables -S ts-input")
        client.succeed("${pkgs.iptables}/bin/ip6tables -S ts-input")
        # Whole tables, so the jumps into ts-* chains count too.
        return {
            "routes": client.succeed("ip route show table 52"),
            "rules": client.succeed("ip rule"),
            "routes6": client.succeed("ip -6 route show table 52"),
            "rules6": client.succeed("ip -6 rule"),
            "filter": client.succeed("${pkgs.iptables}/bin/iptables -S"),
            "nat": client.succeed("${pkgs.iptables}/bin/iptables -t nat -S"),
            "mangle": client.succeed("${pkgs.iptables}/bin/iptables -t mangle -S"),
            "filter6": client.succeed("${pkgs.iptables}/bin/ip6tables -S"),
            "nat6": client.succeed("${pkgs.iptables}/bin/ip6tables -t nat -S"),
            "mangle6": client.succeed("${pkgs.iptables}/bin/ip6tables -t mangle -S"),
            "dns": client.succeed("resolvconf -l tailscale"),
        }

    def tun_intact(before):
        after = tun_state()
        changed = [k for k in before if after[k] != before[k]]
        assert not changed, f"net1's host state changed: {changed}"
        # Through the kernel: routes and firewall, not just magicsock.
        client.succeed(f"ping -c1 -W5 {peer1_ip}")

    def invocation(unit):
        return client.succeed(f"systemctl show -p InvocationID --value {unit}").strip()

    with subtest("TUN instance owns host state"):
        client.wait_until_succeeds(f"ping -c1 -W5 {peer1_ip}", timeout=60)
        client.wait_until_succeeds("resolvconf -l tailscale | grep -F 100.100.100.100", timeout=60)
        net1_state = tun_state()

    with subtest("userspace stop, start and restart leave the TUN instance alone"):
        net1 = invocation("tailscaled-net1")
        client.succeed("systemctl stop tailscaled-net2")
        # ExecStopPost has run once stop returns.
        tun_intact(net1_state)
        client.succeed("systemctl start tailscaled-net2")
        tun_intact(net1_state)
        client.succeed("systemctl restart tailscaled-net2")
        client.wait_until_succeeds("tailscale-net2 status", timeout=30)
        tun_intact(net1_state)
        assert invocation("tailscaled-net1") == net1, "net1 restarted"

    with subtest("TUN restart leaves the userspace instance alone"):
        net2 = invocation("tailscaled-net2")
        client.succeed("systemctl restart tailscaled-net1")
        client.succeed("tailscale-net2 status")
        assert invocation("tailscaled-net2") == net2, "net2 restarted"
        client.wait_until_succeeds("tailscale-net1 status", timeout=30)
        client.wait_until_succeeds(f"ping -c1 -W5 {peer1_ip}", timeout=60)
  '';
}
