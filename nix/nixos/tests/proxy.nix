# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
#
# NixOS VM test: userspace Tailscale instances exposing SOCKS5/HTTP proxies.
# Verifies proxy daemon flags take effect, the `tailscale-proxies` lister,
# per-instance proxy address isolation, reaching a peer through the proxy,
# and the trust boundary the option text states: a tailnet peer reaches a
# loopback proxy through a userspace instance's node IP.
{
  self,
  pkgs,
  lib,
  headscale,
}:
pkgs.testers.runNixOSTest {
  name = "tailscale-proxy";

  nodes = {
    # Client running two userspace instances with different proxy modes,
    # each on its own listen address, one the default.
    client = {
      imports = [self.nixosModules.override];
      services.tailscales = {
        socks = {
          enable = true;
          proxy = "socks";
        };
        both = {
          enable = true;
          proxy = "both";
          proxyListenAddress = "localhost:1056";
        };
      };
      environment.systemPackages = [pkgs.curl];
    };

    # A peer serving HTTP, reachable only over the tailnet.
    peer1 = {
      imports = [
        self.nixosModules.override
        headscale.nixosModules.testkit-peer
      ];
      services.tailscale.openFirewall = true;
      environment.systemPackages = [pkgs.curl];
      services.nginx = {
        enable = true;
        virtualHosts.peer1.locations."/".return = "200 'hello-from-peer1'";
      };
    };

    headscale.imports = [headscale.nixosModules.testkit];
  };

  testScript = ''
    start_all()

    client.wait_for_unit("tailscaled-socks.service")
    client.wait_for_unit("tailscaled-both.service")

    authkey = headscale.succeed("hs-authkey testuser").strip()

    client.succeed(
        f"tailscale-socks up --login-server http://headscale --auth-key {authkey}"
    )
    client.succeed(
        f"tailscale-both up --login-server http://headscale --auth-key {authkey}"
    )
    peer1.succeed(f"hs-join {authkey}")

    client.wait_until_succeeds("tailscale-socks status", timeout=60)
    client.wait_until_succeeds("tailscale-both status", timeout=60)

    # Proxy listeners are up on their configured addresses, loopback alone:
    # a wildcard listener would pass the rest of this test too.
    client.wait_for_open_port(1055)
    client.wait_for_open_port(1056)
    for port in (1055, 1056):
        addrs = client.succeed(f"ss -Htln 'sport = :{port}' | awk '{{print $4}}'").split()
        assert addrs and all(a.startswith(("127.", "[::1]:")) for a in addrs), f"{port}: {addrs}"

    # tailscale-proxies lists both instances and their addresses, one row
    # each; the footer's comment lines can't match a row.
    proxies = client.succeed("tailscale-proxies")
    rows = [line.split() for line in proxies.splitlines()]
    assert ["socks", "socks", "localhost:1055"] in rows, proxies
    assert ["both", "both", "localhost:1056"] in rows, proxies

    # --json output is machine-readable and covers both instances.
    import json
    entries = json.loads(client.succeed("tailscale-proxies --json"))
    by_addr = {e["address"]: e for e in entries}
    assert by_addr["localhost:1055"]["proxy"] == "socks", entries
    assert by_addr["localhost:1056"]["proxy"] == "both", entries

    peer1_ip = peer1.succeed("tailscale ip -4").strip()

    # Reach peer1's HTTP server through the SOCKS5 proxy.
    client.wait_until_succeeds(
        f"curl --fail --proxy socks5h://localhost:1055 http://{peer1_ip}/ | grep hello-from-peer1",
        timeout=60,
    )

    # The "both" instance answers HTTP-proxy requests on the same port.
    client.wait_until_succeeds(
        f"curl --fail --proxy http://localhost:1056 http://{peer1_ip}/ | grep hello-from-peer1",
        timeout=60,
    )

    # ...and SOCKS5 on that same port too.
    client.succeed(
        f"curl --fail --proxy socks5h://localhost:1056 http://{peer1_ip}/ | grep hello-from-peer1"
    )

    with subtest("trust boundary: a peer uses a sibling's loopback proxy via a node IP"):
        # Netstack hands TCP for the socks instance's own address to host
        # loopback, where the both instance's proxy listens.
        socks_ip = client.succeed("tailscale-socks ip -4").strip()
        peer1.succeed(
            f"curl --fail --max-time 30 --proxy http://{socks_ip}:1056 http://{peer1_ip}/ | grep hello-from-peer1"
        )
  '';
}
