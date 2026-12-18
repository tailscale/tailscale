# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
#
# NixOS VM test: services.tailscale.derper behind nginx with a test
# certificate, probed from a second machine. derpprobe relays a packet
# between two of its own clients through the server, which needs TLS on
# 443, the DERP upgrade through nginx, and STUN through the firewall. Also
# checks the captive portal answer by IP next to another vhost, that
# /debug/ is refused through nginx but not on loopback, and that
# verifyClients turns away clients the local tailscaled doesn't know.
{
  self,
  pkgs,
  lib,
}: let
  domain = "derp.test";

  cert =
    pkgs.runCommand "derp-test-cert" {nativeBuildInputs = [pkgs.openssl];} ''
      mkdir $out
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -days 36500 -subj /CN=${domain} -addext subjectAltName=DNS:${domain} \
        -keyout $out/key.pem -out $out/cert.pem
    '';
in
  pkgs.testers.runNixOSTest {
    name = "tailscale-derper";

    nodes = {
      server = {
        imports = [self.nixosModules.override];
        services.tailscale.derper = {
          enable = true;
          inherit domain;
        };
        services.nginx.virtualHosts = {
          ${domain} = {
            sslCertificate = "${cert}/cert.pem";
            sslCertificateKey = "${cert}/key.pem";
          };
          # Sorts first, so nginx would make it the default server.
          "aaa.test".locations."/".return = "404";
        };
        # openFirewall opens STUN alone.
        networking.firewall.allowedTCPPorts = [80 443];
        specialisation.verify.configuration = {
          services.tailscale.enable = true;
          services.tailscale.derper.verifyClients = true;
        };
      };

      client = {nodes, ...}: let
        ip = nodes.server.networking.primaryIPAddress;
      in {
        networking.hosts.${ip} = [domain];
        security.pki.certificateFiles = ["${cert}/cert.pem"];
        environment.systemPackages = [pkgs.curl self.packages.${pkgs.stdenv.hostPlatform.system}.derper];
        environment.etc."derpmap.json".text = builtins.toJSON {
          Regions."900" = {
            RegionID = 900;
            RegionCode = "test";
            Nodes = [
              {
                Name = "900a";
                RegionID = 900;
                HostName = domain;
                IPv4 = ip;
              }
            ];
          };
        };
      };
    };

    testScript = {nodes, ...}: ''
      def status(machine, url):
          return machine.succeed(f"curl -s -o /dev/null -w '%{{http_code}}' {url}").strip()

      probe = "derpprobe -once -spread=false -derp-map file:///etc/derpmap.json"

      start_all()
      server.wait_for_unit("tailscale-derper.service")
      server.wait_for_unit("nginx.service")
      server.wait_for_open_port(8010)
      client.wait_for_unit("multi-user.target")

      with subtest("relays, with TLS through nginx and STUN"):
          client.wait_until_succeeds(probe, timeout=120)

      with subtest("probe endpoints answer on 80 and 443"):
          assert status(client, "http://${domain}/generate_204") == "204"
          assert status(client, "https://${domain}/derp/probe") == "200"

      with subtest("captive portal check by IP gets derper's answer"):
          # As clients send it, to the DERP node's IP: any 204 won't do, the
          # challenge must come back.
          ip = "${nodes.server.networking.primaryIPAddress}"
          got = client.succeed(
              f"curl -s -o /dev/null -D - -w '%{{http_code}}' -H 'X-Tailscale-Challenge: ts_{ip}' http://{ip}/generate_204 | tr -d '\\r'"
          ).split("\n")
          assert got[-1] == "204", f"generate_204 by IP: {got}"
          assert f"X-Tailscale-Response: response ts_{ip}" in got, f"generate_204 by IP: {got}"

      with subtest("/debug/ is refused through nginx, served on loopback"):
          for path in ["/debug/", "/debug/vars", "/debug/pprof/"]:
              got = status(client, f"https://${domain}{path}")
              assert got == "403", f"{path} through nginx: {got}"
          assert status(server, "http://127.0.0.1:8010/debug/") == "200"

      with subtest("derper's own port stays closed"):
          client.fail("curl -s --connect-timeout 3 http://${domain}:8010/")

      with subtest("verifyClients turns away unknown clients"):
          server.succeed("/run/current-system/specialisation/verify/bin/switch-to-configuration test")
          server.wait_for_unit("tailscaled.service")
          server.wait_for_open_port(8010)
          client.fail(probe)
          server.wait_until_succeeds(
              "journalctl -u tailscale-derper --grep 'not authorized \\(not found in local tailscaled\\)'",
              timeout=30,
          )
    '';
  }
