# NixOS VM tests: tailscaled from main, unstable and stable share one tailnet
# under a headscale control node, so a change that stops versions talking to
# each other, or to headscale, fails here. Built on headscale's test kit:
# https://github.com/juanfont/headscale/blob/main/nix/README.md
#
#   nix build -L .#headscale-tests            # all of them
#   nix build -L .#headscale-main-direct
#   nix build .#headscale-main-direct.driverInteractive && ./result/bin/nixos-test-driver
#
# A scenario is a Python file in scenarios/. A test boots once and runs its
# scenarios in order on the same nodes, after lib.py.
{
  pkgs,
  # tailscale built from this checkout.
  tailscale,
  # name -> headscale flake to use as control.
  controls,
}:
let
  inherit (pkgs) lib;

  clients = import ./clients.nix { inherit pkgs; } // {
    main = tailscale;
  };
  # What `tailscale version` must start with on each node, so a node silently
  # running another node's build fails instead of passing.
  versions = lib.mapAttrs (_: c: c.version) clients // {
    # The flake's package has no version attribute.
    main = lib.fileContents ../../VERSION.txt;
  };

  echoPort = 1234;
  otherPort = 1235;
  policy =
    dst:
    pkgs.writeText "policy.json" (
      builtins.toJSON {
        acls = [
          {
            action = "accept";
            src = [ "*" ];
            dst = [ dst ];
          }
        ];
      }
    );

  mkTest =
    {
      name,
      headscale,
      # Force every peer onto DERP, to cover the relayed path between versions.
      relay ? false,
      scenarios,
    }:
    let
      peer = package: {
        imports = [ headscale.nixosModules.testkit-peer ];
        services.tailscale.package = package;
        systemd.services = {
          tailscaled.environment = lib.mkIf relay { TS_DEBUG_ALWAYS_USE_DERP = "1"; };
        }
        // lib.genAttrs' [ echoPort otherPort ] (
          port:
          lib.nameValuePair "echo-${toString port}" {
            wantedBy = [ "multi-user.target" ];
            serviceConfig.ExecStart = "${lib.getExe pkgs.socat} TCP-LISTEN:${toString port},fork,reuseaddr EXEC:cat";
          }
        );
        # The NixOS module leaves tailnet traffic to the host firewall.
        networking.firewall.trustedInterfaces = [ "tailscale0" ];
        environment.systemPackages = [
          pkgs.jq
          pkgs.netcat-openbsd
        ];
      };
    in
    pkgs.testers.runNixOSTest {
      inherit name;
      nodes = {
        headscale.imports = [ headscale.nixosModules.testkit ];
      }
      // lib.mapAttrs (_: peer) clients;
      testScript = ''
        RELAY = ${if relay then "True" else "False"}
        VERSIONS: dict[str, str] = ${builtins.toJSON versions}
        ECHO_PORT, OTHER_PORT = ${toString echoPort}, ${toString otherPort}
        ALLOW_ALL = "${policy "*:*"}"
        ECHO_ONLY = "${policy "*:${toString echoPort}"}"
      ''
      + lib.concatMapStrings builtins.readFile ([ ./lib.py ] ++ scenarios);
    };

  s = ./scenarios;
  tests = name: headscale: {
    "headscale-${name}-direct" = mkTest {
      name = "headscale-${name}-direct";
      inherit headscale;
      scenarios = [
        (s + "/join.py")
        (s + "/ping.py")
        (s + "/magicdns.py")
        (s + "/tcp.py")
        (s + "/policy.py")
      ];
    };
    "headscale-${name}-relay" = mkTest {
      name = "headscale-${name}-relay";
      inherit headscale;
      relay = true;
      scenarios = [
        (s + "/join.py")
        (s + "/ping.py")
        (s + "/tcp.py")
      ];
    };
  };
  # A headscale release from before the test kit is skipped, and picked up by
  # itself once a release ships the kit.
  all = lib.concatMapAttrs tests (lib.filterAttrs (_: h: h.nixosModules ? testkit) controls);
in
all // { headscale-tests = pkgs.linkFarm "headscale-tests" all; }
