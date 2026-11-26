# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
#
# Top-level option declarations for the Tailscale NixOS module.
# Declares both services.tailscale (singular) and services.tailscales (plural).
self: {
  lib,
  pkgs,
  ...
}: let
  inherit (lib)
    mkDefault
    mkOption
    types
    ;

  instanceModule = lib.modules.importApply ./instance.nix {inherit self lib pkgs;};
in {
  options = {
    services.tailscale = mkOption {
      type = types.submodule {
        imports = [
          instanceModule
        ];
      };
      default = {};
      description = ''
        Tailscale VPN client daemon. Import this flake's
        `nixosModules.default`, which replaces the nixpkgs tailscale
        module. Option names follow nixpkgs where they overlap.
        Unlike nixpkgs', tailscaled pulls in and starts after
        `network-online.target`, so MagicDNS takes over DNS only once the
        network is up; boot waits for it.
        For running multiple Tailscale instances, use
        `services.tailscales` instead.

        ```nix
        services.tailscale = {
          enable = true;
          # Kept out of the Nix store, e.g. by agenix or sops-nix.
          authKeyFile = "/run/secrets/tailscale-authkey";
        };
        ```
      '';
    };

    services.tailscales = mkOption {
      type = types.attrsOf (types.submodule {
        imports = [instanceModule];
        # Override defaults for multi-instance safety.
        config = {
          port = mkDefault 0;
          networkingMode = mkDefault "userspace";
        };
      });
      default = {};
      description = ''
        Multiple Tailscale daemons. Each attribute name is an instance name,
        which names its units (`tailscaled-<name>`,
        `tailscaled-<name>-autoconnect`, ...), its state, runtime and cache
        directories (`/var/lib/tailscale-<name>`, ...) and its CLI wrapper
        (`tailscale-<name>`). Names are up to 76 letters, digits and `_`;
        `set`, `autoconnect` and `proxies` are taken. An instance named
        `default` takes the names and paths of `services.tailscale`, its
        CLI is the bare `tailscale`, not a `tailscale-default`, and it
        can't be enabled alongside `services.tailscale`.

        Unlike `services.tailscale`, instances default to userspace
        networking and port 0. At most one instance can use TUN: routing
        table 52, fwmarks and iptables chains are host-wide. With port 0,
        `openFirewall` opens only `relayServerPort`.

        Example:
        ```nix
        services.tailscales = {
          personal = {
            enable = true;
            authKeyFile = "/run/secrets/personal-ts-key";
          };
          work = {
            enable = true;
            authKeyFile = "/run/secrets/work-ts-key";
            extraUpFlags = [ "--login-server=https://hs.work.com" ];
          };
        };
        ```
      '';
    };
  };
}
