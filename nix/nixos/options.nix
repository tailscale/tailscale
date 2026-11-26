# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
#
# Top-level option declarations for the Tailscale NixOS module.
self: {
  lib,
  pkgs,
  ...
}: let
  inherit (lib)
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

        ```nix
        services.tailscale = {
          enable = true;
          # Kept out of the Nix store, e.g. by agenix or sops-nix.
          authKeyFile = "/run/secrets/tailscale-authkey";
        };
        ```
      '';
    };
  };
}
