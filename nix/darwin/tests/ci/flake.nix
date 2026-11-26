# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
#
# Test flake for the macOS multi-instance Tailscale module.
# Consumed by run.sh on a macOS CI runner. Lives in its own flake so the
# parent tailscale flake does not take a runtime dependency on nix-darwin.
{
  inputs = {
    parent.url = "path:../../../..";
    nix-darwin = {
      url = "github:nix-darwin/nix-darwin";
      inputs.nixpkgs.follows = "parent/nixpkgs";
    };
  };

  outputs = {
    nix-darwin,
    parent,
    ...
  }: let
    # nixpkgs no longer supports x86_64-darwin.
    system = "aarch64-darwin";
    pkgs = parent.inputs.nixpkgs.legacyPackages.${system};

    mkSystem = instances:
      nix-darwin.lib.darwinSystem {
        inherit system;
        modules = [
          parent.darwinModules.default
          {
            system.primaryUser = "runner";
            system.stateVersion = 5;
            # DeterminateSystems Nix manages the install itself; let
            # nix-darwin stand aside on /etc/nix/nix.conf and friends.
            nix.enable = false;
            services.tailscales = instances;
          }
        ];
      };

    instance = name: {
      enable = true;
      authKeyFile = "/tmp/ts-ci/${name}.key";
      extraUpFlags = [
        "--login-server=http://127.0.0.1:8080"
        "--hostname=ci-${name}"
      ];
      # up --reset clears it; set must re-apply it after the login.
      extraSetFlags = ["--shields-up"];
    };
  in {
    darwinConfigurations = {
      ci-mac = mkSystem {
        alpha = instance "alpha";
        beta = instance "beta";
      };
      # alpha removed. beta keeps a user agent, without which nix-darwin
      # would skip removing alpha's (see the services.tailscales docs).
      ci-mac-beta = mkSystem {
        beta = instance "beta";
      };
    };

    # nixpkgs, so headscale and jq, from the parent's lock; nix-darwin
    # from this flake's.
    packages.${system} = {
      inherit (pkgs) headscale jq;
      inherit (nix-darwin.packages.${system}) darwin-rebuild;
    };
  };
}
