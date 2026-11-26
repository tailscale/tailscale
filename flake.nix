# flake.nix describes a Nix source repository that provides
# development builds of Tailscale and the fork of the Go compiler
# toolchain that Tailscale maintains, and a NixOS module that runs
# Tailscale (nixosModules.default, in nix/nixos). It also provides a
# development environment for working on tailscale, for use with
# "nix develop".
#
# For more information about this and why this file is useful, see:
# https://wiki.nixos.org/wiki/Flakes
#
# Also look into direnv: https://direnv.net/, this can make it so that you can
# automatically get your environment set up when you change folders into the
# project.
#
# WARNING: building Tailscale binaries uses the buildGoModule helper
# from nixpkgs, which demands the content hash of all of the Go
# dependencies of this repo (vendorHash in flakehashes.json). When a
# go.mod change lands on main without it, a bot brings it back in sync
# with tool/updateflakes; a commit in between fails to build with a
# hash mismatch, so pin this flake to a commit that builds.
#
# See https://github.com/tailscale/tailscale/issues/6845 for tracking
# how to fix this mismatch.
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    systems.url = "github:nix-systems/default";
    # Used by shell.nix as a compat shim.
    flake-compat = {
      url = "github:edolstra/flake-compat";
      flake = false;
    };
    # Control server for the NixOS VM tests via its test kit. Doesn't follow
    # our nixpkgs: headscale builds with the Go its go.mod requires.
    headscale.url = "github:juanfont/headscale";
  };

  outputs = {
    self,
    nixpkgs,
    systems,
    flake-compat,
    headscale,
  }: let
    goVersion = nixpkgs.lib.fileContents ./go.toolchain.version;
    toolChainRev = nixpkgs.lib.fileContents ./go.toolchain.rev;
    flakeHashes = builtins.fromJSON (builtins.readFile ./flakehashes.json);
    gitHash = flakeHashes.toolchain.sri;
    eachSystem = f:
      nixpkgs.lib.genAttrs (import systems) (system:
        f (import nixpkgs {
          system = system;
          overlays = [
            (final: prev: {
              go_1_27 = prev.go_1_27.overrideAttrs (old: {
                version = goVersion;
                src = prev.fetchFromGitHub {
                  owner = "tailscale";
                  repo = "go";
                  rev = toolChainRev;
                  sha256 = gitHash;
                };
                # The Tailscale Go fork carries a placeholder in
                # src/runtime/debug/mod.go that must be replaced with
                # the actual toolchain git rev at build time. Without
                # this, binaries report an empty tailscale.toolchain.rev
                # and the runtime assertion in
                # assert_ts_toolchain_match.go panics.
                postPatch =
                  (old.postPatch or "")
                  + ''
                    substituteInPlace src/runtime/debug/mod.go \
                      --replace-fail "TAILSCALE_GIT_REV_TO_BE_REPLACED_AT_BUILD_TIME" "${toolChainRev}"
                  '';
              });
            })
          ];
        }));
    tailscaleRev = self.rev or "";
  in {
    # tailscale takes a nixpkgs package set, and builds Tailscale from
    # the same commit as this flake. IOW, it provides "tailscale built
    # from HEAD", where HEAD is "whatever commit you imported the
    # flake at". See the vendorHash caveat at the top.
    packages = eachSystem (pkgs: rec {
      default = pkgs.buildGo127Module {
        name = "tailscale";
        pname = "tailscale";
        src = ./.;
        vendorHash = flakeHashes.vendor.sri;
        nativeBuildInputs = [pkgs.makeWrapper pkgs.installShellFiles];
        ldflags = ["-X tailscale.com/version.gitCommitStamp=${tailscaleRev}"];
        env.CGO_ENABLED = 0;
        subPackages = [
          "cmd/tailscale"
          "cmd/tailscaled"
          "cmd/tsidp"
        ];
        doCheck = false;

        # NOTE: We strip the ${PORT} and $FLAGS because they are unset in the
        # environment and cause issues (specifically the unset PORT), and
        # hardcode the default of port 41641 (taken from
        # ./cmd/tailscaled/tailscaled.defaults). The NixOS module in nix/nixos
        # configures these; it runs tailscaled with its own unit, not this one.
        postInstall =
          pkgs.lib.optionalString pkgs.stdenv.hostPlatform.isLinux ''
            wrapProgram $out/bin/tailscaled --prefix PATH : ${pkgs.lib.makeBinPath [pkgs.iproute2 pkgs.iptables pkgs.getent pkgs.shadow]}
            wrapProgram $out/bin/tailscale --suffix PATH : ${pkgs.lib.makeBinPath [pkgs.procps]}

            sed -i \
              -e "s#/usr/sbin#$out/bin#" \
              -e "/^EnvironmentFile/d" \
              -e 's/''${PORT}/41641/' \
              -e 's/$FLAGS//' \
              ./cmd/tailscaled/tailscaled.service

            install -D -m0444 -t $out/lib/systemd/system ./cmd/tailscaled/tailscaled.service
          ''
          + pkgs.lib.optionalString (pkgs.stdenv.buildPlatform.canExecute pkgs.stdenv.hostPlatform) ''
            installShellCompletion --cmd tailscale \
              --bash <($out/bin/tailscale completion bash) \
              --fish <($out/bin/tailscale completion fish) \
              --zsh <($out/bin/tailscale completion zsh)
          '';
      };
      tailscale = default;
      # For the NixOS module's services.tailscale.derper; derpprobe as in
      # nixpkgs' derper output.
      derper = default.overrideAttrs (old: {
        name = "derper";
        pname = "derper";
        # The same vendored modules; a new name would fetch them again.
        inherit (default) goModules;
        subPackages = ["cmd/derper" "cmd/derpprobe"];
        postInstall = "";
        meta = old.meta // {mainProgram = "derper";};
      });
    });

    # No bare module export: on NixOS it clashes with the nixpkgs tailscale
    # modules this one replaces, which `override` disables.
    nixosModules = {
      # Module that disables upstream nixpkgs tailscale and uses this one.
      # This is the recommended import for most users.
      override = {
        imports = [(import ./nix/nixos/default.nix self)];
        # Disable the upstream modules that clash with this one.
        disabledModules = [
          # Defines individual options under services.tailscale.* that
          # conflict with our submodule.
          "services/networking/tailscale.nix"
          # Sets services.tailscale.enable from a top-level mkIf on its own
          # options, which recurses through our submodule.
          "services/networking/tailscale-derper.nix"
          # Adds services.tailscale.serve.* and a unit of its own applying
          # them; `services` and `servicesFile` replace both.
          "services/networking/tailscale-serve.nix"
        ];
      };
      default = self.nixosModules.override;
    };

    # nix-darwin module: multi-instance userspace Tailscale via launchd
    # LaunchAgents. Layers on top of the user's existing Tailscale GUI app.
    darwinModules = {
      tailscales = import ./nix/darwin/default.nix self;
      default = self.darwinModules.tailscales;
    };

    checks = eachSystem (pkgs: {
      single = import ./nix/nixos/tests/single.nix {
        inherit self pkgs headscale;
        inherit (pkgs) lib;
      };
      multi = import ./nix/nixos/tests/multi.nix {
        inherit self pkgs headscale;
        inherit (pkgs) lib;
      };
      proxy = import ./nix/nixos/tests/proxy.nix {
        inherit self pkgs headscale;
        inherit (pkgs) lib;
      };
      derper = import ./nix/nixos/tests/derper.nix {
        inherit self pkgs;
        inherit (pkgs) lib;
      };
      # Eval-only tests; they run under `nix flake check --no-build`, so CI
      # enforces them.
      nixos-eval = import ./nix/nixos/tests/eval.nix {
        inherit self pkgs;
        inherit (pkgs) lib;
      };
      # Runs on every system, to catch breakage from a Linux dev machine.
      # No nix-darwin runtime.
      darwin-eval = import ./nix/darwin/tests/eval.nix {
        inherit self pkgs;
        inherit (pkgs) lib;
      };
    });

    devShells = eachSystem (pkgs: {
      default = pkgs.mkShell {
        packages = with pkgs; [
          curl
          git
          gopls
          gotools
          graphviz
          perl
          go_1_27

          # qemu and e2fsprogs are needed for natlab
          qemu
          e2fsprogs

          # mtools (mcopy) and dtc are needed by the `tsapp-qemu-pi`
          # Makefile target that boots the Tailscale appliance under qemu.
          mtools
          dtc

          # awscli2 is used by gokrazy/build.go to import and register the
          # Tailscale appliance AMI.
          awscli2.out
        ];
      };
    });
  };
}
# nix-direnv cache busting line: sha256-wh7320cmitLTFOJOwMYxORi1GW7IMt5QM4NDtOqQWoQ=
