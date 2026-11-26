# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
#
# Tailscale nix-darwin module entry point.
# Provides services.tailscales.<name> — multiple userspace tailscaled
# instances managed as per-user launchd LaunchAgents, designed to
# coexist with the official Tailscale GUI app.
self: let
  # Declarations and errors then name these files, not the importer's.
  inherit (self.inputs.nixpkgs.lib.modules) importApply;
in {
  imports = [
    (importApply ./options.nix self)
    (importApply ./service.nix self)
  ];
}
