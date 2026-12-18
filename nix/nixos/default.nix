# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
#
# Tailscale NixOS module entry point.
# Provides both single-instance (services.tailscale) and multi-instance
# (services.tailscales.<name>) Tailscale daemon configuration.
self: let
  # Declarations and errors then name these files, not the importer's.
  inherit (self.inputs.nixpkgs.lib.modules) importApply;
in {
  imports = [
    (importApply ./options.nix self)
    (importApply ./service.nix self)
    (importApply ./derper.nix self)
  ];
}
