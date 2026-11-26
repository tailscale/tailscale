# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
#
# Tailscale NixOS module entry point.
self: let
  # Declarations and errors then name these files, not the importer's.
  inherit (self.inputs.nixpkgs.lib.modules) importApply;
in {
  imports = [
    (importApply ./options.nix self)
    (importApply ./service.nix self)
  ];
}
