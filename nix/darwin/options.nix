# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
#
# Top-level option declarations for the Tailscale nix-darwin module.
# Declares services.tailscales (plural only) — secondary userspace
# tailscaled instances that coexist with the official Tailscale GUI app.
self: {
  lib,
  pkgs,
  ...
}: let
  inherit (lib) literalExpression mkOption types;

  instanceModule = lib.modules.importApply ./instance.nix {inherit self lib pkgs;};
in {
  options.services.tailscales = mkOption {
    type = types.attrsOf (types.submodule instanceModule);
    default = {};
    description = ''
      Multiple Tailscale userspace instances, each managed as a per-user
      launchd LaunchAgent of `system.primaryUser`.

      Each attribute name, made of lowercase letters, digits and `_`,
      becomes the instance identifier and drives the launchd label, state
      directory, socket path, and CLI wrapper name.

      All instances run in **userspace networking** mode (no TUN, no kernel
      state, no root). This lets them coexist freely with the official
      Tailscale GUI app and with each other.

      Per instance you get, under the primary user's home (declare
      `users.users.<user>.home` if it is not `/Users/<user>`):

      - `com.tailscale.tailscaled-<name>` LaunchAgent running tailscaled
      - `tailscale-<name>` CLI wrapper in the system path
      - State and logtail state under `~/Library/Application Support/Tailscale-<name>`
      - Socket at `~/Library/Caches/Tailscale-<name>/tsd.sock`
      - Logs at `~/Library/Logs/Tailscale-<name>.log`; launchd does not
        create `~/Library/Logs`, so create it if the home lacks it

      The bootstrap agent of an instance with `authKeyFile`,
      `extraSetFlags` or `services` runs when launchd loads it: at login,
      and on a switch that changes it. Run it again after a login by hand,
      a logout or key expiry, or a switch that changed both agents, as a
      new `package` does (it can then run against the daemon being
      replaced), with
      `launchctl kickstart -k gui/$(id -u)/com.tailscale.tailscale-<name>-bootstrap`;
      without `-k`, an agent still running is left to finish.

      Disabling or removing an instance stops it and removes its agents
      on the next switch, provided nix-darwin still manages some other
      agent of the primary user's. Without one, nix-darwin skips removing
      user agents and the instance keeps running. Changing
      `system.primaryUser` likewise leaves every instance's agents
      installed for the previous user. Remove them by hand, as that user:

      ```
      for l in com.tailscale.tailscaled-<name> com.tailscale.tailscale-<name>-bootstrap; do
        launchctl bootout gui/$(id -u)/$l; rm -f ~/Library/LaunchAgents/$l.plist
      done
      ```
    '';
    example = literalExpression ''
      {
        headscale = {
          enable = true;
          authKeyFile = "/Users/alice/.config/tailscale/hs.key";
          extraUpFlags = [ "--login-server=https://hs.example.com" ];
        };
        personal.enable = true;
      }
    '';
  };
}
