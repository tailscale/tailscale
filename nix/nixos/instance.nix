# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
#
# Option definitions for one Tailscale daemon, the submodule type of
#   services.tailscale       (option names follow upstream nixpkgs)
#
# Receives `self`, `lib`, and `pkgs` from the importing module
# via closure (see options.nix).
{
  self,
  lib,
  pkgs,
}: {...}: let
  inherit (lib)
    literalExpression
    mkEnableOption
    mkOption
    types
    ;
in {
  options = {
    enable = mkEnableOption "Tailscale client daemon";

    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.tailscale;
      defaultText = literalExpression "self.packages.\${pkgs.stdenv.hostPlatform.system}.tailscale";
      description = ''
        The Tailscale package to use. The default, this flake's build,
        exists for `x86_64-linux` and `aarch64-linux`; on other systems,
        set this. It is a native build for the system's platform, so a
        cross-compiled system needs this set too.
      '';
    };

    port = mkOption {
      type = types.port;
      default = 41641;
      description = ''
        UDP port for incoming WireGuard tunnel traffic.
        Set to 0 for automatic port selection.
      '';
    };

    interfaceName = mkOption {
      type = types.str;
      default = "tailscale0";
      description = ''
        Name of the TUN network interface.
        `"userspace-networking"`, the upstream nixpkgs way to skip TUN,
        runs without one.
      '';
    };

    permitCertUid = mkOption {
      type = types.nullOr types.nonEmptyStr;
      default = null;
      description = ''
        Username or UID allowed to fetch Tailnet TLS certificates
        via `tailscale cert`.
      '';
    };

    disableTaildrop = mkOption {
      type = types.bool;
      default = false;
      description = "Refuse incoming Taildrop files. Sending is unaffected.";
    };

    disableUpstreamLogging = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Disable upstream debug logging to Tailscale's log server, by
        tailscaled and its `cleanup` run. Equivalent to
        `--no-logs-no-support` in `extraDaemonFlags`.
      '';
    };

    openFirewall = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Open the firewall for Tailscale's UDP port.
        Recommended to allow direct WireGuard connections.
      '';
    };

    useRoutingFeatures = mkOption {
      type = types.enum [
        "none"
        "client"
        "server"
        "both"
      ];
      default = "none";
      example = "server";
      description = ''
        Enables settings required for Tailscale's routing features like
        subnet routers and exit nodes.

        To use these features, you will still need to call
        `tailscale up --advertise-exit-node` or similar.

        When set to `"client"` or `"both"`, reverse path filtering will be
        set to loose instead of strict.

        When set to `"server"` or `"both"`, IP forwarding will be enabled.

        Neither is applied to a userspace instance: netstack routes in
        userspace and needs no kernel settings.

        Moving off `"server"` or `"both"`, or making the instance userspace,
        drops forwarding from the configuration, but a switch leaves the
        live sysctl as it was: forwarding stays on until a reboot or a
        manual reset.

        See <https://tailscale.com/kb/1019/subnets#enable-ip-forwarding>
        See <https://github.com/tailscale/tailscale/issues/3310>
      '';
    };

    authKeyFile = mkOption {
      # A string, not a path literal, which would copy the key into the
      # world-readable store.
      type = types.nullOr (types.pathWith {
        inStore = false;
        absolute = true;
      });
      default = null;
      example = "/run/secrets/tailscale_key";
      description = ''
        Absolute path, outside the Nix store, to a file holding a Tailscale
        auth key or OAuth client secret, readable by root. Provision it with
        a secrets manager.

        When set, the `tailscaled-autoconnect` unit runs at each tailscaled
        start and, if the node needs a login (first boot, after logout or
        key expiry), logs in with it, retrying until it succeeds. A node
        awaiting device approval is already logged in: the unit, active
        meanwhile, waits for the approval without sending the key again. A
        node stopped with `tailscale down` stays stopped. After `tailscale
        logout`, or after setting this on a running node, start the unit to
        log in without restarting tailscaled.

        Logging in resets every setting not in `extraUpFlags` to its default,
        including ones set by hand; `extraSetFlags` are re-applied each time
        the unit succeeds. Put settings that must hold from the first
        packet, such as `--shields-up`, in `extraUpFlags`.
      '';
    };

    authKeyParameters = mkOption {
      description = ''
        Extra parameters to append to the auth key. Only for OAuth client
        secrets (`tskey-client-`); a plain auth key with parameters fails
        to log in. An OAuth client secret also needs `--advertise-tags` in
        `extraUpFlags`, for the key it creates.
        See <https://tailscale.com/kb/1215/oauth-clients#registering-new-nodes-using-oauth-credentials>
      '';
      type = types.submodule {
        options = {
          ephemeral = mkOption {
            type = types.nullOr types.bool;
            default = null;
            description = ''
              Whether to register as an ephemeral node. `null` keeps the
              OAuth default, ephemeral.
            '';
          };
          preauthorized = mkOption {
            type = types.nullOr types.bool;
            default = null;
            description = ''
              Whether to skip manual device approval. `null` keeps the
              OAuth default, not preauthorized.
            '';
          };
          baseURL = mkOption {
            type = types.nullOr types.str;
            default = null;
            description = ''
              Base URL of the Tailscale API the OAuth client secret is
              exchanged at for an auth key; `null` is
              `https://api.tailscale.com`. Not the coordination server, which
              is `--login-server` in `extraUpFlags`.
            '';
          };
        };
      };
      default = {};
    };

    extraUpFlags = mkOption {
      type = types.listOf types.str;
      default = [];
      example = ["--login-server=https://headscale.example.com" "--advertise-tags=tag:server"];
      description = ''
        Extra flags to pass to `tailscale up`, which autoconnect runs only
        to log in: only used when `authKeyFile` is set, and a change
        applies at the node's next login. `--reset` and `--auth-key`
        are the module's. A `--timeout` replaces the module's
        `--timeout=60s`; keep it below the unit's 90s start timeout.
      '';
    };

    extraSetFlags = mkOption {
      type = types.listOf types.str;
      default = [];
      example = ["--advertise-exit-node" "--shields-up"];
      description = ''
        Extra flags to pass to `tailscale set`, by the `tailscaled-set` unit
        at each tailscaled start, each time autoconnect succeeds, and on a
        switch that changes them or follows a failed run, without
        restarting tailscaled. A flag that needs the network map, such as
        `--exit-node=<name>`, fails while the node has none yet, and with it
        the whole `set`. `--relay-server-port` is `relayServerPort`'s.
        A login by hand, such as a first `tailscale up` without
        `authKeyFile`, replaces them; then run `systemctl restart
        tailscaled-set`.

        Like `tailscale set`, this only changes the settings named: dropping
        a flag leaves its setting as it was, so turn it off explicitly, e.g.
        `--advertise-exit-node=false`.

        A unit ordered after the set unit starts after its first run at
        boot, which can come before the node is logged in; it does not
        wait for the run that follows a login.
      '';
    };

    relayServerPort = mkOption {
      type = types.nullOr (types.either types.port (types.enum [""]));
      default = null;
      example = 40000;
      description = ''
        UDP port for the Tailscale peer relay server. A port enables it
        (0 picks a random one), `""` disables it, and `null` leaves the
        setting unmanaged. Applied like `extraSetFlags`.

        Tailscale persists this setting: going back to `null` keeps the
        last port active, so set `""` to turn it off.
        Opened in the firewall when `openFirewall` is set, unless 0.

        See <https://tailscale.com/docs/features/peer-relay>
      '';
    };

    extraDaemonFlags = mkOption {
      type = types.listOf types.str;
      default = [];
      example = ["--verbose=1"];
      description = ''
        Extra flags to pass to the `tailscaled` daemon, each entry one
        argument: `"--verbose=1"`, not `"--verbose 1"`. `--tun`, `--port`,
        `--socket` and `--statedir` are the module's: set them through
        `interfaceName` and `port`. A `--config` file without
        `"Locked": false` makes `set` and autoconnect's `up` fail.
      '';
    };

    cleanup = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Whether to run `tailscaled --cleanup` after tailscaled stops or
        fails to start. tailscaled removes its routes, firewall rules and
        DNS settings when it stops; this removes what a crash left behind.
        Without a TUN device there are none, and it removes nothing. On a
        switch that changes `interfaceName`, the new configuration's
        cleanup runs.
      '';
    };
  };
}
