# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
#
# Per-instance options for a userspace Tailscale daemon under launchd.
# Used as a submodule by services.tailscales.<name>.
{
  self,
  lib,
  pkgs,
}: let
  inherit (lib)
    literalExpression
    mkEnableOption
    mkOption
    types
    ;

  # A string, not a path literal, which would copy the file into the
  # world-readable store.
  secretPath = types.nullOr (types.pathWith {
    inStore = false;
    absolute = true;
  });
in {
  options = {
    enable = mkEnableOption "Tailscale userspace instance";

    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.tailscale;
      defaultText = literalExpression "self.packages.\${pkgs.stdenv.hostPlatform.system}.tailscale";
      description = "Tailscale package providing tailscaled and tailscale.";
    };

    port = mkOption {
      type = types.port;
      default = 0;
      description = ''
        UDP port for incoming WireGuard tunnel traffic.
        Default 0 (automatic). Each instance needs a unique port or 0.
      '';
    };

    authKeyFile = mkOption {
      type = secretPath;
      default = null;
      example = "/Users/alice/.config/tailscale/personal.key";
      description = ''
        Absolute path, outside the Nix store, to a file holding a Tailscale
        auth key or OAuth client secret, readable by the primary user. Not
        under `~/Documents`, `~/Desktop` or `~/Downloads`, which macOS
        privacy protection can keep a launchd agent from reading.

        When set, the instance's bootstrap agent
        (`com.tailscale.tailscale-<name>-bootstrap`), which runs whenever
        launchd loads it (at login, and on a switch that changes it), logs
        in with it if the node needs a login, retrying until the node is
        running. A node awaiting device approval is waited for, not
        logged in again. A node stopped with `tailscale down` stays
        stopped.

        Logging in resets every setting not in `extraUpFlags` to its
        default, including ones set by hand; `extraSetFlags` and
        `services` are re-applied right after.
      '';
    };

    authKeyParameters = mkOption {
      description = ''
        Extra parameters to append to the auth key. Only for OAuth client
        secrets (`tskey-client-`), which also need `--advertise-tags` in
        `extraUpFlags`; a plain auth key with parameters fails to log in.
        See <https://tailscale.com/kb/1215/oauth-clients#registering-new-nodes-using-oauth-credentials>
      '';
      type = types.submodule {
        options = {
          ephemeral = mkOption {
            type = types.nullOr types.bool;
            default = null;
            description = ''
              Whether to register as an ephemeral node. `null` keeps the
              OAuth default, ephemeral. The control plane can remove an
              ephemeral node while it is offline, as when the Mac sleeps;
              the bootstrap agent logs it in again only when it next runs.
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
              Base URL of the Tailscale API used to exchange the OAuth
              client secret for an auth key; defaults to
              `https://api.tailscale.com`.
            '';
          };
        };
      };
      default = {};
    };

    extraUpFlags = mkOption {
      type = types.listOf types.str;
      default = [];
      example = ["--login-server=https://hs.example.com" "--hostname=mac"];
      description = ''
        Extra flags to pass to `tailscale up`, which the bootstrap agent
        runs only to log in: only used when `authKeyFile` is set, and a
        change applies at the node's next login. To apply one now, run
        `tailscale-<name> logout`, then run the bootstrap agent again (see
        `services.tailscales`); that needs a key in `authKeyFile` that
        still works, so not a used single-use one. `--reset` and `--auth-key`
        belong to the module. Every `tailscale` call the bootstrap agent
        makes is stopped after a minute, so a longer `--timeout` has no
        effect.
      '';
    };

    extraSetFlags = mkOption {
      type = types.listOf types.str;
      default = [];
      example = ["--accept-routes"];
      description = ''
        Extra flags to pass to `tailscale set` by the bootstrap agent. A
        failure is logged and not retried until the agent next runs.
      '';
    };

    extraDaemonFlags = mkOption {
      type = types.listOf types.str;
      default = [];
      example = ["--verbose=1"];
      description = ''
        Extra flags to pass to `tailscaled`, one argument per entry.
        `--tun`, `--socket`, `--statedir`, `--state` (except
        `--state=mem:`) and `--port` belong to the module. With
        `--state=mem:`, a restart of the daemon alone (a crash, or a
        switch that changes only its agent) loses the login until the
        bootstrap agent next runs. A `--config` file without
        `"Locked": false` makes the bootstrap agent's `up`, `set` and
        `serve set-config` fail.
      '';
    };

    environmentFile = mkOption {
      type = secretPath;
      default = null;
      example = "/Users/alice/.config/tailscale/personal.env";
      description = ''
        Absolute path, outside the Nix store, to a shell file of
        `KEY=value` lines exported to `tailscaled`, for `TS_*` environment
        variables that should stay out of the store.
      '';
    };

    services = mkOption {
      type = types.attrsOf (types.submodule {
        options = {
          endpoints = mkOption {
            type = types.attrsOf types.str;
            description = ''
              Endpoint mappings for this Tailscale Service; at least one.

              Keys use `"tcp:PORT"` or `"tcp:START-END"`. Values use
              `"http://host:port"`, `"https://host:port"`,
              `"https+insecure://host:port"`, `"tcp://host:port"`, or
              `"tls-terminated-tcp://host:port"`. A range maps to one of
              the same size: `"tcp:8000-8002"` to
              `"tcp://localhost:9000-9002"`.
            '';
            example = {
              "tcp:443" = "https://localhost:8443";
            };
          };

          advertised = mkOption {
            type = types.bool;
            default = true;
            description = ''
              Whether to advertise the service. `false` drains it: the
              endpoints stay configured but take no new connections.
            '';
          };
        };
      });
      default = {};
      description = ''
        Tailscale Services this node hosts, applied with
        `tailscale serve set-config --all` by the instance's bootstrap
        agent each time it runs, after any login. It replaces all Services
        on the node, including ones set by hand with
        `tailscale serve --service`. It skips, and logs so, a node that is
        logged out or stopped. A login by hand clears the advertised
        Services until the agent next runs. A failure is logged and not
        retried until the agent next runs. Removing every service leaves
        the last applied ones in place; clear each with
        `tailscale-<name> serve clear svc:<service>`.

        Names are DNS labels, given without the `svc:` prefix. Services
        must be defined in the Tailscale admin console, and the node must
        be tagged.

        See <https://tailscale.com/docs/features/tailscale-services>.
      '';
      example = literalExpression ''
        {
          prometheus.endpoints."tcp:80" = "http://localhost:9090";
        }
      '';
    };
  };
}
