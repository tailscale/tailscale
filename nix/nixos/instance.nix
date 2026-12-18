# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
#
# Option definitions for one Tailscale daemon, the submodule type of
#   services.tailscale       (option names follow upstream nixpkgs)
#   services.tailscales.<n>  (attrsOf submodule)
#
# Receives `self`, `lib`, and `pkgs` from the importing module
# via closure (see options.nix).
{
  self,
  lib,
  pkgs,
}: {config, ...}: let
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

        A userspace instance next to a TUN one needs a tailscaled that
        leaves host DNS, routes and firewall rules alone without a TUN
        device, as this flake's does: an older one, such as a release in
        nixpkgs, removes the TUN instance's DNS settings when it starts.
        Nothing at evaluation time can tell which a package is.
      '';
    };

    port = mkOption {
      type = types.port;
      default = 41641;
      description = ''
        UDP port for incoming WireGuard tunnel traffic.
        Set to 0 for automatic port selection.
        Nonzero ports must differ across instances.
      '';
    };

    interfaceName = mkOption {
      type = types.str;
      default = "tailscale0";
      description = ''
        Name of the TUN network interface.
        `"userspace-networking"`, the upstream nixpkgs way to skip TUN,
        runs without one.
        Only used when `networkingMode` is `"tun"`; `"userspace-networking"`
        defaults it to `"userspace"`. At most 15 characters. Instances all
        default to `tailscale0`, as only one can use TUN; tailscaled
        recognises a `tailscale*` name as Tailscale's, not a physical link.
      '';
    };

    networkingMode = mkOption {
      type = types.enum ["tun" "userspace"];
      default =
        if config.interfaceName == "userspace-networking"
        then "userspace"
        else "tun";
      defaultText = literalExpression ''if interfaceName == "userspace-networking" then "userspace" else "tun"'';
      description = ''
        Networking mode for this Tailscale instance.

        `"tun"` creates a TUN device and manages routes via the system
        routing table. This provides full functionality (exit nodes, subnet
        routers, MagicDNS, etc.) but only **one** TUN-mode instance can
        run at a time due to hardcoded routing table number (52), fwmark
        values, and iptables/nftables chain names in the Tailscale daemon.
        A switch that moves TUN from one instance to another restarts both
        at once, unordered, so the new one can start while the old one
        still removes that host state; make the move in two switches,
        the old instance going userspace first.

        `"userspace"` does not create a network interface. Multiple
        userspace instances can coexist safely. Userspace mode provides a
        SOCKS5/HTTP proxy for accessing the tailnet instead of system-level
        routing.

        See <https://tailscale.com/kb/1112/userspace-networking>
      '';
    };

    proxy = mkOption {
      type = types.nullOr (types.enum ["off" "socks" "http" "both"]);
      default = null;
      example = "socks";
      description = ''
        Run an outbound proxy for accessing the tailnet without a TUN
        interface (the usual access method in userspace networking mode,
        also works in tun mode).

        `null` or `"off"` disables it. `"socks"` runs a SOCKS5 server,
        `"http"` an outbound HTTP proxy, `"both"` runs both on the same
        `proxyListenAddress` (tailscaled routes SOCKS-looking connections
        to SOCKS and the rest to HTTP).

        Run `tailscale-proxies` on the host to list the active proxy
        addresses across all instances.

        See <https://tailscale.com/kb/1112/userspace-networking>
      '';
    };

    proxyListenAddress = mkOption {
      # A fixed port: with 0, clients and `tailscale-proxies` can't find it.
      # An IPv6 host needs brackets, or its last group reads as the port.
      type =
        types.addCheck (types.strMatching "(\\[[^]]*]|[^]:[]*):[1-9][0-9]{0,4}")
        (a: lib.toInt (lib.last (lib.splitString ":" a)) <= 65535);
      default = "localhost:1055";
      example = "127.0.0.1:1080";
      description = ''
        `[ip]:port` the proxy binds to, with a nonzero port that differs
        across instances. Both proxies share it when `proxy = "both"`.

        The proxies have no authentication: whoever can connect reaches
        this instance's tailnet as this node, and the host's own network.
        On localhost that is every local user, and also every tailnet
        peer allowed to reach a userspace instance on this host at this
        port, as userspace networking hands such connections to the
        host's loopback. Restrict that port in the tailnet policy, or run
        those instances with `--shields-up`. A non-loopback address opens
        the proxy to that network too, as far as the firewall lets it:
        `openFirewall` does not open it.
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

        When set, the `tailscaled-autoconnect` unit
        (`tailscaled-<name>-autoconnect` for an instance) runs at each tailscaled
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
        (`tailscaled-<name>-set` for an instance)
        at each tailscaled start, each time autoconnect succeeds, and on a
        switch that changes them or follows a failed run, without
        restarting tailscaled. A flag that needs the network map, such as
        `--exit-node=<name>`, fails while the node has none yet, and with it
        the whole `set`. `--relay-server-port` is `relayServerPort`'s.
        A login by hand, such as a first `tailscale up` without
        `authKeyFile`, replaces them; then run `systemctl restart
        tailscaled-set` (`tailscaled-<name>-set`).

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
        `--socket`, `--statedir`, `--socks5-server` and
        `--outbound-http-proxy-listen` are the module's: set them through
        `interfaceName`, `networkingMode`, `port` and `proxy`. `--state`
        must be given as `--state=VALUE`, and differ across instances. A
        `--config` file without `"Locked": false` makes `set` and
        autoconnect's `up` fail.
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

    services = mkOption {
      type = types.attrsOf (types.submodule {
        options = {
          endpoints = mkOption {
            type = types.attrsOf types.str;
            description = ''
              Endpoint mappings for this service.

              Keys use the format `"tcp:PORT"` or `"tcp:START-END"` for
              port ranges, whose target needs a range of the same size:
              `"tcp:8000-8002" = "tcp://localhost:9000-9002"`. Only TCP is
              supported as the transport protocol.

              Values specify the local target using a URI:
              `"http://host:port"`, `"https://host:port"`,
              `"https+insecure://host:port"`, `"tcp://host:port"`,
              or `"tls-terminated-tcp://host:port"`.
            '';
            example = {
              "tcp:443" = "https://localhost:8443";
              "tcp:5432" = "tcp://localhost:5432";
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
        `tailscale serve set-config --all` by the `tailscaled-serve-config`
        unit (`tailscaled-<name>-serve-config` for an instance), which
        runs at each tailscaled start, each time autoconnect succeeds, on a
        switch that changes them, and on any switch after it skipped or
        failed. It replaces all Services on the node, including ones set by
        hand with `tailscale serve --service`, and leaves the rest of the
        serve config alone. It skips, and logs so, a node that is logged
        out, awaiting approval or stopped, and fails if the node has no
        network map from control within a minute. A login by hand clears
        the advertised Services; then run `systemctl restart
        tailscaled-serve-config` (`tailscaled-<name>-serve-config`). A
        daemon started with `--config` refuses them, unless that file sets
        `"Locked": false`.
        Removing every service drops the unit and leaves the last applied
        Services in place; clear each with the instance's own CLI:
        `tailscale serve clear svc:<service>` for the default instance,
        `tailscale-<name> serve clear svc:<service>` for another, as the
        bare command clears the default node's.

        Names are given without the `svc:` prefix. Services must be
        defined in the Tailscale admin console, and the node must be
        tagged.

        Services set on `services.tailscale` are shared: every
        `services.tailscales` instance hosts them too, even with
        `services.tailscale` disabled, so they are advertised on each
        instance's tailnet. An instance's own service of the same name
        replaces the shared one.

        See <https://tailscale.com/docs/features/tailscale-services>
      '';
      example = literalExpression ''
        {
          prometheus = {
            endpoints."tcp:80" = "http://localhost:9090";
          };
          postgres = {
            endpoints."tcp:5432" = "tcp://localhost:5432";
          };
        }
      '';
    };

    servicesFile = mkOption {
      type = types.nullOr types.path;
      default = null;
      example = "/run/tailscale-services.json";
      description = ''
        Services configuration file in JSON, as `tailscale serve
        get-config --all` prints it, applied like `services` and instead
        of them; on a `services.tailscales` instance, instead of the shared
        `services.tailscale.services` too. A Nix path such as `./services.json`
        is copied into the world-readable Nix store; give a string for a
        file made at runtime. A switch re-applies it only when the path
        changes; after editing the file, restart the unit. Unlike
        `services`, it is not checked: set-config rejects a Service
        without the `endpoints` key, but takes one with `"endpoints": {}`,
        creates no handler for it and still advertises it, unless
        `"advertised": false`. `services.tailscale.servicesFile` is not
        shared with `services.tailscales` instances.

        See <https://tailscale.com/kb/1589/tailscale-services-configuration-file>
      '';
    };
  };
}
