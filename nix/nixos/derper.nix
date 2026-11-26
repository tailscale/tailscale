# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
#
# services.tailscale.derper, ported from nixpkgs' tailscale-derper.nix.
# services.tailscale is a submodule option here, so the derper options are
# declared inside it rather than beside it as upstream does.
self: {
  config,
  lib,
  pkgs,
  utils,
  ...
}: let
  inherit (lib) any attrNames attrValues concatMap elem filter literalExpression mkEnableOption mkIf mkOption optionals types;

  cfg = config.services.tailscale.derper;
  nginx = config.services.nginx;
  vhost = nginx.virtualHosts.${cfg.domain};
in {
  options.services.tailscale = mkOption {
    type = types.submodule {
      options.derper = {
        enable = mkEnableOption "Tailscale Derper. See upstream doc <https://tailscale.com/kb/1118/custom-derp-servers> how to configure it on clients";

        domain = mkOption {
          type = types.str;
          description = "Domain name under which the derper server is reachable.";
        };

        configureNginx = mkOption {
          type = types.bool;
          default = true;
          description = ''
            Whether nginx serves `domain` and proxies to derper. nginx
            terminates TLS, so it needs a certificate: set
            `enableACME`, `useACMEHost` or `sslCertificate` and
            `sslCertificateKey` on `services.nginx.virtualHosts.<domain>`.
            derper then sees every client as coming from 127.0.0.1. The
            vhost is nginx's default server, as clients check for captive
            portals at `http://<server IP>/generate_204`, and listens on
            nginx's default ports, `services.nginx.defaultHTTPListenPort` and
            `defaultSSLListenPort`; that check always comes to port 80, so
            with another HTTP port, forward port 80 to it, as ACME's HTTP-01
            challenge needs too. No other virtualHost can be `default`, even
            one on other addresses.

            Without nginx, derper serves plain HTTP on `port`, and whatever
            fronts it must provide TLS. A proxy on this host must also add
            X-Forwarded-For: derper serves /debug/ to loopback callers whose
            requests lack it.
          '';
        };

        openFirewall = mkOption {
          type = types.bool;
          default = true;
          description = ''
            Whether to open UDP `stunPort` in the firewall. The TCP ports
            clients reach derper on are not opened, nor is derper's own
            `port`: with `configureNginx`, opening nginx's ports (e.g.
            `networking.firewall.allowedTCPPorts = [80 443]`) opens them for
            every virtualHost.
          '';
        };

        package = mkOption {
          type = types.package;
          default = self.packages.${pkgs.stdenv.hostPlatform.system}.derper;
          defaultText = literalExpression "self.packages.\${pkgs.stdenv.hostPlatform.system}.derper";
          description = "The derper package to use.";
        };

        stunPort = mkOption {
          type = types.port;
          default = 3478;
          description = ''
            STUN port to listen on. At least 1024: derper runs without
            privileges, and would run without STUN.
            See online docs <https://tailscale.com/kb/1118/custom-derp-servers#prerequisites> on how to configure a different external port.
          '';
        };

        port = mkOption {
          type = types.port;
          default = 8010;
          description = ''
            The port the derper process will listen on. This is not the port
            tailscale will connect to. At least 1024: derper runs without
            privileges.
          '';
        };

        verifyClients = mkOption {
          type = types.bool;
          default = false;
          description = ''
            Whether to admit only clients that are peers of the local
            tailscaled at /run/tailscale/tailscaled.sock, which
            `services.tailscale` or `services.tailscales.default` runs.
          '';
        };
      };
    };
  };

  config = mkIf cfg.enable {
    assertions = let
      # The certificate options have no default; reading one unset throws.
      isSet = o: (builtins.tryEval o).success;
      # derper ignores a STUN port it can't bind.
      tailscalePorts = concatMap (c:
        optionals c.enable (filter (p: builtins.isInt p && p != 0) [c.port c.relayServerPort]))
      ([config.services.tailscale] ++ attrValues config.services.tailscales);
    in [
      {
        assertion =
          cfg.configureNginx
          -> vhost.enableACME || vhost.useACMEHost != null || (isSet vhost.sslCertificate && isSet vhost.sslCertificateKey);
        message = ''
          services.tailscale.derper.configureNginx needs a TLS certificate for
          ${cfg.domain}: set enableACME, useACMEHost or sslCertificate and
          sslCertificateKey on services.nginx.virtualHosts."${cfg.domain}".
        '';
      }
      {
        # Captive portal checks come to the default server on the default
        # HTTP port.
        assertion = cfg.configureNginx -> vhost.listen == [] && nginx.defaultListen == [];
        message = ''
          services.tailscale.derper.configureNginx serves ${cfg.domain} on
          nginx's default ports: set no `listen` on its virtualHost, nor
          services.nginx.defaultListen.
        '';
      }
      {
        assertion = cfg.configureNginx -> !any (n: n != cfg.domain && nginx.virtualHosts.${n}.default) (attrNames nginx.virtualHosts);
        message = ''
          services.tailscale.derper.configureNginx makes ${cfg.domain} nginx's
          default server, which answers clients' captive portal checks by IP;
          no other virtualHost can be `default`.
        '';
      }
      {
        assertion = cfg.configureNginx -> !elem cfg.port [nginx.defaultHTTPListenPort nginx.defaultSSLListenPort];
        message = ''
          services.tailscale.derper.port ${toString cfg.port} is also one of
          nginx's default ports, which its virtualHost listens on.
        '';
      }
      {
        # The sandbox leaves derper no capabilities. Not the sysctl that
        # lowers the bound: a switch can apply it after derper starts.
        # Also rules out 0, a random port, and 443, where derper serves
        # TLS of its own.
        assertion = cfg.port >= 1024 && cfg.stunPort >= 1024;
        message = ''
          services.tailscale.derper.port and stunPort can't be below 1024:
          derper runs without privileges to bind them.
        '';
      }
      {
        assertion = !elem cfg.stunPort tailscalePorts;
        message = ''
          services.tailscale.derper.stunPort ${toString cfg.stunPort} is also a
          Tailscale instance's `port` or `relayServerPort`.
        '';
      }
      {
        assertion = cfg.verifyClients -> config.services.tailscale.enable || (config.services.tailscales.default.enable or false);
        message = ''
          services.tailscale.derper.verifyClients needs the tailscaled that
          services.tailscale or services.tailscales.default runs.
        '';
      }
    ];

    networking.firewall.allowedUDPPorts = mkIf cfg.openFirewall [cfg.stunPort];

    services.nginx = mkIf cfg.configureNginx {
      enable = true;
      virtualHosts."${cfg.domain}" = {
        # Not forceSSL: clients' captive portal check fetches
        # http://<node IP>/generate_204 and wants derper's answer, which
        # takes the default server.
        addSSL = true;
        default = true;
        locations."/" = {
          proxyPass = "http://127.0.0.1:${toString cfg.port}";
          proxyWebsockets = true;
          # Adds X-Forwarded-For. derper serves /debug/ to loopback callers
          # unless that header marks the request as proxied.
          recommendedProxySettings = true;
          extraConfig = ''
            proxy_buffering off;
            proxy_read_timeout 3600s;
          '';
        };
      };
    };

    systemd.services.tailscale-derper = {
      serviceConfig = {
        ExecStart = utils.escapeSystemdExecArgs ([
            "${cfg.package}/bin/derper"
            "-a=:${toString cfg.port}"
            "-c=/var/lib/derper/derper.key"
            "-hostname=${cfg.domain}"
            "-stun-port=${toString cfg.stunPort}"
          ]
          ++ lib.optional cfg.verifyClients "-verify-clients");
        DynamicUser = true;
        Restart = "always";
        RestartSec = "5sec"; # don't crash loop immediately
        StateDirectory = "derper";
        Type = "simple";

        CapabilityBoundingSet = [""];
        DeviceAllow = null;
        LockPersonality = true;
        NoNewPrivileges = true;
        MemoryDenyWriteExecute = true;
        PrivateDevices = true;
        PrivateUsers = true;
        ProcSubset = "pid";
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectProc = "invisible";
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = ["@system-service"];
      };
      wantedBy = ["multi-user.target"];
    };
  };
}
