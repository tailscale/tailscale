# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
#
# Eval-only test for the Tailscale NixOS module. Evaluates NixOS systems
# with the override module and checks the generated config and which
# assertions fire. Checks throw at eval time, so `nix flake check
# --no-build` enforces them.
{
  self,
  pkgs,
  lib,
}: let
  inherit (lib)
    any
    elem
    filter
    hasInfix
    hasSuffix
    ;

  base = {
    boot.loader.grub.enable = false;
    fileSystems."/" = {
      device = "/dev/null";
      fsType = "ext4";
    };
    system.stateVersion = lib.trivial.release;
  };

  evalSystem = module:
    # Path concatenation, not interpolation: "${pkgs.path}" re-copies nixpkgs
    # into the store, which flake check cannot realise on a fresh store.
    import (pkgs.path + "/nixos/lib/eval-config.nix") {
      inherit pkgs;
      system = null;
      modules = [self.nixosModules.override base module];
    };
  eval = module: (evalSystem module).config;

  failing = c: map (a: a.message) (filter (a: !a.assertion) c.assertions);
  fires = c: needle: any (hasInfix needle) (failing c);
  clean = c: failing c == [];

  units = c: c.systemd.services;
  has = c: u: (units c) ? ${u};
  unit = c: u: (units c).${u};
  exec = c: u: (unit c u).serviceConfig.ExecStart;
  env = c: u: (unit c u).serviceConfig.Environment;
  script = c: u: (unit c u).script;
  udp = c: lib.sort lib.lessThan c.networking.firewall.allowedUDPPorts;
  tcp = c: lib.sort lib.lessThan c.networking.firewall.allowedTCPPorts;
  pkgNames = c: map (p: p.pname or p.name) c.environment.systemPackages;
  sysctl = c: k: c.boot.kernel.sysctl.${k} or false;

  # Whether unit U applies FILE; generated files are compared by store
  # path, so no build is needed.
  applies = c: u: file: let
    plain = builtins.unsafeDiscardStringContext;
  in
    hasInfix (plain "serve set-config --all ${lib.escapeShellArg file}") (plain (script c u));
  serveFile = name: services:
    toString (pkgs.writeText "tailscale-services-${name}.json"
      (builtins.toJSON {
        version = "0.0.1";
        inherit services;
      }));

  check = cond: msg:
    if cond
    then null
    else throw "nixos eval-test: ${msg}";

  prom = {endpoints."tcp:443" = "http://localhost:9090";};
  promJson = {
    "svc:prometheus" = {
      endpoints."tcp:443" = "http://localhost:9090";
      advertised = true;
    };
  };

  # ── Configurations ──

  singular = eval {
    networking.networkmanager.enable = true;
    services.tailscale = {
      enable = true;
      openFirewall = true;
      permitCertUid = "caddy";
      disableTaildrop = true;
      disableUpstreamLogging = true;
      # One argv word, kept literal for systemd.
      extraDaemonFlags = ["--state=/srv/a b%"];
    };
  };

  plural = eval {
    services.tailscales = {
      a = {
        enable = true;
        openFirewall = true;
        proxy = "socks";
        proxyListenAddress = "localhost:1080";
        cleanup = false;
      };
      b = {
        enable = true;
        openFirewall = true;
        port = 41700;
        proxy = "both";
        proxyListenAddress = "localhost:1081";
      };
      off.enable = false;
    };
  };

  autoconnect = eval {
    services.tailscale = {
      enable = true;
      openFirewall = true;
      authKeyFile = "/run/keys/ts";
      authKeyParameters = {
        ephemeral = true;
        preauthorized = false;
        baseURL = "https://api.example/$(id)";
      };
      extraUpFlags = ["--ssh"];
      extraSetFlags = ["--accept-routes"];
      relayServerPort = 40000;
    };
  };

  relayOff = eval {
    services.tailscale = {
      enable = true;
      openFirewall = true;
      relayServerPort = "";
    };
  };

  autoconnectNoSet = eval {
    services.tailscale = {
      enable = true;
      authKeyFile = "/run/keys/ts";
    };
  };

  # As the module passes them, which the CLI refuses twice; --resetx is
  # another flag.
  ownedCliFlags = eval {
    services.tailscale = {
      enable = true;
      authKeyFile = "/run/keys/ts";
      extraUpFlags = ["--reset" "-auth-key" "tskey-x" "--authkey=tskey-y" "--resetx"];
      extraSetFlags = ["--relay-server-port=1" "--accept-routes"];
    };
  };

  userTimeout = eval {
    services.tailscale = {
      enable = true;
      authKeyFile = "/run/keys/ts";
      extraUpFlags = ["--timeout" "5s"];
    };
  };

  # Its key comes on stdin, so the builder below can run its script.
  scripted = eval {
    services.tailscale = {
      enable = true;
      authKeyFile = "/dev/stdin";
      extraUpFlags = ["--ssh"];
      extraSetFlags = ["--accept-routes"];
    };
  };

  # Stands in for tailscale, systemctl and systemd-notify: logs each call
  # and answers `status` with the next line of $STATES, the last repeating:
  # a backend state, then the current tailnet if any; FAIL fails the call,
  # HANG answers it only after the harness's timeout.
  fakeCli = pkgs.writeShellScript "fake-cli" ''
    echo "''${0##*/} $*" >> "$CALLS"
    case "''${0##*/} $*" in
      "tailscale "*" status "*)
        read -r state tailnet < "$STATES"
        if [[ $(wc -l < "$STATES") -gt 1 ]]; then sed -i 1d "$STATES"; fi
        [[ $state != FAIL ]] || exit 1
        [[ $state != HANG ]] || sleep 60
        printf '{"BackendState":"%s","CurrentTailnet":%s}\n' "$state" "''${tailnet:-null}"
        ;;
      "tailscale "*" up "*) exit "$UP_RC" ;;
    esac
  '';

  noLogs = eval {
    services.tailscale = {
      enable = true;
      extraDaemonFlags = ["--no-logs-no-support" "--verbose=1"];
    };
  };

  relayRandom = eval {
    services.tailscale = {
      enable = true;
      openFirewall = true;
      relayServerPort = 0;
    };
  };

  # A path literal, or a string made from one, would copy the key into the
  # store.
  keyRejected = key:
    !(builtins.tryEval (eval {services.tailscale.authKeyFile = key;}).services.tailscale.authKeyFile).success;

  routing = eval {
    services.tailscale = {
      enable = true;
      useRoutingFeatures = "both";
    };
  };

  autoconnectPlural = eval {
    services.tailscales.x = {
      enable = true;
      openFirewall = true;
      authKeyFile = "/run/keys/x";
      relayServerPort = "";
    };
  };

  twoTun = eval {
    services.tailscale.enable = true;
    services.tailscales.x = {
      enable = true;
      networkingMode = "tun";
    };
  };

  # Upstream's way to skip TUN; netstack routes without kernel settings.
  upstreamUserspace = eval {
    services.tailscale = {
      enable = true;
      interfaceName = "userspace-networking";
      useRoutingFeatures = "both";
    };
  };

  # ...and it must not count as TUN next to a TUN instance.
  upstreamUserspaceTun = eval {
    services.tailscale = {
      enable = true;
      interfaceName = "userspace-networking";
    };
    services.tailscales.x = {
      enable = true;
      networkingMode = "tun";
      useRoutingFeatures = "server";
    };
  };

  pluralDefault = eval {services.tailscales.default.enable = true;};

  # TUN asked for, the legacy name for none given.
  tunUserspace = eval {
    services.tailscales.x = {
      enable = true;
      networkingMode = "tun";
      interfaceName = "userspace-networking";
    };
  };

  defaultClash = eval {
    services.tailscale.enable = true;
    services.tailscales.default.enable = true;
  };

  # A wildcard takes the port on localhost too.
  proxyClash = eval {
    services.tailscales = {
      a = {
        enable = true;
        proxy = "socks";
        proxyListenAddress = "localhost:1055";
      };
      b = {
        enable = true;
        proxy = "http";
        proxyListenAddress = "0.0.0.0:1055";
      };
    };
  };

  # Distinct ports, disabled instances and proxy = "off" never clash.
  proxyNoClash = eval {
    services.tailscales = {
      a = {
        enable = true;
        proxy = "socks";
        proxyListenAddress = "127.0.0.1:1080";
      };
      b = {
        enable = true;
        proxy = "socks";
        proxyListenAddress = "[::1]:1081";
      };
      c = {
        enable = true;
        proxy = "off";
      };
      d = {
        enable = true;
        proxy = "socks";
      };
      e = {
        enable = false;
        proxy = "socks";
      };
    };
  };

  # No port 0, which nothing could find, and no missing port.
  proxyAddrRejected = addr:
    !(builtins.tryEval
      (eval {services.tailscales.x.proxyListenAddress = addr;}).services.tailscales.x.proxyListenAddress).success;

  # Hyphens would let `work-set` be work's set unit; the rest are taken.
  badNames = eval {
    services.tailscales = {
      work.enable = true;
      work-set.enable = true;
      set.enable = true;
      autoconnect.enable = true;
      proxies.enable = true;
      my_net2.enable = true;
    };
  };

  ownedFlags = eval {
    services.tailscale = {
      enable = true;
      interfaceName = "userspace-networking";
      extraDaemonFlags = ["--tun=tailscale0"];
    };
    services.tailscales.x = {
      enable = true;
      extraDaemonFlags = ["-socket" "/run/s" "--statedir=/tmp" "--port=1" "--socks5-server=:1" "--outbound-http-proxy-listen=:2" "--state" "/x" "--verbose=1"];
    };
  };

  # The singular's default state file, given empty, is taken by y; mem: is
  # per daemon.
  stateShared = eval {
    services.tailscale = {
      enable = true;
      extraDaemonFlags = ["--state="];
    };
    services.tailscales = {
      x = {
        enable = true;
        extraDaemonFlags = ["--state=/srv/s"];
      };
      y = {
        enable = true;
        extraDaemonFlags = ["--state=/var/lib/tailscale/tailscaled.state"];
      };
      z = {
        enable = true;
        extraDaemonFlags = ["--state=/tmp/z" "--state=/srv/s"];
      };
      m1 = {
        enable = true;
        extraDaemonFlags = ["--state=mem:"];
      };
      m2 = {
        enable = true;
        extraDaemonFlags = ["--state=mem:"];
      };
    };
  };

  # /run/tailscale-<name>/tailscaled.sock: 107 bytes at 76 characters.
  longSocket = eval {
    services.tailscales = {
      ${lib.strings.replicate 77 "s"}.enable = true;
      ${lib.strings.replicate 76 "s"}.enable = true;
    };
  };

  longIface = eval {
    services.tailscales.averylongname = {
      enable = true;
      networkingMode = "tun";
      interfaceName = "averylongname123";
    };
  };

  udpClash = eval {
    services.tailscale.enable = true;
    services.tailscales = {
      x = {
        enable = true;
        port = 41641;
        relayServerPort = 40000;
      };
      y = {
        enable = true;
        port = 40000;
      };
    };
  };

  networkd = eval {
    networking.useNetworkd = true;
    services.tailscale.enable = true;
  };

  networkdPlural = eval {
    networking.useNetworkd = true;
    services.tailscales = {
      t = {
        enable = true;
        networkingMode = "tun";
        interfaceName = "ts-t";
      };
      u.enable = true;
    };
  };

  # Disabled singular still feeds shared services to plural instances.
  sharedOnly = eval {
    services.tailscale.services.prometheus = prom;
    services.tailscales = {
      net1.enable = true;
      net2.enable = true;
    };
  };

  sharedPlusOwn = eval {
    services.tailscale.services.prometheus = prom;
    services.tailscales.net1 = {
      enable = true;
      services.postgres = {
        endpoints."tcp:5432" = "tcp://localhost:5432";
        advertised = false;
      };
    };
  };

  # Per-instance replaces the shared service of the same name wholesale.
  serveOverride = eval {
    services.tailscale.services.prometheus = prom;
    services.tailscales.net1 = {
      enable = true;
      services.prometheus.endpoints."tcp:8443" = "https://localhost:9191";
    };
  };

  # A plural instance named "default" takes the singular's names; it must
  # still get the shared services.
  sharedDefault = eval {
    services.tailscale.services.prometheus = prom;
    services.tailscales.default.enable = true;
  };

  fromFile = eval {
    services.tailscale.services.prometheus = prom;
    services.tailscales.net1 = {
      enable = true;
      authKeyFile = "/run/keys/ts";
      servicesFile = "/run/my services.json";
    };
  };

  # The singular's file stays its own; net1 applies its own services.
  fileNotShared = eval {
    services.tailscale.servicesFile = "/run/default.json";
    services.tailscales.net1 = {
      enable = true;
      services.prometheus = prom;
    };
  };

  # A svc: prefix would be doubled; no endpoints, advertised with no
  # handler. Checked on a disabled instance too: the singular's are shared.
  badServices = eval {
    services.tailscale.services = {
      "svc:x" = prom;
      "-x" = prom;
      ok-1 = prom;
    };
    services.tailscales.net1.services.empty.endpoints = {};
  };

  derperWith = derper:
    eval {
      services.tailscale.derper =
        {
          enable = true;
          domain = "derp.example";
        }
        // derper;
    };
  derper = eval {
    services.tailscale = {
      enable = true;
      derper = {
        enable = true;
        domain = "derp.example";
        verifyClients = true;
      };
    };
    services.nginx.virtualHosts."derp.example" = {
      sslCertificate = "/run/certs/derp.pem";
      sslCertificateKey = "/run/certs/derp.key";
    };
  };
  derperNoCert = derperWith {};
  derperACME = eval {
    services.tailscale.derper = {
      enable = true;
      domain = "derp.example";
    };
    services.nginx.virtualHosts."derp.example".enableACME = true;
  };
  derperBare = derperWith {configureNginx = false;};
  derperNoDaemon = derperWith {
    configureNginx = false;
    verifyClients = true;
  };
  derperPlural = eval {
    services.tailscales.default.enable = true;
    services.tailscale.derper = {
      enable = true;
      domain = "derp.example";
      configureNginx = false;
      verifyClients = true;
    };
  };

  noDerper = eval {services.tailscale.derper.domain = "derp.example";};

  derperCert = {
    sslCertificate = "/run/certs/derp.pem";
    sslCertificateKey = "/run/certs/derp.key";
  };
  derperNginx = derper: vhosts:
    eval {
      services.tailscale.derper =
        {
          enable = true;
          domain = "derp.example";
        }
        // derper;
      services.nginx.virtualHosts = {"derp.example" = derperCert;} // vhosts;
    };
  derperHalfCert = derperNginx {} {"derp.example".sslCertificate = "/run/certs/derp.pem";};
  derperListen = derperNginx {} {
    "derp.example" =
      derperCert
      // {
        listen = [
          {
            addr = "0.0.0.0";
            port = 8443;
            ssl = true;
          }
        ];
      };
  };
  derperOtherDefault = derperNginx {} {other.default = true;};
  derperOtherVhost = derperNginx {} {other.locations."/".return = "404";};
  derperPort = port: derperNginx {inherit port;} {};
  derperSslPort = eval {
    services.tailscale.derper = {
      enable = true;
      domain = "derp.example";
    };
    services.nginx = {
      defaultSSLListenPort = 8010;
      virtualHosts."derp.example" = derperCert;
    };
  };
  derperHttpPort = eval {
    services.tailscale.derper = {
      enable = true;
      domain = "derp.example";
    };
    services.nginx = {
      defaultHTTPListenPort = 8010;
      virtualHosts."derp.example" = derperCert;
    };
  };
  # A lowered sysctl doesn't lower the bound.
  derperLowPorts = eval {
    boot.kernel.sysctl."net.ipv4.ip_unprivileged_port_start" = 80;
    services.tailscale.derper = {
      enable = true;
      domain = "derp.example";
      configureNginx = false;
      port = 80;
      stunPort = 443;
    };
  };
  # WireGuard on 3478 would leave derper without STUN.
  derperStunClash = eval {
    services.tailscale = {
      enable = true;
      port = 3478;
      derper = {
        enable = true;
        domain = "derp.example";
        configureNginx = false;
      };
    };
  };
  derperStunPlural = eval {
    services.tailscales.x = {
      enable = true;
      relayServerPort = 3478;
    };
    services.tailscale.derper = {
      enable = true;
      domain = "derp.example";
      configureNginx = false;
    };
  };
  derperPkg = self.packages.${pkgs.stdenv.hostPlatform.system}.derper;
  tailscalePkg = self.packages.${pkgs.stdenv.hostPlatform.system}.tailscale;

  checks = [
    # ── Singular instance ──
    (check (exec singular "tailscaled"
      == ''"${singular.services.tailscale.package}/bin/tailscaled" "--port=41641" "--tun=tailscale0" "--statedir=/var/lib/tailscale" "--socket=/run/tailscale/tailscaled.sock" "--state=/srv/a b%%"'')
    "singular: ExecStart")
    (check (env singular "tailscaled"
      == ["TS_PERMIT_CERT_UID=caddy" "TS_DISABLE_TAILDROP=true" "TS_NO_LOGS_NO_SUPPORT=true"])
    "singular: Environment")
    (check ((unit singular "tailscaled").serviceConfig.ExecStopPost
      == ''"${singular.services.tailscale.package}/bin/tailscaled" "--cleanup" "--tun=tailscale0"'')
    "singular: cleanup on stop, of its tunnel alone")
    (check ((unit noLogs "tailscaled").serviceConfig.ExecStopPost
      == ''"${noLogs.services.tailscale.package}/bin/tailscaled" "--cleanup" "--tun=tailscale0" "--no-logs-no-support"'')
    "cleanup: keeps the log opt-out of extraDaemonFlags")
    (check ((unit singular "tailscaled").serviceConfig.Type == "notify") "singular: Type=notify")
    (check (!(unit singular "tailscaled").stopIfChanged) "singular: restart in one step on switch")
    (check ((unit singular "tailscaled").wantedBy == ["multi-user.target"]) "singular: wantedBy")
    (check (elem "network-online.target" (unit singular "tailscaled").wants) "singular: wants network-online")
    (check (elem "network-online.target" (unit singular "tailscaled").after) "singular: after network-online")
    (check (elem "NetworkManager-wait-online.service" (unit singular "tailscaled").after)
      "singular: after NetworkManager-wait-online with NetworkManager")
    (check (!(has singular "tailscaled-autoconnect")) "singular: no autoconnect without authKeyFile")
    (check (!(has singular "tailscaled-set")) "singular: no set unit without set flags")
    (check (!(has singular "tailscaled-serve-config")) "singular: no serve-config without services")
    (check (udp singular == [41641]) "singular: openFirewall opens the port")
    (check (elem "tailscale0" singular.networking.dhcpcd.denyInterfaces) "singular: dhcpcd ignores tailscale0")
    (check (!(elem "tailscale-proxies" (pkgNames singular))) "singular: no proxy lister without proxies")
    (check (!(sysctl singular "net.ipv4.conf.all.forwarding")) "singular: no forwarding by default")

    # ── Plural instances ──
    (check (clean plural) "plural: assertions must hold")
    (check (!(has plural "tailscaled")) "plural: singular disabled")
    (check (!(has plural "tailscaled-off")) "plural: disabled instance has no unit")
    (check (exec plural "tailscaled-a"
      == ''"${plural.services.tailscales.a.package}/bin/tailscaled" "--port=0" "--tun=userspace-networking" "--statedir=/var/lib/tailscale-a" "--socket=/run/tailscale-a/tailscaled.sock" "--socks5-server=localhost:1080"'')
    "plural: a ExecStart (userspace, port 0, socks)")
    (check (hasInfix ''"--socks5-server=localhost:1081" "--outbound-http-proxy-listen=localhost:1081"'' (exec plural "tailscaled-b"))
      "plural: b runs both proxies on one address")
    (check (hasInfix "--port=41700" (exec plural "tailscaled-b")) "plural: b port")
    (check (!((unit plural "tailscaled-a").serviceConfig ? ExecStopPost)) "plural: cleanup = false drops ExecStopPost")
    (check ((unit plural "tailscaled-a").serviceConfig.RuntimeDirectory == "tailscale-a") "plural: runtime dir")
    (check ((unit plural "tailscaled-a").serviceConfig.StateDirectory == "tailscale-a") "plural: state dir")
    (check (udp plural == [41700]) "plural: port 0 is not opened")
    (check (plural.networking.dhcpcd.denyInterfaces == []) "plural: userspace instances leave dhcpcd alone")
    (check (elem "tailscale-a" (pkgNames plural) && elem "tailscale-b" (pkgNames plural)) "plural: CLI wrappers")
    (check (!(elem "tailscale-off" (pkgNames plural))) "plural: no wrapper for disabled instance")
    (check (!(elem "tailscale" (pkgNames plural)) && elem "tailscale" (pkgNames singular) && elem "tailscale" (pkgNames pluralDefault))
      "plural: the bare CLI only from the default instance")
    (check (elem "tailscale-proxies" (pkgNames plural)) "plural: proxy lister installed")
    (check (plural.services.tailscales.a.interfaceName == "tailscale0") "plural: interface name default, the one tailscaled recognises")
    (check (hasInfix ''"--cleanup" "--tun=userspace-networking"'' (unit plural "tailscaled-b").serviceConfig.ExecStopPost)
      "plural: cleanup of its own tunnel selection")

    # ── Autoconnect and set ──
    (check ((unit autoconnect "tailscaled-autoconnect").serviceConfig.Type == "notify") "autoconnect: Type=notify")
    (check ((unit autoconnect "tailscaled-autoconnect").serviceConfig.Restart == "on-failure") "autoconnect: retries")
    (check ((unit autoconnect "tailscaled-autoconnect").wantedBy == ["tailscaled.service"])
      "autoconnect: wanted by tailscaled, not multi-user (offline boots)")
    (check (elem "tailscaled.service" (unit autoconnect "tailscaled-autoconnect").after) "autoconnect: after tailscaled")
    (check ((unit autoconnect "tailscaled-autoconnect").partOf == ["tailscaled.service"])
      "autoconnect: stopping tailscaled ends its retries")
    (check ((unit autoconnect "tailscaled-autoconnect").serviceConfig.RuntimeDirectoryMode == "0700")
      "autoconnect: key directory private")
    (check (hasInfix "key=$(</run/keys/ts)" (script autoconnect "tailscaled-autoconnect")
      && hasInfix ''key=''${key//[[:space:]]/}
        if [[ -z "$key" ]]; then'' (script autoconnect "tailscaled-autoconnect"))
      "autoconnect: reads the key file, trimmed, refuses an empty one")
    (check (hasInfix ''systemctl restart --no-block tailscaled-set.service
        systemd-notify --ready'' (script autoconnect "tailscaled-autoconnect"))
      "autoconnect: re-applies set flags when it succeeds")
    (check (!(hasInfix "systemctl" (script autoconnectNoSet "tailscaled-autoconnect")))
      "autoconnect: no restart without a set unit")
    (check (hasInfix ''"$key" '?baseURL=https%3A%2F%2Fapi.example%2F%24%28id%29&ephemeral=true&preauthorized=false' > "$RUNTIME_DIRECTORY/auth-key"''
      (script autoconnect "tailscaled-autoconnect"))
    "autoconnect: key and URL-escaped parameters into a private file")
    (check (hasInfix ''up --reset --auth-key="file:$RUNTIME_DIRECTORY/auth-key" '--timeout=60s' --ssh'' (script autoconnect "tailscaled-autoconnect"))
      "autoconnect: key off argv, bounded, up flags")
    (check (hasInfix ''up --reset --auth-key="file:$RUNTIME_DIRECTORY/auth-key" --timeout 5s \'' (script userTimeout "tailscaled-autoconnect")
      && !(hasInfix "--timeout=" (script userTimeout "tailscaled-autoconnect")))
      "autoconnect: a --timeout of the user's replaces the module's")
    (check ((unit autoconnect "tailscaled-autoconnect").serviceConfig.TimeoutStartSec == "90s")
      "autoconnect: start timeout above up's")
    (check (((unit autoconnect "tailscaled-set").serviceConfig.TimeoutStartSec or null) == "1min")
      "set: bounded, so a hung set can't block a switch")
    (check (keyRejected ./eval.nix) "autoconnect: authKeyFile rejects path literals")
    (check (keyRejected "${./eval.nix}") "autoconnect: authKeyFile rejects store paths")
    (check (!(keyRejected "/run/keys/ts")) "autoconnect: authKeyFile takes a path outside the store")
    (check (hasInfix "tailscale --socket=/run/tailscale/tailscaled.sock status" (script autoconnect "tailscaled-autoconnect"))
      "autoconnect: singular socket")
    (check (hasInfix "key=$(</run/keys/x)" (script autoconnectPlural "tailscaled-x-autoconnect")
      && hasInfix ''printf '%s%s' "$key" ''' > "$RUNTIME_DIRECTORY/auth-key"'' (script autoconnectPlural "tailscaled-x-autoconnect"))
      "autoconnect: plural key file, no parameters")
    (check (hasInfix ''--socket=/run/tailscale-x/tailscaled.sock up --reset --auth-key="file:$RUNTIME_DIRECTORY/auth-key"'' (script autoconnectPlural "tailscaled-x-autoconnect"))
      "autoconnect: plural socket")
    (check (hasInfix "set --accept-routes '--relay-server-port=40000'" (script autoconnect "tailscaled-set"))
      "set: extraSetFlags then relayServerPort")
    (check (hasInfix "set '--relay-server-port='" (script relayOff "tailscaled-set"))
      "set: relayServerPort \"\" disables")
    (check (hasInfix "--socket=/run/tailscale-x/tailscaled.sock set '--relay-server-port='" (script autoconnectPlural "tailscaled-x-set"))
      "set: plural socket")
    (check (elem "tailscaled.service" (unit autoconnect "tailscaled-set").wantedBy) "set: wanted by tailscaled")
    (check (elem "multi-user.target" (unit autoconnect "tailscaled-set").wantedBy
      && !((unit autoconnect "tailscaled-set").unitConfig.DefaultDependencies or true)
      && !(elem "multi-user.target" (unit autoconnect "tailscaled-set").after))
    "set: started by the switch that adds it; neither it nor the target ordered after the other")
    (check (elem "tailscaled-autoconnect.service" (unit autoconnect "tailscaled-set").after) "set: after autoconnect")
    (check ((unit autoconnect "tailscaled-set").partOf == ["tailscaled.service"] && (unit autoconnect "tailscaled-set").wantedBy == ["tailscaled.service" "multi-user.target"])
      "set: autoconnect's retries leave it alone")
    (check (udp autoconnect == [40000 41641]) "firewall: relay port opened")
    (check (udp relayOff == [41641]) "firewall: relayServerPort \"\" skipped")
    (check (udp relayRandom == [41641]) "firewall: relayServerPort 0 skipped")
    (check (udp autoconnectPlural == []) "firewall: plural relayServerPort \"\" and port 0 skipped")

    # ── Routing and userspace-networking ──
    (check (sysctl routing "net.ipv4.conf.all.forwarding") "routing: server enables forwarding")
    (check (sysctl routing "net.ipv6.conf.all.forwarding") "routing: server enables v6 forwarding")
    (check (routing.networking.firewall.checkReversePath == "loose") "routing: client loosens rpfilter")
    (check (singular.networking.firewall.checkReversePath == true) "routing: rpfilter strict by default")
    (check (!(elem "userspace-networking" upstreamUserspace.networking.dhcpcd.denyInterfaces))
      "userspace-networking: not handed to dhcpcd")
    (check (!(sysctl upstreamUserspace "net.ipv4.conf.all.forwarding")) "userspace-networking: no forwarding")
    (check (upstreamUserspace.networking.firewall.checkReversePath == true) "userspace-networking: rpfilter untouched")
    (check (upstreamUserspace.services.tailscale.networkingMode == "userspace") "userspace-networking implies userspace")
    (check (sysctl upstreamUserspaceTun "net.ipv4.conf.all.forwarding") "routing: plural instances count")

    # ── Assertions ──
    (check (fires twoTun "At most one Tailscale instance can use TUN") "assert: two TUN instances")
    (check (clean upstreamUserspaceTun) "assert: userspace-networking is not TUN")
    (check (fires tunUserspace "which runs without\nTUN: x.") "assert: TUN mode named userspace-networking")
    (check (fires defaultClash "Cannot enable both") "assert: singular and tailscales.default")
    (check (fires proxyClash "share a proxy port: 1055") "assert: proxy port shared with a wildcard")
    (check (clean proxyNoClash) "assert: distinct, off and disabled proxies never clash")
    (check (proxyAddrRejected "localhost:0") "proxy: port 0 rejected")
    (check (proxyAddrRejected "") "proxy: empty address rejected")
    (check (proxyAddrRejected "localhost") "proxy: address without port rejected")
    (check (proxyAddrRejected "::1") "proxy: bare IPv6 address rejected, not read as port 1")
    (check (proxyAddrRejected "localhost:65536") "proxy: port over 65535 rejected")
    (check (!(proxyAddrRejected "[::1]:65535") && !(proxyAddrRejected ":1055")) "proxy: bracketed IPv6 and wildcard taken")
    (check (fires badNames "names: autoconnect, proxies, set, work-set.") "assert: hyphenated and reserved names")
    (check (!(fires badNames "work,") && !(fires badNames "my_net2")) "assert: plain names allowed")
    (check (fires ownedFlags "owns: default: --tun=tailscale0, x: -socket, x: --statedir=/tmp, x: --port=1, x: --socks5-server=:1, x: --outbound-http-proxy-listen=:2, x: --state.")
      "assert: module-owned daemon flags, --state without =")
    (check (fires ownedCliFlags "itself: default: --reset, default: -auth-key, default: --authkey, default: --relay-server-port.") "assert: module-owned up and set flags")
    (check (!any (hasInfix "tskey") (failing ownedCliFlags)) "assert: flag values, such as keys, never shown")
    (check (clean singular && clean autoconnect) "assert: --state=VALUE stays the user's")
    (check (fires stateShared "share a state file, and so a node: /var/lib/tailscale/tailscaled.state, /srv/s.")
      "assert: shared state files, given or default; mem: never")
    (check (fires longSocket "names: ${lib.strings.replicate 77 "s"}.") "assert: socket path over sun_path")
    (check (fires longIface "the kernel limit: averylongname") "assert: interface name too long")
    (check (clean networkdPlural) "assert: ts-t fits")
    (check (fires udpClash "share UDP ports (`port`, `relayServerPort`): 41641, 40000") "assert: shared UDP ports")
    (check (clean plural) "assert: port 0 never clashes")

    # ── Module ──
    (check (let
      opts = (evalSystem {services.tailscale.enable = true;}).options;
      from = file: any (hasSuffix "/nix/nixos/${file}");
    in
      from "options.nix" opts.services.tailscale.declarations
      && from "instance.nix" (opts.services.tailscale.type.getSubOptions []).port.declarations
      && from "service.nix" (map (d: d.file) opts.systemd.services.definitionsWithLocations))
    "module: declarations and definitions name their file")

    # ── networkd ──
    (check (networkd.systemd.network.networks."50-tailscale".matchConfig.Name == "tailscale0")
      "networkd: singular unit named like upstream")
    (check (networkd.systemd.network.networks."50-tailscale".linkConfig.Unmanaged) "networkd: unmanaged")
    (check (networkdPlural.systemd.network.networks."50-tailscale-t".matchConfig.Name == "ts-t") "networkd: plural TUN unit")
    (check (!(networkdPlural.systemd.network.networks ? "50-tailscale-u")) "networkd: no unit for userspace")

    # ── Tailscale Services ──
    (check (!(has sharedOnly "tailscaled-serve-config")) "serve: disabled singular has no unit")
    (check (applies sharedOnly "tailscaled-net1-serve-config" (serveFile "net1" promJson)) "serve: shared to net1")
    (check (applies sharedOnly "tailscaled-net2-serve-config" (serveFile "net2" promJson)) "serve: shared to net2")
    (check (applies sharedDefault "tailscaled-serve-config" (serveFile "default" promJson)) "serve: shared to tailscales.default")
    (check (applies sharedPlusOwn "tailscaled-net1-serve-config" (serveFile "net1" (promJson
      // {
        "svc:postgres" = {
          endpoints."tcp:5432" = "tcp://localhost:5432";
          advertised = false;
        };
      })))
    "serve: shared plus own, advertised = false kept")
    (check (applies serveOverride "tailscaled-net1-serve-config" (serveFile "net1" {
      "svc:prometheus" = {
        endpoints."tcp:8443" = "https://localhost:9191";
        advertised = true;
      };
    }))
    "serve: per-instance replaces shared wholesale")
    (check (applies fromFile "tailscaled-net1-serve-config" "/run/my services.json")
      "serve: servicesFile, quoted, wins over shared")
    (check (applies fileNotShared "tailscaled-net1-serve-config" (serveFile "net1" promJson))
      "serve: singular servicesFile not shared")
    (check (!(((evalSystem {}).options.services.tailscale.type.getSubOptions []) ? serve)) "serve: upstream serve.* not options here")
    (check (fires badServices "Services: default: -x, default: svc:x, net1: empty.") "serve: bad names and empty endpoints rejected")
    (check (clean sharedPlusOwn) "serve: DNS-label names with endpoints accepted")
    (check ((unit sharedOnly "tailscaled-net1-serve-config").serviceConfig.TimeoutStartSec == "1min")
      "serve: bounded wait for a netmap")
    (check (hasInfix "--socket=/run/tailscale-net1/tailscaled.sock serve set-config --all" (script sharedOnly "tailscaled-net1-serve-config"))
      "serve: per-instance socket")
    (check ((unit sharedOnly "tailscaled-net1-serve-config").wantedBy == ["tailscaled-net1.service" "multi-user.target"]
      && !((unit sharedOnly "tailscaled-net1-serve-config").unitConfig.DefaultDependencies or true)
      && !(elem "multi-user.target" (unit sharedOnly "tailscaled-net1-serve-config").after))
    "serve: started by the switch that adds it; neither it nor the target ordered after the other, so boot doesn't wait for its netmap")
    (check ((unit fromFile "tailscaled-net1-serve-config").wantedBy == ["tailscaled-net1.service" "multi-user.target"])
      "serve: autoconnect's retries leave it alone")
    (check (hasInfix "systemctl restart --no-block tailscaled-net1-serve-config.service" (script fromFile "tailscaled-net1-autoconnect"))
      "serve: re-applied each time autoconnect succeeds")
    (check ((unit sharedOnly "tailscaled-net1-serve-config").partOf == ["tailscaled-net1.service"])
      "serve: restarts with tailscaled")
    (check ((unit sharedOnly "tailscaled-net1-serve-config").serviceConfig.RemainAfterExit
      && map toString (unit sharedOnly "tailscaled-net1-serve-config").restartTriggers == [(serveFile "net1" promJson)])
    "serve: a switch restarts it when its config changes")
    (check (hasInfix "tailscale-serve-ready" (unit sharedOnly "tailscaled-net1-serve-config").serviceConfig.ExecCondition)
      "serve: skips, not fails, a node that can't take a config")
    (check (elem "tailscaled-net1-set.service" (unit sharedOnly "tailscaled-net1-serve-config").after)
      "serve: after the set unit")

    # ── Derper ──
    (check (clean derper) "derper: assertions must hold")
    (check (exec derper "tailscale-derper"
      == ''"${derper.services.tailscale.derper.package}/bin/derper" "-a=:8010" "-c=/var/lib/derper/derper.key" "-hostname=derp.example" "-stun-port=3478" "-verify-clients"'')
      "derper: ExecStart")
    # Forces nginx.conf, which reads the certificate options.
    (check (hasInfix "nginx.conf" (exec derper "nginx")) "derper: nginx config evaluates")
    (check (derper.services.nginx.virtualHosts."derp.example".locations."/".proxyPass == "http://127.0.0.1:8010")
      "derper: nginx proxies to derper")
    (check derper.services.nginx.virtualHosts."derp.example".locations."/".recommendedProxySettings
      "derper: nginx sets X-Forwarded-For, so derper refuses it /debug/")
    (check (udp derper == [3478] && tcp derper == []) "derper: STUN opened, nginx's ports left to the user")
    (check (fires derperNoCert ''virtualHosts."derp.example"'') "derper: nginx without a certificate fails clearly")
    (check (!(fires derperACME "TLS certificate")) "derper: enableACME is a certificate")
    (check (clean derperBare && !derperBare.services.nginx.enable) "derper: runs without nginx")
    (check (udp derperBare == [3478] && tcp derperBare == []) "derper: without nginx, STUN only")
    (check (fires derperNoDaemon "verifyClients needs") "derper: verifyClients needs a tailscaled")
    (check (clean derperPlural) "derper: verifyClients takes services.tailscales.default")
    (check (!(has noDerper "tailscale-derper")) "derper: off by default")
    (check (fires derperHalfCert ''virtualHosts."derp.example"'') "derper: a certificate without its key fails clearly")
    (check (fires derperListen "set no `listen`") "derper: vhost listen elsewhere rejected")
    (check (fires derperOtherDefault "no other virtualHost can be `default`") "derper: another default server rejected")
    (check (clean derperOtherVhost && derperOtherVhost.services.nginx.virtualHosts."derp.example".default)
      "derper: its vhost is the default server, next to others")
    (check (fires (derperPort 443) "can't be below 1024") "derper: backend port 443 rejected")
    (check (fires (derperPort 0) "can't be below 1024") "derper: backend port 0 rejected")
    (check (fires derperSslPort "port 8010 is also one of") "derper: backend port taken by nginx rejected")
    (check (fires derperHttpPort "port 8010 is also one of") "derper: backend port taken by nginx's HTTP port rejected")
    (check (fires derperLowPorts "can't be below 1024") "derper: privileged ports rejected, whatever the sysctl")
    (check (fires (derperWith {
        configureNginx = false;
        port = 1023;
      }) "can't be below"
      && fires (derperWith {
        configureNginx = false;
        stunPort = 1023;
      }) "can't be below")
    "derper: each privileged port rejected")
    (check (udp (derperWith {
        configureNginx = false;
        openFirewall = false;
      })
      == []) "derper: openFirewall = false opens nothing")
    (check (fires (derperWith {stunPort = 0;}) "can't be below 1024") "derper: STUN port 0 rejected")
    (check (clean (derperPort 8011)) "derper: other backend ports taken")
    (check (fires derperStunClash "stunPort 3478 is also") "derper: STUN port taken by WireGuard rejected")
    (check (fires derperStunPlural "stunPort 3478 is also") "derper: STUN port taken by a relay rejected")
    (check (derperPkg.meta.mainProgram == "derper" && derperPkg.meta.platforms == tailscalePkg.meta.platforms)
      "derper: package keeps meta")
    (check (derperPkg.goModules.drvPath == tailscalePkg.goModules.drvPath) "derper: package shares the vendored modules")
  ];
in
  pkgs.runCommand "tailscale-nixos-eval-test" {
    # Evaluating this attribute runs every check.
    checks = builtins.toJSON checks;
    # The rest builds: autoconnect's script, run against fakeCli.
    nativeBuildInputs = [pkgs.jq];
    autoconnect = (unit scripted "tailscaled-autoconnect").serviceConfig.ExecStart;
    serveReady = (unit sharedOnly "tailscaled-net1-serve-config").serviceConfig.ExecCondition;
    inherit fakeCli;
  } ''
    # attempt NAME UP_RC: one run of the script, as systemd starts it, on
    # the states left. Its calls, other than status, end up in
    # $TMPDIR/NAME/calls, its exit code appended to .../rc.
    attempt() {
      local d=$TMPDIR/$1
      if echo tskey-x | PATH="$d/bin:$PATH" CALLS="$d/all" STATES="$d/states" UP_RC="$2" RUNTIME_DIRECTORY="$d/rt" \
        timeout 30 $autoconnect >> "$d/out" 2>&1; then
        echo 0 >> "$d/rc"
      else
        echo $? >> "$d/rc"
      fi
      grep -v ' status ' "$d/all" > "$d/calls" || true
    }
    # run NAME UP_RC STATE...: a scenario's first attempt.
    run() {
      local name=$1 d=$TMPDIR/$1 rc=$2
      shift 2
      mkdir -p "$d/bin" "$d/rt"
      for c in tailscale systemctl systemd-notify; do ln -s "$fakeCli" "$d/bin/$c"; done
      printf '%s\n' "$@" > "$d/states"
      attempt "$name" "$rc"
    }
    fail() { echo "nixos eval-test: $*" >&2; exit 1; }
    up() { echo "tailscale --socket=/run/tailscale/tailscaled.sock up --reset --auth-key=file:$TMPDIR/$1/rt/auth-key --timeout=60s --ssh"; }

    # up gives up on a node awaiting approval: wait, ready, without the
    # key; once approved, re-apply and finish.
    run approval 1 NeedsLogin NeedsMachineAuth NeedsMachineAuth Running
    [[ $(<"$TMPDIR/approval/rc") == 0 ]] || fail "approval: exit $(<"$TMPDIR/approval/rc")"
    diff <(up approval && printf '%s\n' "systemd-notify --ready" "systemctl restart --no-block tailscaled-set.service" "systemd-notify --ready") \
      "$TMPDIR/approval/calls" || fail "approval: calls"
    [[ $(<"$TMPDIR/approval/rt/auth-key") == tskey-x ]] || fail "approval: key file"

    # A failed status read while awaiting approval, after READY, fails the
    # run, for systemd to run it again; that run sees the approval.
    run flaky 1 NeedsMachineAuth FAIL Running
    attempt flaky 1
    [[ $(<"$TMPDIR/flaky/rc") == $'1\n0' ]] || fail "flaky: exits $(<"$TMPDIR/flaky/rc")"
    [[ $(grep -c ' status ' "$TMPDIR/flaky/all") == 3 ]] || fail "flaky: status reads"
    diff <(printf '%s\n' "systemd-notify --ready" "systemctl restart --no-block tailscaled-set.service" "systemd-notify --ready") \
      "$TMPDIR/flaky/calls" || fail "flaky: calls"

    # A status read that hangs after READY times out and fails the run,
    # as a failed one does. Unbounded, the harness's timeout ends it.
    run hang 1 NeedsMachineAuth HANG Running
    attempt hang 1
    [[ $(<"$TMPDIR/hang/rc") == $'1\n0' ]] || fail "hang: exits $(<"$TMPDIR/hang/rc")"
    [[ $(grep -c ' status ' "$TMPDIR/hang/all") == 3 ]] || fail "hang: status reads"
    diff <(printf '%s\n' "systemd-notify --ready" "systemctl restart --no-block tailscaled-set.service" "systemd-notify --ready") \
      "$TMPDIR/hang/calls" || fail "hang: calls"

    # up fails, still logged out: exit at once for systemd to retry.
    run refused 1 NeedsLogin
    [[ $(<"$TMPDIR/refused/rc") == 1 ]] || fail "refused: exit $(<"$TMPDIR/refused/rc")"
    diff <(up refused) "$TMPDIR/refused/calls" || fail "refused: calls"

    # ready NAME STATE...: serve-config's readiness check against the same
    # fake; prints its exit code.
    ready() {
      local d=$TMPDIR/$1
      shift
      mkdir -p "$d/bin"
      ln -s "$fakeCli" "$d/bin/tailscale"
      printf '%s\n' "$@" > "$d/states"
      if PATH="$d/bin:$PATH" CALLS="$d/all" STATES="$d/states" timeout 30 $serveReady > "$d/out" 2>&1; then
        echo 0
      else
        echo $?
      fi
    }
    # Starting without a netmap waits for one: set-config needs it.
    [[ $(ready no-netmap Starting "Starting {}") == 0 ]] || fail "serve ready: no netmap"
    [[ $(grep -c ' status ' "$TMPDIR/no-netmap/all") == 2 ]] || fail "serve ready: Starting without a netmap taken"
    [[ $(ready approval-wait NeedsMachineAuth) == 1 ]] || fail "serve ready: awaiting approval not skipped"
    grep -qx 'Tailscale is NeedsMachineAuth, not applying Services' "$TMPDIR/approval-wait/out" || fail "serve ready: skip not logged"

    touch "$out"
  ''
