# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
#
# Config generation for the Tailscale NixOS module: systemd units,
# networking config and packages.
self: {
  config,
  lib,
  pkgs,
  utils,
  ...
}: let
  inherit (lib)
    any
    attrNames
    attrValues
    boolToString
    concatMap
    concatStringsSep
    count
    elem
    escapeShellArg
    escapeShellArgs
    escapeURL
    filter
    filterAttrs
    hasPrefix
    head
    last
    length
    mapAttrs'
    mapAttrsToList
    mkIf
    mkMerge
    mkOverride
    nameValuePair
    optional
    optionalAttrs
    optionals
    optionalString
    pipe
    splitString
    stringLength
    unique
    ;

  singularCfg = config.services.tailscale;
  pluralCfg = config.services.tailscales;

  # services.tailscale's names and paths, as upstream nixpkgs has them.
  singularMeta = {
    name = "default";
    svcName = "tailscaled";
    stateDir = "tailscale";
    runtimeDir = "tailscale";
    cacheDir = "tailscale";
    socketPath = "/run/tailscale/tailscaled.sock";
    wrapperName = null;
    isDefault = true;
  };

  # Plural instances suffix names and paths with their own name. One named
  # "default" gets the singular ones; an assertion keeps both from being
  # enabled.
  instanceMeta = name:
    if name == "default"
    then singularMeta
    else {
      inherit name;
      svcName = "tailscaled-${name}";
      stateDir = "tailscale-${name}";
      runtimeDir = "tailscale-${name}";
      cacheDir = "tailscale-${name}";
      socketPath = "/run/tailscale-${name}/tailscaled.sock";
      wrapperName = "tailscale-${name}";
      isDefault = false;
    };

  # Whether an instance gets a TUN device: "userspace-networking" is
  # tailscaled's own spelling for none.
  isTun = cfg:
    cfg.interfaceName != "userspace-networking"
    && cfg.networkingMode == "tun";

  # Build the --tun argument based on networking mode.
  tunArg = cfg:
    if cfg.networkingMode == "userspace"
    then "userspace-networking"
    else cfg.interfaceName;

  # Build the full daemon flags list.
  daemonFlags = meta: cfg:
    [
      "--tun=${tunArg cfg}"
      "--statedir=/var/lib/${meta.stateDir}"
      "--socket=${meta.socketPath}"
    ]
    ++ optional (cfg.proxy == "socks" || cfg.proxy == "both")
    "--socks5-server=${cfg.proxyListenAddress}"
    ++ optional (cfg.proxy == "http" || cfg.proxy == "both")
    "--outbound-http-proxy-listen=${cfg.proxyListenAddress}"
    ++ cfg.extraDaemonFlags;

  # extraDaemonFlags that would override flags the module derives other
  # config from: Go's flag package keeps the last value. --state is the
  # user's, but only as --state=VALUE, which the sharing check can read.
  ownedFlags = cfg:
    builtins.filter (f: builtins.match "--?(tun|socket|statedir|port|socks5-server|outbound-http-proxy-listen)(=.*)?|--?state" f != null)
    cfg.extraDaemonFlags;

  # The entries of FLAGS naming one of NAMES: -name, --name or --name=value.
  flagsNamed = names: flags:
    builtins.filter (f: builtins.match "--?(${concatStringsSep "|" names})(=.*)?" f != null) flags;

  # Flags the module passes to `up` and `set` itself: the CLI refuses a
  # flag given twice. A `--timeout` replaces the module's instead.
  ownedUpFlags = cfg: flagsNamed ["reset" "auth-?key"] cfg.extraUpFlags;
  ownedSetFlags = cfg: flagsNamed ["relay-server-port"] cfg.extraSetFlags;

  # A flag without its value, which may be a key.
  flagName = f: builtins.head (builtins.split "=" f);

  # Flags for the `tailscale set` unit.
  setFlags = cfg:
    cfg.extraSetFlags
    ++ optional (cfg.relayServerPort != null)
    "--relay-server-port=${toString cfg.relayServerPort}";

  # UDP ports openFirewall opens; 0 is a random port, nothing to open.
  firewallPorts = cfg:
    builtins.filter (p: builtins.isInt p && p != 0) [cfg.port cfg.relayServerPort];

  # Whether an enabled instance asks for one of these routing features.
  # Netstack routes in userspace and needs no kernel settings.
  wantsRouting = modes: cfg: cfg.enable && isTun cfg && elem cfg.useRoutingFeatures modes;

  # Build auth key query parameters string.
  # Only includes parameters the user explicitly set (non-null).
  authKeyParams = cfg:
    pipe cfg.authKeyParameters [
      (filterAttrs (_: v: v != null))
      (mapAttrsToList (k: v:
        "${k}=${
          if (builtins.isBool v)
          then (boolToString v)
          else (escapeURL v)
        }"))
      (concatStringsSep "&")
      (params:
        if params != ""
        then "?${params}"
        else "")
    ];

  hasServices = cfg: cfg.services != {} || cfg.servicesFile != null;

  # Generate systemd services for a single instance.
  mkInstanceServices = meta: cfg: let
    flags = daemonFlags meta cfg;
    # Units applying settings that a login resets. autoconnect restarts
    # them each time it succeeds, as it may have logged in: they stay
    # active from tailscaled's start, so a start would not re-run them.
    # --no-block: they are ordered after it.
    reapplyUnits =
      optional (setFlags cfg != []) "${meta.svcName}-set.service"
      ++ optional (hasServices cfg) "${meta.svcName}-serve-config.service";
  in
    {
      # ── Main tailscaled daemon ──
      ${meta.svcName} = {
        description =
          "Tailscale node agent"
          + optionalString (!meta.isDefault) " (${meta.name})";
        wantedBy = ["multi-user.target"];
        # network-online: MagicDNS must not claim DNS before control and
        # upstream resolvers are reachable. `wants` makes `after` bite.
        wants = ["network-pre.target" "network-online.target"];
        after =
          [
            "network-pre.target"
            "network-online.target"
            "NetworkManager.service"
            "systemd-resolved.service"
          ]
          ++ optional
          config.networking.networkmanager.enable
          "NetworkManager-wait-online.service";

        path =
          [
            (builtins.dirOf config.security.wrapperDir)
            pkgs.iproute2
            pkgs.iptables
            pkgs.procps
            pkgs.getent
            pkgs.shadow
            pkgs.kmod
          ]
          ++ optional
          config.networking.resolvconf.enable
          config.networking.resolvconf.package;

        serviceConfig =
          {
            ExecStart = utils.escapeSystemdExecArgs ([
                "${cfg.package}/bin/tailscaled"
                "--port=${toString cfg.port}"
              ]
              ++ flags);

            Environment =
              optionals (cfg.permitCertUid != null) [
                "TS_PERMIT_CERT_UID=${cfg.permitCertUid}"
              ]
              ++ optionals cfg.disableTaildrop [
                "TS_DISABLE_TAILDROP=true"
              ]
              ++ optionals cfg.disableUpstreamLogging [
                "TS_NO_LOGS_NO_SUPPORT=true"
              ];

            Restart = "on-failure";
            RuntimeDirectory = meta.runtimeDir;
            RuntimeDirectoryMode = "0755";
            StateDirectory = meta.stateDir;
            StateDirectoryMode = "0700";
            CacheDirectory = meta.cacheDir;
            CacheDirectoryMode = "0750";
            Type = "notify";
          }
          // optionalAttrs cfg.cleanup {
            # The tunnel selection and the log opt-out alone: cleanup uploads
            # logs too, and other daemon flags can defeat it, e.g. a --config
            # file that is gone by now.
            ExecStopPost = utils.escapeSystemdExecArgs (["${cfg.package}/bin/tailscaled" "--cleanup" "--tun=${tunArg cfg}"]
              ++ flagsNamed ["no-logs-no-support"] cfg.extraDaemonFlags);
          };

        stopIfChanged = false;
      };
    }
    # ── Auto-connect service (when authKeyFile is set) ──
    // optionalAttrs (cfg.authKeyFile != null) {
      "${meta.svcName}-autoconnect" = {
        description =
          "Tailscale auto-connect"
          + optionalString (!meta.isDefault) " (${meta.name})";
        after = ["${meta.svcName}.service"];
        wants = ["${meta.svcName}.service"];
        # Not multi-user.target: this blocks until connected, stalling
        # offline boots.
        wantedBy = ["${meta.svcName}.service"];
        # A stop of tailscaled also ends the retries, which would start it
        # again.
        partOf = ["${meta.svcName}.service"];

        serviceConfig = {
          Type = "notify";
          # Above up's --timeout, so up gives up first and the script reads
          # the state.
          TimeoutStartSec = "90s";
          # Retries enrollment that failed or timed out, e.g. control
          # unreachable or the key file not provisioned yet.
          Restart = "on-failure";
          RestartSec = "10s";
          # Holds the key for `up --auth-key=file:`, off argv; removed when
          # the unit stops.
          RuntimeDirectory = "${meta.svcName}-autoconnect";
          RuntimeDirectoryMode = "0700";
        };

        path = [cfg.package pkgs.jq];

        enableStrictShellChecks = true;

        script = let
          socket = escapeShellArg meta.socketPath;
          params = escapeShellArg (authKeyParams cfg);
          flagsStr = escapeShellArgs (optional (flagsNamed ["timeout"] cfg.extraUpFlags == []) "--timeout=60s" ++ cfg.extraUpFlags);
        in ''
          # Bounded: after READY no start timeout applies, and a hung read
          # would stall the wait for good; a timed-out one fails like any
          # other. Short enough that up's 60s and a read either side of it
          # fit the start timeout.
          getState() {
            timeout 10 tailscale --socket=${socket} status --json --peers=false | jq -r '.BackendState'
          }

          lastState=""
          while state="$(getState)"; do
            if [[ "$state" != "$lastState" ]]; then
              # https://github.com/tailscale/tailscale/blob/v1.72.1/ipn/backend.go#L24-L32
              case "$state" in
                NeedsLogin)
                  echo "Server needs authentication, sending auth key"
                  key=$(<${escapeShellArg cfg.authKeyFile})
                  # Keys hold no whitespace. A CRLF's CR would otherwise end
                  # up inside the key once parameters follow it.
                  key=''${key//[[:space:]]/}
                  if [[ -z "$key" ]]; then
                    # up would fall back to an interactive login.
                    echo "Auth key file is empty"
                    exit 1
                  fi
                  printf '%s%s' "$key" ${params} > "$RUNTIME_DIRECTORY/auth-key"
                  # A key login replaces all prefs with up's flags, --reset or
                  # not; --reset only stops up refusing over prefs it doesn't
                  # mention, such as the set unit's, which re-runs after this.
                  # up waits for Running, which a node awaiting approval
                  # doesn't reach: its timeout hands that node to the wait.
                  tailscale --socket=${socket} up --reset --auth-key="file:$RUNTIME_DIRECTORY/auth-key" ${flagsStr} \
                    || [[ "$(getState)" == NeedsMachineAuth ]]
                  ;;
                NeedsMachineAuth)
                  # Logged in, awaiting approval: sending the key again would
                  # only log in again (and mint a key, with an OAuth secret).
                  # Ready, so the wait outlasts the start timeout; once
                  # approved, Running re-applies the settings.
                  echo "Waiting for the device to be approved"
                  systemd-notify --ready
                  ;;
                Running|Stopped)
                  # Stopped: logged in, stopped by `tailscale down`; leave it be.
                  echo "Tailscale is $state"
                  ${optionalString (reapplyUnits != []) "systemctl restart --no-block ${escapeShellArgs reapplyUnits}"}
                  systemd-notify --ready
                  exit 0
                  ;;
                *)
                  echo "Waiting for Tailscale State = Running or systemd timeout"
                  ;;
              esac
              echo "State = $state"
            fi
            lastState="$state"
            sleep .5
          done
          # status failed. Not a clean exit: after READY, that would end the
          # wait for approval with nothing left to see it.
          exit 1
        '';
      };
    }
    # ── Set service (when there are flags to set) ──
    // optionalAttrs (setFlags cfg != []) {
      "${meta.svcName}-set" = {
        description =
          "Tailscale set"
          + optionalString (!meta.isDefault) " (${meta.name})";
        after = [
          "${meta.svcName}.service"
          "${meta.svcName}-autoconnect.service"
        ];
        wants = ["${meta.svcName}.service"];
        # A switch starts multi-user.target, and through it a set unit it
        # adds; it doesn't start one only an active tailscaled wants.
        wantedBy = ["${meta.svcName}.service" "multi-user.target"];
        # Without default dependencies the target isn't ordered after this:
        # boot doesn't wait for autoconnect, and units the target wants can
        # order themselves after this.
        unitConfig.DefaultDependencies = false;
        # Active once applied, so a switch restarts it on a change. PartOf
        # then re-runs it when tailscaled restarts; autoconnect re-runs it
        # each time it succeeds.
        partOf = ["${meta.svcName}.service"];

        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          # A oneshot has no start timeout by default; a hung `set` would
          # block a switch.
          TimeoutStartSec = "1min";
        };
        path = [cfg.package];

        script = ''
          tailscale --socket=${escapeShellArg meta.socketPath} set ${escapeShellArgs (setFlags cfg)}
        '';
      };
    }
    # ── Serve config service (when there are services) ──
    // optionalAttrs (hasServices cfg) (let
      socket = escapeShellArg meta.socketPath;
      configFile =
        if cfg.servicesFile != null
        then cfg.servicesFile
        else mkServeConfigFile meta.name cfg.services;
    in {
      "${meta.svcName}-serve-config" = {
        description =
          "Tailscale serve config"
          + optionalString (!meta.isDefault) " (${meta.name})";
        after = [
          "${meta.svcName}.service"
          "${meta.svcName}-autoconnect.service"
          "${meta.svcName}-set.service"
        ];
        wants = ["${meta.svcName}.service"];
        wantedBy = ["${meta.svcName}.service" "multi-user.target"];
        # As the set unit's.
        unitConfig.DefaultDependencies = false;
        # A key login clears advertised Services: tailscaled's restart
        # restarts this, and autoconnect does each time it succeeds.
        partOf = ["${meta.svcName}.service"];
        # Active once applied, so a switch restarts it on a change.
        restartTriggers = [configFile];

        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          # set-config needs Running or Starting (else the CLI exits) and a
          # netmap (Starting may have none yet). A failed condition skips
          # the unit without failing it.
          ExecCondition = pkgs.writeShellScript "tailscale-serve-ready" ''
            while :; do
              state=$(tailscale --socket=${socket} status --json --peers=false | jq -r '"\(.BackendState) \(.CurrentTailnet != null)"')
              case "$state" in
                "Running true" | "Starting true") exit 0 ;;
                "NeedsLogin "* | "NeedsMachineAuth "* | "Stopped "*)
                  echo "Tailscale is ''${state% *}, not applying Services"
                  exit 1
                  ;;
              esac
              sleep 1
            done
          '';
          # Bounds the wait for a netmap, so a switch can't hang on it.
          TimeoutStartSec = "1min";
        };

        path = [cfg.package pkgs.jq];

        enableStrictShellChecks = true;

        # --all also (un)advertises each service per its `advertised`.
        script = ''
          tailscale --socket=${socket} serve set-config --all ${escapeShellArg "${configFile}"}
        '';
      };
    });

  # Generate a CLI wrapper package for a named instance.
  mkCliWrapper = meta: cfg:
    optionalAttrs (meta.wrapperName != null) {
      ${meta.wrapperName} = pkgs.writeShellScriptBin meta.wrapperName ''
        exec ${cfg.package}/bin/tailscale --socket=${escapeShellArg meta.socketPath} "$@"
      '';
    };

  # Whether an instance runs a proxy (null and "off" both mean disabled).
  proxyEnabled = cfg: cfg.proxy != null && cfg.proxy != "off";

  # All enabled instances running a proxy, as {instance,proxy,address} records.
  proxyList = let
    entry = enabled: name: cfg:
      optional (enabled && proxyEnabled cfg) {
        instance = name;
        inherit (cfg) proxy;
        address = cfg.proxyListenAddress;
      };
  in
    entry singularCfg.enable "default" singularCfg
    ++ concatMap (n: entry pluralCfg.${n}.enable n pluralCfg.${n})
    (attrNames pluralCfg);

  proxyListJson = pkgs.writeText "tailscale-proxies.json" (builtins.toJSON proxyList);

  # `tailscale-proxies [--json]`: list active proxy addresses across instances.
  proxyListPkg = pkgs.writeShellScriptBin "tailscale-proxies" ''
    if [ "$1" = "--json" ]; then
      cat ${proxyListJson}
      echo
      exit 0
    fi
    ${pkgs.util-linux}/bin/column -t <<'EOF'
    INSTANCE PROXY ADDRESS
    ${concatStringsSep "\n" (map (p: "${p.instance} ${p.proxy} ${p.address}") proxyList)}
    EOF
    cat <<'EOF'

    # SOCKS5: socks5h://ADDRESS   HTTP: http://ADDRESS
    # e.g. curl --proxy socks5h://ADDRESS https://host.your-tailnet.ts.net
    EOF
  '';

  # The file `tailscale serve set-config --all` reads.
  mkServeConfigFile = name: services:
    pkgs.writeText "tailscale-services-${name}.json" (builtins.toJSON {
      version = "0.0.1";
      services = mapAttrs' (n: svc: nameValuePair "svc:${n}" {inherit (svc) endpoints advertised;}) services;
    });
in {
  config = mkMerge [
    # ── services.tailscale ──
    {
      systemd.services =
        mkIf singularCfg.enable
        (mkInstanceServices singularMeta singularCfg);

      environment.systemPackages = mkIf singularCfg.enable [singularCfg.package];

      # ── DHCP exclusion (TUN mode only) ──
      networking.dhcpcd.denyInterfaces =
        mkIf (singularCfg.enable && isTun singularCfg)
        [singularCfg.interfaceName];

      # ── Firewall ──
      networking.firewall.allowedUDPPorts =
        mkIf (singularCfg.enable && singularCfg.openFirewall)
        (firewallPorts singularCfg);

      # ── systemd-networkd (TUN mode only) ──
      systemd.network.networks =
        mkIf
        (singularCfg.enable
          && config.networking.useNetworkd
          && isTun singularCfg)
        {
          "50-tailscale" = {
            matchConfig.Name = singularCfg.interfaceName;
            linkConfig = {
              Unmanaged = true;
              ActivationPolicy = "manual";
            };
          };
        };
    }

    # ── services.tailscales ──
    # Instances merge inside each option's value. A top-level
    # `mkMerge (mapAttrsToList …)` would recurse: the module system would
    # have to evaluate config.services.tailscales to learn which options
    # this module defines.
    {
      systemd.services = mkMerge (mapAttrsToList (
          name: cfg:
            # Shared Services, by name below the instance's own.
            mkIf cfg.enable (mkInstanceServices (instanceMeta name) (cfg // {services = singularCfg.services // cfg.services;}))
        )
        pluralCfg);

      # The bare CLI is the default instance's; others have their wrapper.
      environment.systemPackages = mkMerge (mapAttrsToList (
          name: cfg:
            mkIf cfg.enable
            (optional (instanceMeta name).isDefault cfg.package ++ attrValues (mkCliWrapper (instanceMeta name) cfg))
        )
        pluralCfg);

      networking.dhcpcd.denyInterfaces = mkMerge (mapAttrsToList (
          name: cfg:
            mkIf (cfg.enable && isTun cfg)
            [cfg.interfaceName]
        )
        pluralCfg);

      networking.firewall.allowedUDPPorts = mkMerge (mapAttrsToList (
          name: cfg:
            mkIf (cfg.enable && cfg.openFirewall)
            (firewallPorts cfg)
        )
        pluralCfg);

      systemd.network.networks = mkMerge (mapAttrsToList (
          name: cfg:
            mkIf
            (cfg.enable
              && config.networking.useNetworkd
              && isTun cfg)
            {
              "50-tailscale-${name}" = {
                matchConfig.Name = cfg.interfaceName;
                linkConfig = {
                  Unmanaged = true;
                  ActivationPolicy = "manual";
                };
              };
            }
        )
        pluralCfg);
    }

    # ── Across instances ──
    {
      assertions = let
        # Enabled instances as {name, cfg}; the singular one is "default".
        enabled = filter (i: i.cfg.enable) (
          [
            {
              name = "default";
              cfg = singularCfg;
            }
          ]
          ++ mapAttrsToList (name: cfg: {inherit name cfg;}) pluralCfg
        );
        namesWhere = pred: map (i: i.name) (filter pred enabled);
        dupes = xs: unique (filter (x: count (y: y == x) xs > 1) xs);
        list = concatStringsSep ", ";

        tunNames = namesWhere (i: isTun i.cfg);
        tunUserspace = namesWhere (i: i.cfg.networkingMode == "tun" && i.cfg.interfaceName == "userspace-networking");
        # No hyphens, so `<a>-set` can't be another instance's helper unit;
        # the reserved names are the singular helpers' and the lister's.
        # sun_path holds a socket path of at most 107 bytes.
        badNames =
          filter (n:
            builtins.match "[a-zA-Z0-9_]+" n == null
            || elem n ["set" "autoconnect" "proxies"]
            || stringLength (instanceMeta n).socketPath > 107)
          (attrNames pluralCfg);
        owned = concatMap (i: map (f: "${i.name}: ${f}") (ownedFlags i.cfg)) enabled;
        ownedCli = concatMap (i: map (f: "${i.name}: ${flagName f}") (ownedUpFlags i.cfg ++ ownedSetFlags i.cfg)) enabled;
        # Instances on one state file would be one node; mem: is per daemon.
        # An empty --state= is the default too.
        stateFile = i: let
          given = concatMap (f: let m = builtins.match "--?state=(.*)" f; in optional (m != null) (head m)) i.cfg.extraDaemonFlags;
        in
          if given == [] || last given == ""
          then "/var/lib/${(instanceMeta i.name).stateDir}/tailscaled.state"
          else last given;
        stateDupes = filter (s: !hasPrefix "mem:" s) (dupes (map stateFile enabled));
        longIfaces = namesWhere (i: isTun i.cfg && stringLength i.cfg.interfaceName > 15);
        # magicsock falls back to a random port when its port is taken.
        udpDupes = dupes (concatMap (i: firewallPorts i.cfg) enabled);
        # By port alone: a wildcard listener takes the port on every address.
        proxyPortDupes = dupes (concatMap (i:
          optional (proxyEnabled i.cfg) (last (splitString ":" i.cfg.proxyListenAddress)))
        enabled);
        # Declared ones, enabled or not: the singular's are shared. A
        # Service without endpoints would be advertised with no handler.
        badServices = concatMap ({name, cfg}:
          map (n: "${name}: ${n}") (attrNames (filterAttrs (n: svc:
            builtins.match "[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?" n == null || svc.endpoints == {})
          cfg.services)))
        ([
            {
              name = "default";
              cfg = singularCfg;
            }
          ]
          ++ mapAttrsToList (name: cfg: {inherit name cfg;}) pluralCfg);
      in [
        {
          assertion = length tunNames <= 1;
          message = ''
            At most one Tailscale instance can use TUN networking mode.
            Configured TUN-mode instances: ${list tunNames}.

            The Tailscale daemon uses hardcoded routing table 52, fwmark
            values (0x40000/0x80000), and iptables chain names (ts-forward,
            ts-input, ts-postrouting) that conflict when multiple
            TUN-mode instances run simultaneously.

            Set `networkingMode = "userspace"` for additional instances.
          '';
        }
        {
          assertion = tunUserspace == [];
          message = ''
            Tailscale instances with `networkingMode = "tun"` and
            `interfaceName = "userspace-networking"`, which runs without
            TUN: ${list tunUserspace}.
          '';
        }
        {
          assertion = !(singularCfg.enable && (pluralCfg.default.enable or false));
          message = ''
            Cannot enable both `services.tailscale` and
            `services.tailscales.default` simultaneously. They create
            conflicting instances with the same service name and paths.
          '';
        }
        {
          assertion = badNames == [];
          message = ''
            Invalid `services.tailscales` instance names: ${list badNames}.
            Use up to 76 letters, digits and `_`; `set`, `autoconnect` and
            `proxies` are taken by other units and commands.
          '';
        }
        {
          assertion = owned == [];
          message = ''
            Tailscale `extraDaemonFlags` set flags the module owns: ${list owned}.
            Use `interfaceName`/`networkingMode`, `port` and `proxy` instead;
            socket and state directory follow the instance name. Give
            `--state` as `--state=VALUE`.
          '';
        }
        {
          assertion = ownedCli == [];
          message = ''
            Tailscale `extraUpFlags` or `extraSetFlags` set flags the module
            passes itself: ${list ownedCli}. `up` always gets `--reset` and
            the key from `authKeyFile`; use `relayServerPort` instead of
            `--relay-server-port`.
          '';
        }
        {
          assertion = stateDupes == [];
          message = ''
            Tailscale instances share a state file, and so a node: ${list stateDupes}.
          '';
        }
        {
          assertion = longIfaces == [];
          message = ''
            Tailscale instances with an `interfaceName` over 15 characters,
            the kernel limit: ${list longIfaces}.
          '';
        }
        {
          assertion = udpDupes == [];
          message = ''
            Tailscale instances share UDP ports (`port`, `relayServerPort`): ${list (map toString udpDupes)}.
          '';
        }
        {
          assertion = proxyPortDupes == [];
          message = ''
            Tailscale instances share a proxy port: ${list proxyPortDupes}.
            Each instance with a proxy enabled needs its own
            `proxyListenAddress` port.
          '';
        }
        {
          assertion = badServices == [];
          message = ''
            Invalid Tailscale Services: ${list badServices}. A name is a DNS
            label, without `svc:`, and a Service needs at least one endpoint.
          '';
        }
      ];

      environment.systemPackages = mkIf (proxyList != []) [proxyListPkg];
    }

    # ── IP forwarding, host-wide ──
    (mkIf (wantsRouting ["server" "both"] singularCfg
      || any (wantsRouting ["server" "both"]) (attrValues pluralCfg)) {
      boot.kernel.sysctl = {
        "net.ipv4.conf.all.forwarding" = mkOverride 97 true;
        "net.ipv6.conf.all.forwarding" = mkOverride 97 true;
      };
    })

    # ── Reverse path filtering, host-wide ──
    (mkIf (wantsRouting ["client" "both"] singularCfg
      || any (wantsRouting ["client" "both"]) (attrValues pluralCfg)) {
      networking.firewall.checkReversePath = "loose";
    })
  ];
}
