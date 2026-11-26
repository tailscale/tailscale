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
    boolToString
    concatStringsSep
    elem
    escapeShellArg
    escapeShellArgs
    escapeURL
    filterAttrs
    mapAttrsToList
    mkIf
    mkMerge
    mkOverride
    optional
    optionalAttrs
    optionals
    optionalString
    pipe
    ;

  singularCfg = config.services.tailscale;

  # services.tailscale's names and paths, as upstream nixpkgs has them.
  singularMeta = {
    svcName = "tailscaled";
    stateDir = "tailscale";
    runtimeDir = "tailscale";
    cacheDir = "tailscale";
    socketPath = "/run/tailscale/tailscaled.sock";
  };

  # Whether an instance gets a TUN device: "userspace-networking" is
  # tailscaled's own spelling for none.
  isTun = cfg:
    cfg.interfaceName != "userspace-networking";

  # Build the full daemon flags list.
  daemonFlags = meta: cfg:
    [
      "--tun=${cfg.interfaceName}"
      "--statedir=/var/lib/${meta.stateDir}"
      "--socket=${meta.socketPath}"
    ]
    ++ cfg.extraDaemonFlags;

  # extraDaemonFlags that would override flags the module derives other
  # config from: Go's flag package keeps the last value.
  ownedFlags = cfg:
    builtins.filter (f: builtins.match "--?(tun|socket|statedir|port)(=.*)?" f != null)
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

  # Generate systemd services for a single instance.
  mkInstanceServices = meta: cfg: let
    flags = daemonFlags meta cfg;
    # Units applying settings that a login resets. autoconnect restarts
    # them each time it succeeds, as it may have logged in: they stay
    # active from tailscaled's start, so a start would not re-run them.
    # --no-block: they are ordered after it.
    reapplyUnits = optional (setFlags cfg != []) "${meta.svcName}-set.service";
  in
    {
      # ── Main tailscaled daemon ──
      ${meta.svcName} = {
        description = "Tailscale node agent";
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
            ExecStopPost = utils.escapeSystemdExecArgs (["${cfg.package}/bin/tailscaled" "--cleanup" "--tun=${cfg.interfaceName}"]
              ++ flagsNamed ["no-logs-no-support"] cfg.extraDaemonFlags);
          };

        stopIfChanged = false;
      };
    }
    # ── Auto-connect service (when authKeyFile is set) ──
    // optionalAttrs (cfg.authKeyFile != null) {
      "${meta.svcName}-autoconnect" = {
        description = "Tailscale auto-connect";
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
        description = "Tailscale set";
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
    };

in {
  config = mkMerge [
    # ── services.tailscale ──
    {
      assertions = mkIf singularCfg.enable [
        {
          assertion = ownedFlags singularCfg == [];
          message = ''
            Tailscale `extraDaemonFlags` set flags the module owns: ${concatStringsSep ", " (ownedFlags singularCfg)}.
            Use `interfaceName` and `port` instead; the module sets the socket
            and state directory.
          '';
        }
        {
          assertion = ownedUpFlags singularCfg == [] && ownedSetFlags singularCfg == [];
          message = ''
            Tailscale `extraUpFlags` or `extraSetFlags` set flags the module
            passes itself: ${concatStringsSep ", " (map flagName (ownedUpFlags singularCfg ++ ownedSetFlags singularCfg))}.
            `up` always gets `--reset` and the key from `authKeyFile`; use
            `relayServerPort` instead of `--relay-server-port`.
          '';
        }
      ];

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

    # ── IP forwarding, host-wide ──
    (mkIf (wantsRouting ["server" "both"] singularCfg) {
      boot.kernel.sysctl = {
        "net.ipv4.conf.all.forwarding" = mkOverride 97 true;
        "net.ipv6.conf.all.forwarding" = mkOverride 97 true;
      };
    })

    # ── Reverse path filtering, host-wide ──
    (mkIf (wantsRouting ["client" "both"] singularCfg) {
      networking.firewall.checkReversePath = "loose";
    })
  ];
}
