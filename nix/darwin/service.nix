# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
#
# Config generation for the Tailscale nix-darwin module.
# Produces per-instance LaunchAgents, bootstrap scripts, CLI wrappers,
# and serve-config JSON. All instances run as userspace tailscaled
# under the primary user — no LaunchDaemons, no root.
self: {
  config,
  lib,
  pkgs,
  ...
}: let
  inherit (lib)
    attrNames
    boolToString
    concatMap
    concatStringsSep
    count
    escapeShellArg
    escapeShellArgs
    escapeURL
    filter
    filterAttrs
    head
    mapAttrs'
    mapAttrsToList
    mkMerge
    nameValuePair
    optionalAttrs
    optionalString
    pipe
    unique
    ;

  pluralCfg = config.services.tailscales;
  enabledInstances = filterAttrs (_: cfg: cfg.enable) pluralCfg;
  enabledNames = attrNames enabledInstances;

  user = config.system.primaryUser;
  # Not system.primaryUserHome, which is null, and fails evaluation, when
  # the user is declared without `home`.
  declaredHome = config.users.users.${user}.home or null;
  homeDir =
    if declaredHome != null
    # Path-typed: interpolating a path literal would copy the home into
    # the store.
    then toString declaredHome
    else "/Users/${user}";

  instanceMeta = name: rec {
    daemonLabel = "com.tailscale.tailscaled-${name}";
    bootstrapLabel = "com.tailscale.tailscale-${name}-bootstrap";
    stateDir = "${homeDir}/Library/Application Support/Tailscale-${name}";
    cacheDir = "${homeDir}/Library/Caches/Tailscale-${name}";
    socketPath = "${cacheDir}/tsd.sock";
    logPath = "${homeDir}/Library/Logs/Tailscale-${name}.log";
    wrapperName = "tailscale-${name}";
  };

  daemonFlags = name: cfg: let
    meta = instanceMeta name;
  in
    escapeShellArgs (
      [
        "--tun=userspace-networking"
        "--statedir=${meta.stateDir}"
        "--socket=${meta.socketPath}"
        "--port=${toString cfg.port}"
      ]
      ++ cfg.extraDaemonFlags
    );

  # Build "?k=v&k=v" query string from non-null authKeyParameters.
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

  mkServeConfigFile = name: servicesAttr:
    pkgs.writeText "tailscale-services-${name}.json"
    (builtins.toJSON {
      version = "0.0.1";
      services =
        mapAttrs' (
          svcName: svcCfg:
            nameValuePair "svc:${svcName}" {inherit (svcCfg) endpoints advertised;}
        )
        servicesAttr;
    });

  # launchd has no StateDirectory, so the daemon's script creates the
  # instance's directories first.
  daemonScript = name: cfg: let
    meta = instanceMeta name;
  in ''
    set -eu
    (umask 077 && mkdir -p ${escapeShellArg meta.stateDir} ${escapeShellArg meta.cacheDir})
    # Without it a non-root tailscaled keeps its log ID and buffers in
    # one per-user directory, shared by every instance.
    export TS_LOGS_DIR=${escapeShellArg meta.stateDir}
    ${optionalString (cfg.environmentFile != null) ''
      set -a
      . ${escapeShellArg cfg.environmentFile}
      set +a
    ''}
    exec ${cfg.package}/bin/tailscaled ${daemonFlags name cfg}
  '';

  # Logs in if needed, then applies set flags and Services. launchd re-runs
  # it after a non-zero exit, so waits that may yet end (daemon not up,
  # control unreachable, key file not there, device not approved) give up
  # after a minute or two and exit non-zero. A node left logged out or
  # stopped, and a failure to apply settings, which a retry won't fix,
  # exit 0.
  bootstrapScript = name: cfg: let
    meta = instanceMeta name;
    login =
      if cfg.authKeyFile == null
      then "break"
      else ''
        echo "Tailscale needs a login, logging in with authKeyFile"
        key=$(<${escapeShellArg cfg.authKeyFile})
        # The CLI trims the file, but parameters go after the key.
        key=''${key//[[:space:]]/}
        # An empty key would start an interactive login.
        [[ -n "$key" ]] || { echo "authKeyFile is empty, retrying" >&2; exit 1; }
        # Key and parameters go through a private file, off argv.
        keyFile=$(mktemp ${escapeShellArg "${meta.cacheDir}/auth-key.XXXXXX"})
        trap 'rm -f "$keyFile"' EXIT
        printf '%s%s' "$key" ${escapeShellArg (authKeyParams cfg)} > "$keyFile"
        # A key login replaces all prefs with up's flags; --reset only
        # stops up refusing over prefs it doesn't mention.
        ts up --reset --auth-key="file:$keyFile" ${escapeShellArgs cfg.extraUpFlags}
        rm -f "$keyFile"
      '';
  in ''
    set -euo pipefail
    # Bounds every call, including up's wait for Running, which a node
    # awaiting approval never reaches. up's own --timeout starts after its
    # OAuth exchange, during which it catches SIGTERM without stopping,
    # hence -k. macOS has no timeout(1).
    ts() { ${pkgs.coreutils}/bin/timeout -k 5 60 ${cfg.package}/bin/tailscale --socket=${escapeShellArg meta.socketPath} "$@"; }

    # Plain `status` fails when logged out; the JSON form reports it.
    # NeedsMachineAuth is logged in already: wait for approval, don't
    # send the key again.
    while :; do
      state=$(ts status --json --peers=false 2>/dev/null \
        | ${pkgs.jq}/bin/jq -r '"\(.BackendState) \(.CurrentTailnet != null)"' || true)
      case "$state" in
        "Running true" | "Starting true" | "Stopped "*) break ;;
        "NeedsLogin "*)
          ${login}
          ;;
      esac
      # By time, not by count: a call can take up to its bound.
      if ((SECONDS >= 60)); then
        echo "Tailscale not ready (''${state:-daemon not answering}), retrying" >&2
        exit 1
      fi
      sleep 1
    done

    ${optionalString (cfg.extraSetFlags != []) ''
      ts set ${escapeShellArgs cfg.extraSetFlags} || echo "tailscale set failed (exit $?)" >&2
    ''}
    ${optionalString (cfg.services != {}) ''
      # --all also (un)advertises each service per its `advertised`.
      case "$state" in
        Running* | Starting*) ts serve set-config --all ${escapeShellArg "${mkServeConfigFile name cfg.services}"} || echo "tailscale serve set-config failed (exit $?)" >&2 ;;
        *) echo "Tailscale is ''${state% *}, not applying Services" ;;
      esac
    ''}
  '';

  mkCliWrapper = name: cfg: let
    meta = instanceMeta name;
  in
    pkgs.writeShellScriptBin meta.wrapperName ''
      exec ${cfg.package}/bin/tailscale --socket=${escapeShellArg meta.socketPath} "$@"
    '';

  # nix-darwin runs an agent's `script` once /nix/store is mounted.
  mkAgents = name: cfg: let
    meta = instanceMeta name;
  in
    {
      ${meta.daemonLabel} = {
        script = daemonScript name cfg;
        serviceConfig = {
          Label = meta.daemonLabel;
          RunAtLoad = true;
          KeepAlive = true;
          StandardOutPath = meta.logPath;
          StandardErrorPath = meta.logPath;
        };
      };
    }
    // optionalAttrs (cfg.authKeyFile != null || cfg.extraSetFlags != [] || cfg.services != {}) {
      ${meta.bootstrapLabel} = {
        script = bootstrapScript name cfg;
        serviceConfig = {
          Label = meta.bootstrapLabel;
          RunAtLoad = true;
          # Re-run after a failure, not after a clean exit.
          KeepAlive.SuccessfulExit = false;
          StandardOutPath = meta.logPath;
          StandardErrorPath = meta.logPath;
        };
      };
    };

  dupes = xs: unique (filter (x: count (y: y == x) xs > 1) xs);
  list = concatStringsSep ", ";

  # Lowercase only: APFS is usually case-insensitive, so `a` and `A`
  # would share directories.
  badNames = filter (n: builtins.match "[a-z0-9_]+" n == null) (attrNames pluralCfg);
  # Go's flag package takes the last value, so these would silently win
  # over the paths the module derives; a shared `--state` file would be one
  # node in two daemons. An in-memory state shares nothing.
  ownedFlag = f:
    builtins.match "--?(tun|socket|statedir|state|port)(=.*)?" f
    != null
    && builtins.match "--?state=mem:.*" f == null;
  # Names only: a value may be a secret.
  named = n: map (f: "${n}: ${head (builtins.match "([^=]*).*" f)}");
  ownedFlags = concatMap (n: named n (filter ownedFlag enabledInstances.${n}.extraDaemonFlags)) enabledNames;
  # The CLI rejects a flag given twice, and reads --authkey as --auth-key.
  ownedUpFlags = concatMap (n:
    named n
    (filter (f: builtins.match "--?(reset|auth-?key)(=.*)?" f != null) enabledInstances.${n}.extraUpFlags))
  enabledNames;
  # sockaddr_un.sun_path is 104 bytes on macOS, NUL included.
  longSockets = filter (n: builtins.stringLength (instanceMeta n).socketPath > 103) enabledNames;
  # magicsock falls back to a random port when its port is taken.
  udpDupes = dupes (filter (p: p != 0) (map (n: enabledInstances.${n}.port) enabledNames));
  # The CLI advertises a Service even when it has no handler, and rejects
  # the whole file over one bad name.
  badServices = concatMap (n:
    map (s: "${n}: ${s}")
    (attrNames (filterAttrs (s: svc:
      builtins.match "[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?" s == null || svc.endpoints == {})
    enabledInstances.${n}.services)))
  enabledNames;
in {
  config = {
    assertions = [
      {
        assertion = badNames == [];
        message = ''
          Invalid `services.tailscales` instance names: ${list badNames}.
          Use lowercase letters, digits and `_`.
        '';
      }
      {
        assertion = ownedFlags == [];
        message = ''
          Tailscale `extraDaemonFlags` set flags the module owns: ${list ownedFlags}.
          Use `port`; socket and state follow the instance name
          (`--state=mem:` is allowed).
        '';
      }
      {
        assertion = ownedUpFlags == [];
        message = ''
          Tailscale `extraUpFlags` set flags the module passes itself: ${list ownedUpFlags}.
        '';
      }
      {
        # Paths need the primary user; without one, nix-darwin's own
        # assertion says so.
        assertion = user == null || longSockets == [];
        message = ''
          Tailscale instances whose socket path is over 103 bytes, the
          macOS limit: ${list longSockets}. Pick a shorter name.
        '';
      }
      {
        assertion = udpDupes == [];
        message = ''
          Tailscale instances share a UDP `port`: ${list (map toString udpDupes)}.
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

    launchd.user.agents = mkMerge (mapAttrsToList mkAgents enabledInstances);

    # Wrappers only: a bare `tailscale` would shadow the GUI app's CLI.
    environment.systemPackages = mapAttrsToList mkCliWrapper enabledInstances;
  };
}
