# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
#
# Eval-only test for the Tailscale darwin module. Stubs the nix-darwin
# options the module touches so it evaluates on any platform without a
# nix-darwin dependency, then checks the generated launchd agents,
# scripts and assertions. Checks throw at eval time, so `nix flake check
# --no-build` enforces them; the bootstrap scenarios run only on a build.
{
  self,
  pkgs,
  lib,
}: let
  inherit (lib)
    any
    concatStringsSep
    elem
    filter
    hasInfix
    hasSuffix
    isString
    mkOption
    types
    ;

  # Minimal stand-in for the nix-darwin option surface the module uses.
  darwinStub = {config, ...}: {
    options = {
      launchd.user.agents = mkOption {
        type = types.attrsOf (types.attrsOf types.anything);
        default = {};
      };
      environment.systemPackages = mkOption {
        type = types.listOf types.package;
        default = [];
      };
      system.primaryUser = mkOption {
        type = types.nullOr types.str;
        default = null;
      };
      users.users = mkOption {
        type = types.attrsOf (types.submodule {
          # As nix-darwin's, which takes a path literal too.
          options.home = mkOption {
            type = types.nullOr types.path;
            default = null;
          };
        });
        default = {};
      };
      assertions = mkOption {
        type = types.listOf types.unspecified;
        default = [];
      };
    };
    # nix-darwin's, by agent names alone.
    config.assertions = [
      {
        assertion = config.system.primaryUser != null || config.launchd.user.agents == {};
        message = "user agents need system.primaryUser";
      }
    ];
  };

  evalFull = module:
    lib.evalModules {
      modules = [
        darwinStub
        self.darwinModules.default
        {system.primaryUser = lib.mkDefault "alice";}
        module
      ];
      specialArgs = {inherit pkgs;};
    };
  eval = module: (evalFull module).config;

  failing = c: map (a: a.message) (filter (a: !a.assertion) c.assertions);
  fires = c: needle: any (hasInfix needle) (failing c);
  clean = c: failing c == [];
  # As nix-darwin's system build: the assertions, then, only if they hold,
  # everything the module installs.
  builds = c: clean c && builtins.deepSeq [(agents c) (map (p: p.drvPath) c.environment.systemPackages)] true;

  agents = c: c.launchd.user.agents;
  has = c: label: (agents c) ? ${label};
  agent = c: label: (agents c).${label}.serviceConfig;
  # Script text without comments and with whitespace runs collapsed, so
  # checks don't depend on layout.
  norm = s:
    concatStringsSep " " (filter (x: isString x && x != "")
      (builtins.split "[[:space:]]+"
        (concatStringsSep "\n" (filter (l: builtins.match "[[:space:]]*#.*" l == null) (lib.splitString "\n" s)))));
  script = c: label: builtins.unsafeDiscardStringContext (norm (agents c).${label}.script);
  pkgNames = c: map (p: p.pname or p.name) c.environment.systemPackages;

  # Compared by store path, so no build is needed.
  serveFile = name: services:
    builtins.unsafeDiscardStringContext (toString (pkgs.writeText "tailscale-services-${name}.json"
      (builtins.toJSON {
        version = "0.0.1";
        inherit services;
      })));

  check = cond: msg:
    if cond
    then null
    else throw "darwin eval-test: ${msg}";

  esc = lib.escapeShellArg;
  home = "/Volumes/Home/alice";
  hsDir = "${home}/Library/Application Support/Tailscale-headscale";
  hsCache = "${home}/Library/Caches/Tailscale-headscale";

  # ── Configurations ──

  main = eval {
    users.users.alice.home = home;
    services.tailscales = {
      headscale = {
        enable = true;
        extraUpFlags = ["--login-server=https://hs.example.com"];
        environmentFile = "/etc/ts env";
      };
      personal = {
        enable = true;
        port = 41700;
        extraSetFlags = ["--accept-routes"];
        services.demo.endpoints."tcp:443" = "http://localhost:9090";
        services.old = {
          endpoints."tcp:80" = "http://localhost:8080";
          advertised = false;
        };
      };
      web = {
        enable = true;
        services.demo.endpoints."tcp:443" = "http://localhost:9090";
      };
      disabled.enable = false;
    };
  };

  keyed = eval {
    services.tailscales.work = {
      enable = true;
      authKeyFile = "/Users/alice/.ts key";
      authKeyParameters = {
        ephemeral = true;
        baseURL = "https://api.example/$(id)";
      };
      extraUpFlags = ["--login-server=https://hs.example.com"];
    };
  };

  plainKey = eval {
    services.tailscales.work = {
      enable = true;
      authKeyFile = "/k";
    };
  };

  # A path literal would copy the key into the store; a string can name
  # a store path too.
  accepted = key: (builtins.tryEval (eval {services.tailscales.x.authKeyFile = key;}).services.tailscales.x.authKeyFile).success;

  # Declared, as for `packages`, without `home`.
  homeless = eval {
    users.users.alice = {};
    services.tailscales.x.enable = true;
  };

  homeAs = home:
    eval {
      users.users.alice.home = home;
      services.tailscales.x = {
        enable = true;
        extraSetFlags = ["--accept-routes"];
      };
    };
  generated = c: [(agents c) (map (p: p.drvPath) c.environment.systemPackages)];

  noUser = eval {
    system.primaryUser = null;
    services.tailscales.x.enable = true;
  };

  bad = eval {
    services.tailscales = {
      Alpha.enable = true;
      a-b.enable = true;
      my_net2 = {
        enable = true;
        extraDaemonFlags = ["-socket" "/tmp/s" "--statedir=/tmp" "--port=1" "--tun=utun9" "--state=/tmp/s" "--state=mem:" "--verbose=1"];
        extraUpFlags = ["--reset" "-authkey=tskey-SENTINEL" "--auth-key" "--timeout=30s"];
        services = let
          endpoints."tcp:80" = "http://localhost:8080";
        in {
          empty.endpoints = {};
          "-x" = {inherit endpoints;};
          "svc:x" = {inherit endpoints;};
          web_api = {inherit endpoints;};
          Svc-1 = {inherit endpoints;};
          a = {inherit endpoints;};
        };
      };
      x = {
        enable = true;
        port = 41700;
      };
      y = {
        enable = true;
        port = 41700;
      };
    };
  };

  # The socket path is the home plus 43 bytes for this name.
  socketWithHome = len:
    eval {
      users.users.alice.home = "/${lib.fixedWidthString (len - 1) "a" ""}";
      services.tailscales.abcdefgh.enable = true;
    };

  # ── Bootstrap scenarios, run against fakeCli when the check is built ──

  # Logs its calls to $FAKE/calls and, like the real CLI, rejects a flag
  # given twice. Files in $FAKE set the node's state and what goes wrong.
  fakeCli = pkgs.writeShellScriptBin "tailscale" ''
    shift
    echo "$*" >>"$FAKE/calls"
    dup=$(printf '%s\n' "$@" | sed -n 's/^--*\([^=]*\).*/\1/p' | sort | uniq -d)
    if [ -n "$dup" ]; then
      echo "flag provided multiple times: $dup" >&2
      exit 2
    fi
    case $1 in
      status)
        if [ -e "$FAKE/hang-status" ]; then exec sleep 1000; fi
        read -r state tailnet <"$FAKE/state"
        printf '{"BackendState":"%s","CurrentTailnet":%s}\n' "$state" "$tailnet"
        ;;
      up)
        # As up's OAuth exchange: blocked, with SIGTERM caught.
        if [ -e "$FAKE/hang-up" ]; then
          trap "" TERM
          sleep 1000
        fi
        echo 'Running {}' >"$FAKE/state"
        ;;
      # A status of its own, so the logged one can be told apart.
      set) if [ -e "$FAKE/set-fails" ]; then exit 3; fi ;;
      serve) if [ -e "$FAKE/hang-serve" ]; then exec sleep 1000; fi ;;
    esac
  '';

  # /HOME becomes a directory of the scenario's at build time.
  bootstrap = cfg:
    pkgs.writeText "bootstrap"
    (agents (eval {
      users.users.alice.home = "/HOME";
      services.tailscales.t =
        {
          enable = true;
          package = fakeCli;
        }
        // cfg;
    }))
    ."com.tailscale.tailscale-t-bootstrap".script;
  keyedBootstrap = extraUpFlags:
    bootstrap {
      authKeyFile = "/HOME/key";
      inherit extraUpFlags;
    };

  checks = [
    # ── Agents and packages ──
    (check (builds main) "main: assertions must hold, and its agents evaluate")
    (check (has main "com.tailscale.tailscaled-headscale") "daemon agent for headscale")
    (check (has main "com.tailscale.tailscaled-personal") "daemon agent for personal")
    (check (!(has main "com.tailscale.tailscale-headscale-bootstrap")) "no bootstrap without key, set flags or services")
    (check (has main "com.tailscale.tailscale-personal-bootstrap") "bootstrap for set flags and services")
    (check (has main "com.tailscale.tailscale-web-bootstrap") "bootstrap for services alone")
    (check (!(has main "com.tailscale.tailscaled-disabled")) "disabled instance has no agent")
    (check (pkgNames main == ["tailscale-headscale" "tailscale-personal" "tailscale-web"])
      "only the CLI wrappers are installed, not a tailscale that shadows the GUI app's")

    # ── Daemon agent ──
    (check ((agent main "com.tailscale.tailscaled-headscale").KeepAlive) "daemon: kept alive")
    (check (!((agent main "com.tailscale.tailscaled-headscale") ? ProcessType)) "daemon: not throttled as Background")
    (check ((agent main "com.tailscale.tailscaled-headscale").StandardOutPath == "${home}/Library/Logs/Tailscale-headscale.log")
      "daemon: log under the primary user's home")
    (check (hasInfix "(umask 077 && mkdir -p ${esc hsDir} ${esc hsCache})"
      (script main "com.tailscale.tailscaled-headscale"))
    "daemon: private state and cache dirs under the primary user's home")
    (check (hasInfix "mkdir -p ${esc hsDir} ${esc hsCache}) export TS_LOGS_DIR=${esc hsDir}"
      (script main "com.tailscale.tailscaled-headscale"))
    "daemon: own logtail dir, created before it's used")
    (check (hasInfix "set -a . ${esc "/etc/ts env"} set +a" (script main "com.tailscale.tailscaled-headscale"))
      "daemon: environmentFile variables exported")
    (check (hasInfix "/bin/tailscaled ${lib.escapeShellArgs [
        "--tun=userspace-networking"
        "--statedir=${hsDir}"
        "--socket=${hsCache}/tsd.sock"
        "--port=0"
      ]}"
      (script main "com.tailscale.tailscaled-headscale"))
    "daemon: flags")
    (check (hasInfix "--port=41700" (script main "com.tailscale.tailscaled-personal")) "daemon: port")
    (check (!(hasInfix "set -a" (script main "com.tailscale.tailscaled-personal"))) "daemon: no environmentFile, nothing sourced")

    # ── Bootstrap: readiness and exit codes ──
    (check ((agent main "com.tailscale.tailscale-personal-bootstrap").KeepAlive.SuccessfulExit == false)
      "bootstrap: launchd re-runs it only after a failure")
    (check (hasInfix "status --json --peers=false" (script main "com.tailscale.tailscale-personal-bootstrap"))
      "bootstrap: polls status --json, which answers when logged out")
    (check (hasInfix ''"Running true" | "Starting true" | "Stopped "*) break ;;'' (script main "com.tailscale.tailscale-personal-bootstrap"))
      "bootstrap: ready once running with a netmap, or stopped")
    (check (hasInfix ''"NeedsLogin "*) break ;;'' (script main "com.tailscale.tailscale-personal-bootstrap"))
      "bootstrap: without a key, a logged-out node is left alone, not retried")
    (check (!(hasInfix "NeedsMachineAuth" (script main "com.tailscale.tailscale-personal-bootstrap")))
      "bootstrap: a node awaiting approval is waited for, then retried")
    (check (hasInfix "Running* | Starting*) ts serve set-config --all ${esc (serveFile "personal" {
        "svc:demo" = {
          endpoints."tcp:443" = "http://localhost:9090";
          advertised = true;
        };
        "svc:old" = {
          endpoints."tcp:80" = "http://localhost:8080";
          advertised = false;
        };
      })} || echo \"tailscale serve set-config failed (exit $?)\" >&2 ;;" (script main "com.tailscale.tailscale-personal-bootstrap"))
    "bootstrap: Services, advertised always written, only on a node that can take them; a failure isn't retried")
    (check (builtins.length (builtins.split "/bin/tailscale " (script main "com.tailscale.tailscale-personal-bootstrap")) == 3)
      "bootstrap: every CLI call goes through the bounded ts()")
    (check (!(hasInfix " up " (script main "com.tailscale.tailscale-personal-bootstrap"))) "bootstrap: no login without a key")

    # ── Bootstrap: login ──
    (check (hasInfix ''"NeedsLogin "*) echo'' (script keyed "com.tailscale.tailscale-work-bootstrap")
      && !(hasInfix "NeedsMachineAuth" (script keyed "com.tailscale.tailscale-work-bootstrap")))
    "login: only when the node needs one, not again while it awaits approval")
    (check (hasInfix ''key=''${key//[[:space:]]/} [[ -n "$key" ]] || { echo "authKeyFile is empty, retrying" >&2; exit 1; }''
      (script keyed "com.tailscale.tailscale-work-bootstrap"))
    "login: key trimmed, as a CR would end up before the parameters; an empty one is not used")
    (check (hasInfix "key=$(<${esc "/Users/alice/.ts key"})" (script keyed "com.tailscale.tailscale-work-bootstrap"))
      "login: reads the key file with a builtin")
    (check (hasInfix ''printf '%s%s' "$key" '?baseURL=https%3A%2F%2Fapi.example%2F%24%28id%29&ephemeral=true' > "$keyFile"''
      (script keyed "com.tailscale.tailscale-work-bootstrap"))
    "login: key and URL-escaped parameters into a private file")
    (check (hasInfix "keyFile=$(mktemp ${esc "/Users/alice/Library/Caches/Tailscale-work/auth-key.XXXXXX"}) trap 'rm -f \"$keyFile\"' EXIT"
      (script keyed "com.tailscale.tailscale-work-bootstrap"))
    "login: key file in the private cache dir, removed on exit")
    (check (hasInfix ''ts up --reset --auth-key="file:$keyFile" ${esc "--login-server=https://hs.example.com"}''
      (script keyed "com.tailscale.tailscale-work-bootstrap"))
    "login: key off argv, up flags")
    # Three matches (trim, emptiness, private file) split into seven.
    (check (builtins.length (builtins.split "[$][{]?key([^F]|$)" (script keyed "com.tailscale.tailscale-work-bootstrap")) == 7)
      "login: key used nowhere but the private file")
    (check (hasInfix ''printf '%s%s' "$key" ''' > "$keyFile"'' (script plainKey "com.tailscale.tailscale-work-bootstrap"))
      "login: no parameters")
    (check (!(accepted ./eval.nix) && !(accepted "${./eval.nix}") && accepted "/Users/alice/k")
      "login: authKeyFile rejects store paths, as literal or string")

    # ── Primary user ──
    (check (builds homeless && (agent homeless "com.tailscale.tailscaled-x").StandardOutPath == "/Users/alice/Library/Logs/Tailscale-x.log")
      "home: /Users/<user> when the user is declared without `home`")
    (check (generated (homeAs /Users/alice) == generated (homeAs "/Users/alice"))
      "home: a path literal is used as its string, not copied into the store")
    (check (failing noUser == ["user agents need system.primaryUser"] && !(builds noUser))
      "home: without a primary user, nix-darwin's assertion is the error, as no assertion of ours forces a path")

    # ── Assertions ──
    (check (fires bad "names: Alpha, a-b.") "assert: uppercase and hyphenated names")
    (check (!(fires bad "my_net2,") && !(fires bad ", x")) "assert: plain names allowed")
    (check (fires bad "owns: my_net2: -socket, my_net2: --statedir, my_net2: --port, my_net2: --tun, my_net2: --state.")
      "assert: module-owned daemon flags, an in-memory state allowed")
    (check (fires bad "Services: my_net2: -x, my_net2: empty, my_net2: svc:x, my_net2: web_api.")
      "assert: Service names are DNS labels without svc:, and have endpoints")
    (check (fires bad "passes itself: my_net2: --reset, my_net2: -authkey, my_net2: --auth-key.")
      "assert: module-owned up flags; --timeout is the user's")
    (check (!(any (hasInfix "SENTINEL") (failing bad))) "assert: flag values, which may be keys, are not printed")
    (check (any (hasSuffix "/nix/darwin/instance.nix")
      ((evalFull {}).options.services.tailscales.type.getSubOptions []).port.declarations)
    "module: instance options name their file")
    (check (fires bad "share a UDP `port`: 41700.") "assert: shared UDP port")
    (check (clean (socketWithHome 60) && fires (socketWithHome 61) "macOS limit: abcdefgh.")
      "assert: socket path up to 103 bytes, not over")
  ];
in
  pkgs.runCommand "tailscale-darwin-eval-test" {
    # Evaluating this attribute runs every check.
    checks = builtins.toJSON checks;
  } ''
    # name, script, state, then files that make fakeCli misbehave.
    run() {
      local d=$PWD/$1 start=$SECONDS rc=0
      mkdir -p "$d/home/Library/Caches/Tailscale-t"
      echo tskey-abc >"$d/home/key"
      substitute "$2" "$d/bootstrap.sh" --replace-fail /HOME "$d/home"
      echo "$3" >"$d/state"
      shift 3
      for f in "$@"; do touch "$d/$f"; done
      FAKE=$d timeout -s KILL 120 bash "$d/bootstrap.sh" >"$d/log" 2>&1 || rc=$?
      echo "$rc" >"$d/rc"
      echo $((SECONDS - start)) >"$d/took"
    }
    fail() {
      echo "darwin eval-test: $2" >&2
      cat "$1/log" "$1/calls" >&2
      exit 1
    }

    # The ones that wait out the one-minute bound do so together.
    run hungUp ${keyedBootstrap []} "NeedsLogin null" hang-up &
    run hungStatus ${bootstrap {extraSetFlags = ["--accept-routes"];}} "Running {}" hang-status &
    run awaitingApproval ${keyedBootstrap []} "NeedsMachineAuth null" &
    run setFails ${bootstrap {
      extraSetFlags = ["--accept-routes"];
      services.demo.endpoints."tcp:80" = "http://localhost:8080";
    }} "Running {}" set-fails hang-serve &
    run upTimeout ${keyedBootstrap ["--timeout=30s"]} "NeedsLogin null"
    wait

    # Whole lines: the exit status is logged, not the arguments. 124: the
    # bound stopped it.
    [[ $(<setFails/rc) == 0 ]] && grep -q "^serve set-config" setFails/calls \
      && grep -qx "tailscale set failed (exit 3)" setFails/log \
      && grep -qx "tailscale serve set-config failed (exit 124)" setFails/log \
      || fail setFails "bootstrap: failed set and Services are logged, and a failed set doesn't keep Services from being applied"
    [[ $(<awaitingApproval/rc) == 1 && $(<awaitingApproval/took) -ge 60 ]] \
      && grep -q "^status" awaitingApproval/calls && ! grep -q "^up" awaitingApproval/calls \
      && grep -q "not ready (NeedsMachineAuth false)" awaitingApproval/log \
      || fail awaitingApproval "login: a node awaiting approval is not sent the key again, and the wait fails after its bound"
    [[ $(<upTimeout/rc) == 0 ]] && grep -q "^up .*--timeout=30s" upTimeout/calls \
      || fail upTimeout "login: the user's --timeout is passed, and is the only one"
    # 137: killed after ignoring the TERM.
    [[ $(<hungUp/rc) == 137 && $(<hungUp/took) -lt 90 && -z $(ls hungUp/home/Library/Caches/Tailscale-t) ]] \
      && grep -q "^up " hungUp/calls \
      || fail hungUp "login: an up that ignores SIGTERM is killed, and the key copy removed"
    # One status call: it hung, and the bound ended it.
    [[ $(<hungStatus/rc) == 1 && $(<hungStatus/took) -lt 90 && $(grep -c "^status" hungStatus/calls) == 1 ]] \
      && grep -q "not ready" hungStatus/log \
      || fail hungStatus "bootstrap: a status call that never answers ends the wait, which fails"
    touch "$out"
  ''
