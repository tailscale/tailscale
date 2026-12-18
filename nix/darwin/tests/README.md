# Tailscale darwin module tests

## Automated: `eval.nix`

A test that stubs the nix-darwin option surface (`launchd.user.agents`,
`system.primaryUser`, `users.users.<name>.home`, `environment.systemPackages`,
`assertions`) and evaluates the module against sample configurations. It checks
the generated LaunchAgents and their scripts (paths, flags, login, readiness and
exit codes, Services) and which assertions fire; those checks throw at
evaluation time. Building the check also runs the generated bootstrap script
against a fake `tailscale` CLI (a failing `set`, a user `--timeout`, an `up`,
`status` or `serve` that never returns, a node awaiting approval), which takes
about a minute:

```
nix build --no-link .#checks.aarch64-darwin.darwin-eval   # or x86_64-linux, …
```

CI runs the evaluation-time checks through `nix flake check --no-build` on
Linux for every pull request; `.github/workflows/nix-vm.yml` builds the check,
which adds the bootstrap runs.

## Automated: end-to-end (`ci/`)

`ci/` holds a test that brings up a real Headscale on loopback, switches the
Mac to a nix-darwin configuration with two instances, and checks that each
instance's bootstrap agent logs it in unattended as its own Headscale user,
applies its `extraSetFlags` and exits, with its own state and log ID. It then
switches to a configuration without one of the instances and checks that its
agents are gone and the other's are not. It checks no traffic between nodes,
and does not exercise `services`.

nix-darwin is pinned by `ci/flake.lock`; nixpkgs, and with it Headscale, by the
repository's `flake.lock`, which `run.sh` re-reads by updating the `parent`
input.

`.github/workflows/nix-vm.yml` runs it on a `macos-latest` GitHub Actions
runner for pull requests and pushes to `main` that match its path filters,
nightly, and on manual dispatch. It replaces the machine's whole nix-darwin system and does not
restore it, so `run.sh` refuses to run outside CI. Run it only on an arm64 Mac
with Nix and no nix-darwin setup you want to keep, logged in as `runner`, the
primary user `ci/flake.nix` names:

```
cd nix/darwin/tests/ci
TS_DARWIN_E2E_SWITCH_THIS_MAC=1 bash run.sh
```

Before running it again, remove `/tmp/ts-ci`, which holds the previous run's
Headscale database and keys.

## Manual: integration on a Mac

The module is intended to be used inside an existing nix-darwin
configuration. The official Tailscale GUI app keeps its own daemon; this
module's instances live on per-user sockets under
`~/Library/Caches/Tailscale-<name>/tsd.sock` and do not interact with it.

Minimal example flake:

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    nix-darwin.url = "github:nix-darwin/nix-darwin";
    nix-darwin.inputs.nixpkgs.follows = "nixpkgs";
    tailscale.url = "github:tailscale/tailscale";
  };

  outputs = { nix-darwin, tailscale, ... }: {
    darwinConfigurations.mymac = nix-darwin.lib.darwinSystem {
      system = "aarch64-darwin";
      modules = [
        tailscale.darwinModules.default
        {
          system.primaryUser = "alice";
          # The nix-darwin release this Mac was first set up with.
          system.stateVersion = 6;
          services.tailscales = {
            headscale = {
              enable = true;
              authKeyFile = "/Users/alice/.config/tailscale/hs.key";
              extraUpFlags = [ "--login-server=https://hs.example.com" ];
            };
            personal.enable = true;
          };
        }
      ];
    };
  };
}
```

### Verification checklist

After `sudo darwin-rebuild switch --flake .#mymac`:

1. `launchctl list | grep com.tailscale.tailscale` — the daemon agents, and
   bootstrap agents for instances that have them.
2. `ls -la ~/Library/Caches/Tailscale-*/tsd.sock` — per-instance sockets present.
3. `tailscale-headscale status` reports the Headscale tailnet;
   `tailscale-personal login` logs the other instance in by hand.
4. The GUI Tailscale app still shows its own tailnet.
5. Tailscale Services (if configured): `tailscale-<name> serve status`
   reports the configured endpoints; advertised services appear in the
   coordination-server admin.
6. Logs: `tail -f ~/Library/Logs/Tailscale-<name>.log`.

### Known limitations

- Removing the last instance, when nix-darwin manages no other agent of the
  primary user's, leaves it running, and changing `system.primaryUser`
  leaves the previous user's agents; see the `services.tailscales`
  description for the commands that remove them.
- Both of an instance's agents log to `~/Library/Logs/Tailscale-<name>.log`,
  which nothing rotates.
- LaunchAgents stop when the user logs out (this is launchd's normal
  behaviour). For instances that must survive logout, a future iteration
  will need to support LaunchDaemons.
- No firewall integration — macOS PF and `socketfilterfw` are out of scope.
  Userspace tailscaled does not require inbound ports for DERP-only
  operation; with the default `port = 0` it listens on a random UDP port.
