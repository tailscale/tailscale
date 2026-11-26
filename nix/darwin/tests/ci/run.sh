#!/usr/bin/env bash
# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause
#
# End-to-end test for the macOS Tailscale module.
# Runs Headscale on loopback, switches the Mac to a nix-darwin config with
# two userspace tailscaled instances, and checks that each one's bootstrap
# agent logs it in unattended, as its own Headscale user, and applies its
# set flags. Then switches to a config without one of them and checks its
# agents are gone and the other's are not. It checks no traffic.
#
# It replaces the machine's nix-darwin system and leaves the last one in
# place, so it is meant for a throwaway macos-latest GitHub Actions runner.

set -euo pipefail

if [[ "${CI:-}" != true && "${TS_DARWIN_E2E_SWITCH_THIS_MAC:-}" != 1 ]]; then
  echo "run.sh replaces this Mac's nix-darwin system; it runs in CI only." >&2
  echo "Set TS_DARWIN_E2E_SWITCH_THIS_MAC=1 to run it here anyway." >&2
  exit 1
fi

readonly STATE_DIR="/tmp/ts-ci"
readonly HEADSCALE_LOG="${STATE_DIR}/headscale.log"
readonly TAILSCALE_LOG_DIR="${HOME}/Library/Logs"
readonly INSTANCES=(alpha beta)
readonly AGENTS_DIR="${HOME}/Library/LaunchAgents"
DOMAIN="gui/$(id -u)"
readonly DOMAIN

[[ "$(uname -m)" == arm64 ]] || { echo "needs an arm64 Mac" >&2; exit 1; }

log()  { printf '\n=== %s ===\n' "$*"; }
fail() { printf '\nFAIL: %s\n' "$*" >&2; dump_logs; exit 1; }

dump_logs() {
  # `>&2 2>/dev/null` redirects stdout to the original stderr, then
  # silences stderr — the opposite order silently sends everything to
  # /dev/null.
  printf '\n--- headscale.log (tail) ---\n' >&2
  tail -n 100 "$HEADSCALE_LOG" >&2 2>/dev/null || true
  for inst in "${INSTANCES[@]}"; do
    printf '\n--- Tailscale-%s.log (tail) ---\n' "$inst" >&2
    tail -n 100 "${TAILSCALE_LOG_DIR}/Tailscale-${inst}.log" >&2 2>/dev/null || true
  done
}

cleanup() {
  local rc=$?
  log "cleanup"
  for inst in "${INSTANCES[@]}"; do
    launchctl bootout "${DOMAIN}/com.tailscale.tailscaled-${inst}" 2>/dev/null || true
    launchctl bootout "${DOMAIN}/com.tailscale.tailscale-${inst}-bootstrap" 2>/dev/null || true
  done
  if [[ -n "${HEADSCALE_PID:-}" ]]; then
    kill "$HEADSCALE_PID" 2>/dev/null || true
    wait "$HEADSCALE_PID" 2>/dev/null || true
  fi
  exit "$rc"
}
trap cleanup EXIT
# Through the EXIT trap, with a failing status.
trap 'exit 1' INT TERM

# Whether a label is loaded in the user's GUI domain. An unreadable domain
# fails the test instead of reading as "not loaded".
loaded() {
  local services
  services=$(launchctl print "$DOMAIN") || fail "cannot read launchd domain ${DOMAIN}"
  awk -v l="$1" '$NF == l { found = 1 } END { exit !found }' <<<"$services"
}

# Waits until a bootstrap agent has exited 0: its login is done and its set
# flags tried, not necessarily applied.
wait_exited() {
  local info=""
  for _ in $(seq 1 180); do
    info=$(launchctl print "${DOMAIN}/$1" 2>/dev/null || true)
    if grep -q 'state = not running' <<<"$info" && grep -q 'last exit code = 0$' <<<"$info"; then
      return 0
    fi
    sleep 1
  done
  fail "$1 has not exited 0: $(grep -E 'state =|last exit code =' <<<"$info")"
}

hs() { "$HEADSCALE" -c "${PWD}/headscale.yaml" "$@"; }

switch() {
  log "switch to $1"
  # Recent nix-darwin requires system activation to run as root. Preserve
  # the env so flake fetching and cache lookups use the same daemon.
  sudo --preserve-env=HOME,USER "$DARWIN_REBUILD" switch --flake "${PWD}#$1"
}

main() {
  log "workspace"
  mkdir -p "$STATE_DIR" "$TAILSCALE_LOG_DIR"

  # Our lock copies parent's inputs and goes stale when those change;
  # re-take them from parent's own lock.
  log "sync parent inputs"
  nix flake update --quiet parent

  # Pinned by this flake's lock. Store paths, so later calls skip `nix`.
  log "build tools"
  HEADSCALE=$(nix build --quiet --no-link --print-out-paths .#headscale)/bin/headscale
  JQ=$(nix build --quiet --no-link --print-out-paths '.#jq^bin')/bin/jq
  DARWIN_REBUILD=$(nix build --quiet --no-link --print-out-paths .#darwin-rebuild)/bin/darwin-rebuild

  log "start headscale"
  "$HEADSCALE" serve -c "${PWD}/headscale.yaml" > "$HEADSCALE_LOG" 2>&1 &
  HEADSCALE_PID=$!

  log "wait for headscale"
  for _ in $(seq 1 60); do
    hs users list >/dev/null 2>&1 && break
    sleep 1
  done
  hs users list >/dev/null 2>&1 || fail "headscale did not become ready"

  # Keys exist before the switch, so the bootstrap agents find them on load.
  log "create users + preauth keys"
  for inst in "${INSTANCES[@]}"; do
    # `preauthkeys create --user` expects a numeric ID, not a name.
    hs users create "$inst" >/dev/null
    id=$(hs users list --output json \
      | "$JQ" -r ".[] | select(.name==\"$inst\") | .id")
    [[ -n "$id" ]] || fail "could not resolve user id for $inst"
    echo "$id" > "${STATE_DIR}/${inst}.id"
    key=$(hs preauthkeys create --reusable --expiration 1h \
      --user "$id" --output json | "$JQ" -r .key)
    [[ -n "$key" ]] || fail "empty preauth key for $inst"
    (umask 077 && printf '%s' "$key" > "${STATE_DIR}/${inst}.key")
  done

  switch ci-mac

  # darwin-rebuild updates the system profile, but the running shell's
  # PATH was captured at startup. Pick up the CLI wrappers.
  export PATH="/run/current-system/sw/bin:${PATH}"

  # Nothing here runs `up`: Running can only come from the bootstrap agent.
  log "wait for unattended login"
  for inst in "${INSTANCES[@]}"; do
    state=""
    for _ in $(seq 1 120); do
      state=$("tailscale-${inst}" status --json --peers=false 2>/dev/null \
        | "$JQ" -r '.BackendState' 2>/dev/null || true)
      [[ "$state" == "Running" ]] && break
      sleep 1
    done
    [[ "$state" == "Running" ]] || fail "${inst} stuck in state=${state:-<unset>}"
    wait_exited "com.tailscale.tailscale-${inst}-bootstrap"
  done

  log "verify per-instance identity"
  for inst in "${INSTANCES[@]}"; do
    want=$(<"${STATE_DIR}/${inst}.id")
    got=$("tailscale-${inst}" status --json --peers=false | "$JQ" -r '.Self.UserID')
    [[ "$got" == "$want" ]] || fail "${inst} logged in as user ${got}, want ${inst}'s ${want}"
    host=$("tailscale-${inst}" status --json --peers=false | "$JQ" -r '.Self.HostName')
    [[ "$host" == "ci-${inst}" ]] || fail "${inst} has hostname ${host}, want ci-${inst}"
    shields=$("tailscale-${inst}" debug prefs | "$JQ" -r '.ShieldsUp')
    [[ "$shields" == true ]] || fail "${inst} has ShieldsUp=${shields}, want extraSetFlags applied"
  done

  log "verify state isolation"
  for inst in "${INSTANCES[@]}"; do
    dir="${HOME}/Library/Application Support/Tailscale-${inst}"
    [[ -f "${dir}/tailscaled.state" ]] || fail "state file missing in ${dir}"
    [[ -f "${dir}/tailscaled.log.conf" ]] || fail "logtail config missing in ${dir}"
    [[ -S "${HOME}/Library/Caches/Tailscale-${inst}/tsd.sock" ]] || fail "socket missing for ${inst}"
    ! ls "${HOME}/Library/Caches/Tailscale-${inst}"/auth-key.* >/dev/null 2>&1 \
      || fail "auth key file left behind for ${inst}"
  done
  cmp -s "${HOME}/Library/Application Support/Tailscale-alpha/tailscaled.log.conf" \
    "${HOME}/Library/Application Support/Tailscale-beta/tailscaled.log.conf" \
    && fail "alpha and beta share a log ID"

  log "verify agents loaded"
  for inst in "${INSTANCES[@]}"; do
    for label in "com.tailscale.tailscaled-${inst}" "com.tailscale.tailscale-${inst}-bootstrap"; do
      loaded "$label" || fail "${label} not seen loaded"
    done
  done

  switch ci-mac-beta

  log "verify alpha's agents removed, beta's kept"
  for label in com.tailscale.tailscaled-alpha com.tailscale.tailscale-alpha-bootstrap; do
    ! loaded "$label" || fail "${label} still loaded"
    [[ ! -e "${AGENTS_DIR}/${label}.plist" ]] || fail "${label}.plist still installed"
  done
  for label in com.tailscale.tailscaled-beta com.tailscale.tailscale-beta-bootstrap; do
    loaded "$label" || fail "${label} not loaded"
  done
  state=$(tailscale-beta status --json --peers=false | "$JQ" -r '.BackendState')
  [[ "$state" == Running ]] || fail "beta is ${state} after alpha's removal"

  log "PASS"
}

main "$@"
