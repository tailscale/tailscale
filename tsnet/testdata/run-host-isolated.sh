#!/usr/bin/env bash
# Copyright (c) Tailscale Inc & contributors
# SPDX-License-Identifier: BSD-3-Clause

set -euo pipefail
# Compile static binaries first. This wrapper never changes host network state.
# All root operations execute in fresh user, mount, network and PID namespaces.
if [[ "${1:-}" != --child ]]; then
  [[ $# == 2 || $# == 3 ]] || { echo "usage: $0 <static-tsnet-test-binary> <static-tailscale-binary> [static-tailscaled-binary]" >&2; exit 2; }
  test_bin=$(readlink -f "$1")
  cli_bin=$(readlink -f "$2")
  if [[ $# == 3 ]]; then export HOST_TEST_DAEMON="$(readlink -f "$3")"; fi
  shell_bin=$(readlink -f "$(command -v bash)")
  namespace_bin=$(readlink -f "$(command -v unshare)")
  utility_dir=$(dirname "$namespace_bin")
  ip_bin=$(readlink -f "$(command -v ip)")
  firewall_dir=$(dirname "$(readlink -f "$(command -v iptables)")")
  export HOST_TEST_BINARY="$test_bin" HOST_TEST_CLI="$cli_bin" HOST_TEST_SHELL="$shell_bin"
  export HOST_TEST_MOUNT="$utility_dir/mount" HOST_TEST_IP="$ip_bin"
  # Preserve the applet name when coreutils uses a multicall executable.
  export HOST_TEST_COREUTILS="$(dirname "$(readlink -f "$(command -v mkdir)")")"
  export PATH="$firewall_dir:$(dirname "$ip_bin"):$utility_dir:$PATH"
  # Connection marks outlive an individual daemon. Give every independent
  # fixture its own namespace so later tests cannot adopt another test's marks.
  tests_run=0
  while IFS= read -r test_name; do
    if [[ "$test_name" =~ ^TestHostNetwork[A-Za-z0-9_]*$ ]]; then
      TAILSCALE_HOST_TEST_NAME="$test_name" "$namespace_bin" --user --map-root-user --mount --net --pid --fork --mount-proc "$shell_bin" "$0" --child
      tests_run=$((tests_run + 1))
    fi
  done < <("$test_bin" -test.list "${HOST_TEST_RUN:-^TestHostNetwork}")
  [[ "$tests_run" -gt 0 ]] || { echo "no isolated host tests matched" >&2; exit 1; }
  exit 0
fi
# Hide host service sockets and make DNS configuration wholly private. In
# particular, no system D-Bus or systemd-resolved socket remains accessible.
"$HOST_TEST_MOUNT" -t tmpfs -o mode=755 tmpfs /run
"$HOST_TEST_MOUNT" -t tmpfs -o mode=755 tmpfs /etc
# The native TUN constructor inspects the active queues through sysfs.
"$HOST_TEST_MOUNT" -t sysfs -o ro,nosuid,nodev,noexec sysfs /sys
printf 'nameserver 192.0.2.53\n' > /etc/resolv.conf
printf '127.0.0.1 localhost\n::1 localhost\n' > /etc/hosts
printf 'root:x:0:0:root:/tmp:/bin/sh\n' > /etc/passwd
printf 'root:x:0:\n' > /etc/group
printf 'hosts: files dns\npasswd: files\ngroup: files\n' > /etc/nsswitch.conf
unset DBUS_SESSION_BUS_ADDRESS DBUS_SYSTEM_BUS_ADDRESS XDG_RUNTIME_DIR
# Child processes (including ordinary --cleanup) must not create logpolicy or
# other caches in the caller's home. /run is private to this test namespace.
export HOME=/run/host-test/home XDG_CACHE_HOME=/run/host-test/cache
export XDG_CONFIG_HOME=/run/host-test/config XDG_DATA_HOME=/run/host-test/data
export XDG_STATE_HOME=/run/host-test/state XDG_RUNTIME_DIR=/run/host-test/runtime
"$HOST_TEST_COREUTILS/mkdir" -p "$HOME" "$XDG_CACHE_HOME" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$XDG_STATE_HOME" "$XDG_RUNTIME_DIR"
"$HOST_TEST_COREUTILS/chmod" 700 /run/host-test "$XDG_RUNTIME_DIR"
"$HOST_TEST_IP" link set lo up
# Native daemon builds pause control traffic without an up non-loopback link.
# This veth pair has no connection outside the isolated network namespace.
"$HOST_TEST_IP" link add test-uplink type veth peer name test-peer
"$HOST_TEST_IP" addr add 198.18.0.10/24 dev test-uplink
"$HOST_TEST_IP" link set test-uplink up
"$HOST_TEST_IP" link set test-peer up
"$HOST_TEST_IP" route add default via 198.18.0.1 dev test-uplink
export TAILSCALE_HOST_ISOLATED=1 TS_NO_LOGS_NO_SUPPORT=true TS_DISABLE_UPNP=true
exec "$HOST_TEST_BINARY" -test.run "^${TAILSCALE_HOST_TEST_NAME}$" -test.v -test.timeout 3m
