#!/usr/bin/env bash
# Repins clients.json to the current stable and unstable release tarballs.
set -euo pipefail

base=https://pkgs.tailscale.com
out=$(dirname "$0")/clients.json
pins='{}'
for track in stable unstable; do
  version=$(curl -fsSL "$base/$track/?mode=json" | jq -er .TarballsVersion)
  pins=$(jq --arg t "$track" --arg v "$version" '.[$t].version = $v' <<<"$pins")
  for arch in amd64 arm64; do
    sha=$(curl -fsSL "$base/$track/tailscale_${version}_${arch}.tgz.sha256")
    [[ $sha =~ ^[0-9a-f]{64}$ ]] || {
      echo "bad sha256 for $track $arch: $sha" >&2
      exit 1
    }
    pins=$(jq --arg t "$track" --arg a "$arch" --arg s "$sha" '.[$t].sha256[$a] = $s' <<<"$pins")
  done
done
jq -S . <<<"$pins" >"$out"
