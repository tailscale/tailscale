# Released tailscaled builds, as shipped: the static tarballs from
# pkgs.tailscale.com, pinned in clients.json (update-clients.sh repins).
{ pkgs }:
let
  pins = builtins.fromJSON (builtins.readFile ./clients.json);
  arch =
    {
      x86_64-linux = "amd64";
      aarch64-linux = "arm64";
    }
    .${pkgs.stdenv.hostPlatform.system};
  release =
    track:
    let
      pin = pins.${track};
    in
    pkgs.stdenvNoCC.mkDerivation {
      pname = "tailscale-${track}";
      inherit (pin) version;
      src = pkgs.fetchurl {
        url = "https://pkgs.tailscale.com/${track}/tailscale_${pin.version}_${arch}.tgz";
        sha256 = pin.sha256.${arch};
      };
      # Static binaries: fixup has nothing to patch and must not alter them.
      dontFixup = true;
      installPhase = ''
        install -D -m0555 -t $out/bin tailscale tailscaled
        # The NixOS module supplies PORT and FLAGS itself.
        sed -i -e "s#/usr/sbin#$out/bin#" -e "/^EnvironmentFile/d" systemd/tailscaled.service
        install -D -m0444 -t $out/lib/systemd/system systemd/tailscaled.service
      '';
      meta.mainProgram = "tailscale";
    };
in
{
  stable = release "stable";
  unstable = release "unstable";
}
