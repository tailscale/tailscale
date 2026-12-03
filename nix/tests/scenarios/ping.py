
with subtest("ping: every pair, " + ("over DERP" if RELAY else "direct")):
    for a, b in pairs():
        if RELAY:
            out = a.wait_until_succeeds(
                f"tailscale ping -c 1 --until-direct=false --timeout 5s {b.name}", timeout=T
            )
            assert "via DERP(headscale)" in out, out
            a.succeed(peer_is(b.name, '.CurAddr == "" and .Relay == "headscale"'))
        else:
            # Without --until-direct=false a pong relayed over DERP doesn't count.
            a.wait_until_succeeds(f"tailscale ping -c 5 --timeout 3s {b.name}", timeout=T)
            a.succeed(peer_is(b.name, '.CurAddr != ""'))
