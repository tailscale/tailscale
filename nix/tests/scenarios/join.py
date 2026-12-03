
with subtest("join: every version registers and sees the others online"):
    start_all()
    key = headscale.succeed("hs-authkey ci").strip()
    for p in PEERS:
        p.succeed(f"hs-join {key}")
        IPS[p.name] = p.succeed("tailscale ip -4").strip()
        got = p.succeed("tailscale version").splitlines()[0]
        assert got.startswith(VERSIONS[p.name]), f"{p.name} runs {got}, want {VERSIONS[p.name]}"
    for a, b in pairs():
        a.wait_until_succeeds(peer_is(b.name, ".Online"), timeout=T)
