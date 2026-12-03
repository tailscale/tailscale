
with subtest("magicdns: every pair resolves the peer's name"):
    for a, b in pairs():
        a.wait_until_succeeds(
            f"getent ahostsv4 {b.name}.tailnet | grep -w {IPS[b.name]}", timeout=T
        )
