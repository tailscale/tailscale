
with subtest("tcp: every pair moves a payload intact"):
    for p in PEERS:
        p.succeed("head -c 1M /dev/urandom > /tmp/blob")
    for a, b in pairs():
        a.wait_until_succeeds(echo_ok(b, ECHO_PORT), timeout=T)
        a.succeed(f"timeout 60 nc -N {IPS[b.name]} {ECHO_PORT} < /tmp/blob | cmp - /tmp/blob")
