
with subtest("policy: a live ACL change reaches every version"):
    headscale.succeed(f"headscale policy set {ECHO_ONLY}")
    for a, b in pairs():
        a.wait_until_fails(echo_ok(b, OTHER_PORT), timeout=T)
        # The echo port still passes, so it's the filter and not an outage.
        a.succeed(echo_ok(b, ECHO_PORT))
    # Later scenarios expect allow-all.
    headscale.succeed(f"headscale policy set {ALLOW_ALL}")
    for a, b in pairs():
        a.wait_until_succeeds(echo_ok(b, OTHER_PORT), timeout=T)
