import datetime
import itertools

# How long a wait may take. Waits retry once a second.
T = datetime.timedelta(seconds=120)

PEERS: list[QemuMachine] = [main, unstable, stable]
# Tailnet IPv4 by node name, filled by join.py.
IPS: dict[str, str] = {}


def pairs() -> list[tuple[QemuMachine, QemuMachine]]:
    """Every ordered pair, so each version both dials and is dialled by each other one."""
    return list(itertools.permutations(PEERS, 2))


def peer_is(name: str, cond: str) -> str:
    """Shell check that the jq condition COND holds for peer NAME in `tailscale status`."""
    return f"tailscale status --json | jq -e '.Peer[] | select(.HostName == \"{name}\") | {cond}'"


def echo_ok(to: QemuMachine, port: int) -> str:
    """Shell check that the echo service of TO on PORT answers over the tailnet."""
    # `timeout`, not `nc -w`: an echo that never closes must fail.
    return f"echo hi | timeout 10 nc -N {IPS[to.name]} {port} | grep -x hi"
