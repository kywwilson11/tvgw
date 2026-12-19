"""The home-side wall in the namespace gateway, run on a kernel (design decision 140).

The wall is rendered by install.sh's own functions (test_virtual_rulesets.home_rendering) with WEB=on and
HOME_PORTS="tcp:445", ssh's set pinned to 22 whatever this machine's sshd says, and loaded in the `gw`
namespace beside the `direct` scenario's inet tvgw and the guard, as `tvgw home try` loads it. The
internet namespace stands for the home network: it reaches the gateway's uplink address directly. From
there ssh's port, HOME_PORTS' port and the page's port answer, and so does the home router's DHCP to the
gateway's client port; the gateway's other services (vnet.GW_SERVE's 8000/tcp and 5000/udp, and the
client port from any other source) are refused and counted by the wall's final drop; a connection opened
before the load lives through it; the gateway answers a ping. From the TV's side nothing changes: DNS,
DHCP and nginx answer, the guard refuses the rest, and the wall's counters stay still. After `nft delete
table inet tvgw_home` the home side reaches everything again.

Run as root on a Linux machine or VM (tests/virtual/README.md):

    sudo env PYTHONPATH=src python3 -m pytest -m virtual tests/virtual -q -p no:cacheprovider
"""

from __future__ import annotations

import contextlib
import re
import select
import subprocess

import pytest
import vnet
from test_virtual_guard import ALLOWED, TEMPLATE, render
from test_virtual_rulesets import home_rendering

pytestmark = pytest.mark.virtual

FINAL = "home: nothing else from outside the TV's side"
QUICK = {"timeout": "0.5"}  # a veth answers in microseconds: half a second of silence is a drop
# from the home side with the wall up: ssh's port, HOME_PORTS', the page's, and the router's DHCP answer
REACHED = (("tcp", 22, {}), ("tcp", 445, {}), ("tcp", 8443, {}), ("udp", 68, {"sport": "67"}))
# the gateway's other services, and DHCP's client port from any other source port
REFUSED = (("tcp", 8000, QUICK), ("udp", 5000, QUICK), ("udp", 68, QUICK))
# what the TV's side must still find refused, by inet tvgw and the guard
TV_CLOSED = [("tcp", port, QUICK) for port in (22, 445, 8443, 8000)] + [
    ("udp", 5000, QUICK),
    ("udp", 68, QUICK),
]


def home_counters(net) -> dict[str, int]:
    out = net.ns(net.gw, "nft", "-j", "list", "table", "inet", "tvgw_home").stdout
    return {comment: n for comment, (n, _) in vnet.counters(out).items()}


def from_home(net, probes) -> dict[tuple[str, int], str]:
    return {(kind, port): net.probe("wan", kind, vnet.GW_WLAN, port, **opts) for kind, port, opts in probes}


@pytest.fixture(scope="module")
def walled(net):
    """The direct scenario applied, the guard and then the wall loaded on top, canaries on ssh's,
    HOME_PORTS', the page's and DHCP's ports, and one connection from the home side opened before the
    wall went up. Undone afterwards: the next module finds the gateway as it was."""
    s = {"UPLINK": "direct", "BLOCK_QUIC": "yes", "STRICT_PORTS": "no", "DNSGATE": "count"}
    conf = vnet.render_conf(s)
    out = net.apply(net.gw, conf)
    assert out.returncode == 0, out.stderr
    guard = net.save("home/guard.nft", render(TEMPLATE.read_text(encoding="utf-8")))
    loaded = net.ns(net.gw, "nft", "-f", str(guard), check=False)
    assert loaded.returncode == 0, loaded.stderr
    text = home_rendering({"WEB": "on", "HOME_PORTS": "tcp:445"})
    text = re.sub(
        r"tcp dport \{[^}]*\} accept comment \"home: ssh\"",
        'tcp dport { 22 } accept comment "home: ssh"',
        text,
    )
    wall = net.save("home/home.nft", text)
    started = len(net.services)
    net.serve(net.gw, ["--tcp", "22,445,8443", "--udp", "67,68"])
    held = subprocess.Popen(
        net.agent_argv(net.wan, "probe", "hold", vnet.GW_WLAN, "8000"),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    assert held.stdout.readline().strip() == f"connected:{vnet.WAN_GW}"
    loaded = net.ns(net.gw, "nft", "-f", str(wall), check=False)
    assert loaded.returncode == 0, loaded.stderr
    yield {"conf": conf, "wall": wall, "held": held}
    held.kill()
    held.communicate(timeout=5)
    for proc, log in net.services[started:]:
        proc.terminate()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=10)
        getattr(log, "close", lambda: None)()
    del net.services[started:]
    for table in ("tvgw_home", "tvgw_guard"):
        net.ns(net.gw, "nft", "delete", "table", "inet", table, check=False)
    again = net.apply(net.gw, conf)  # inet tvgw back, whatever a test left
    assert again.returncode == 0, again.stderr


def test_from_home_ssh_home_ports_and_the_page_answer_and_the_rest_ends_at_the_final_drop(walled, net):
    before = home_counters(net)
    assert set(from_home(net, REACHED).values()) == {f"pass:{vnet.WAN_GW}"}
    assert set(from_home(net, REFUSED).values()) == {"drop"}
    assert home_counters(net)[FINAL] >= before[FINAL] + len(REFUSED)


def test_a_connection_open_before_the_load_lives_through_it(walled, net):
    """The kernel keeps an established connection through a new drop: why `tvgw home confirm` takes
    only a connection opened after the try for proof."""
    held = walled["held"]
    held.stdin.write("still here\n")
    held.stdin.flush()
    ready, _, _ = select.select([held.stdout], [], [], 5)
    assert ready and held.stdout.readline().strip() == "echo:still here"


def test_the_gateway_still_answers_a_ping_from_home(walled, net):
    assert net.probe("wan", "ping", vnet.GW_WLAN, 56) == "pass"


def test_from_the_tvs_side_everything_is_as_it_was_and_the_wall_counts_nothing(walled, net):
    before = home_counters(net)
    for kind, addr, port, opts, want in ALLOWED:
        assert net.probe("tv", kind, addr, port, **opts) == want, (kind, addr, port)
    seen = {(kind, port): net.probe("tv", kind, vnet.GW_TV, port, **opts) for kind, port, opts in TV_CLOSED}
    assert {k: v for k, v in seen.items() if v != "drop"} == {}
    assert home_counters(net) == before, "the wall counted traffic from the TV's side"


def test_with_the_table_deleted_the_home_side_reaches_everything_again(walled, net):
    net.ns(net.gw, "nft", "delete", "table", "inet", "tvgw_home")
    try:
        opened = [(kind, port, {}) for kind, port, _ in REFUSED]
        assert set(from_home(net, (*REACHED, *opened)).values()) == {f"pass:{vnet.WAN_GW}"}
    finally:
        loaded = net.ns(net.gw, "nft", "-f", str(walled["wall"]), check=False)
        assert loaded.returncode == 0, loaded.stderr
