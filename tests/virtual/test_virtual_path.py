"""(path) What the firewall costs a packet of a connection already open, on a kernel.

Nearly every packet of the TV's is one of a connection already open, and what the gateway does for each is
the work that stands beside the TV's payload: the rules it crosses in every base chain on its way and the
sets it is looked up in. tests/unit/test_fwcheck.py counts those on the rules the apply renders. This
module runs the path itself: tvgw-apply's rules with the attention count loaded, in the gateway namespace,
and one UDP connection from the namespace TV to the internet side (pathbench.py), small datagrams one
after another in each direction and a few hundred round trips.

What it asserts is what a kernel alone can say and no clock decides: a connection is counted by the
attention table once, by its first packet, however many packets follow it, and the connection carries
them. What it measures it writes down and does not judge, since a shared runner's clock is no judge: the
time a packet takes going up and coming down, and the round trip, in `path/bench.txt` beside the other
artifacts, for whoever compares two runs on one machine.

The module leaves the gateway as the `direct` scenario of matrix.txt has it."""

from __future__ import annotations

import json
import os
import select
import subprocess
import sys

import pytest
import vnet

from tvgw import attention

pytestmark = pytest.mark.virtual

DIRECT = next(s for s in vnet.parse_matrix(vnet.MATRIX.read_text(encoding="utf-8")) if s.name == "direct")
LIVE = {**DIRECT.settings, "LIVE_READING": "on"}
REQUIRED = os.environ.get("TVGW_VIRTUAL_REQUIRED") == "1"
BENCH = vnet.HERE / "pathbench.py"
# a UDP port in no wall's list: with STRICT_PORTS=no a connection to it is counted as unusual and let through
PORT = 5001
PACKETS, ECHOES, ROUNDS = 50_000, 500, 3  # each direction, each round: a few seconds in all


def unable(why: str) -> None:
    if REQUIRED:
        pytest.fail(f"TVGW_VIRTUAL_REQUIRED=1 but {why}")
    pytest.skip(why)


def apply(net, settings: dict[str, str], tag: str) -> subprocess.CompletedProcess:
    out = net.apply(net.gw, vnet.render_conf(settings))
    net.save(f"path/apply-{tag}.log", out.stdout + out.stderr)
    assert out.returncode == 0, out.stderr
    return out


@pytest.fixture(scope="module")
def gw(net):
    """The gateway with the attention count loaded, and the far end of the connection on the internet side."""
    out = apply(net, LIVE, "live")
    far = log = None
    try:
        if "attention count table not loaded" in out.stderr:
            unable(f"this kernel does not load the attention table: {out.stderr.strip()[-300:]}")
        log = (net.artifacts / "path" / "far-end.log").open("w", encoding="utf-8")
        argv = [
            "ip",
            "netns",
            "exec",
            net.wan,
            sys.executable,
            "-I",
            str(BENCH),
            "serve",
            vnet.WEB,
            str(PORT),
        ]
        far = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=log, text=True, encoding="utf-8")
        ready, _, _ = select.select([far.stdout], [], [], 15)
        if not ready or far.stdout.readline().strip() != "ready":
            unable("the far end of the connection did not start (path/far-end.log)")
        yield net
    finally:
        if far is not None:
            far.kill()
            far.wait(timeout=5)
            far.stdout.close()
        if log is not None:
            log.close()
        apply(net, DIRECT.settings, "restore")
        assert net.ns(net.gw, "nft", "list", "table", "inet", attention.TABLE, check=False).returncode != 0


def run(net, packets: int, echoes: int) -> dict:
    """One connection from the namespace TV: `echoes` round trips, then `packets` datagrams each way."""
    argv = [sys.executable, "-I", str(BENCH), "run", vnet.WEB, str(PORT), str(packets), str(echoes)]
    return json.loads(net.ns(net.tv, *argv, timeout=120).stdout)


def counted(net) -> int:
    return net.counters().get(attention.RULES[attention.IDLE], (0, ""))[0]


def test_a_connection_is_counted_once_however_many_packets_follow_its_first(gw):
    """The TV's address is put in the screen-saver state's set by hand, as the holder would. The
    connection's first packet is counted; the two thousand after it, and those coming back, are packets
    of a connection already open, which the attention table's first rule lets out of its chain."""
    idle = attention.STATE_SETS[attention.IDLE]
    gw.ns(gw.gw, "nft", "add", "element", "inet", attention.TABLE, idle, f"{{ {vnet.TV_IP} timeout 1m }}")
    try:
        before = counted(gw)
        result = run(gw, 2000, 50)
        assert counted(gw) == before + 1
    finally:
        gw.ns(gw.gw, "nft", "flush", "set", "inet", attention.TABLE, idle, check=False)
    assert result["rtt_us"]["n"] >= 45  # the round trips came back: nothing of the connection was refused
    assert result["up"]["delivered"] > 0 and result["down"]["delivered"] > 0


def test_the_path_of_an_open_connection_is_timed_and_written_down(gw):
    rounds = [run(gw, PACKETS, ECHOES) for _ in range(ROUNDS)]
    best = {way: min(rounds, key=lambda r, way=way: r[way]["ns_per_packet"])[way] for way in ("up", "down")}
    trip = min((r["rtt_us"] for r in rounds), key=lambda t: t["p50"])
    nft = gw.ns(gw.gw, "nft", "--version", check=False).stdout.strip()
    lines = [
        f"# one UDP connection from the namespace TV, {vnet.variant_name(LIVE)}",
        f"# the best of {ROUNDS} rounds of {PACKETS} datagrams each way; kernel {os.uname().release}, {nft}",
        *(
            f"{way}: {best[way]['ns_per_packet']} ns a packet, {best[way]['delivered']} of {best[way]['sent']} delivered"
            for way in ("up", "down")
        ),
        f"round trip: {trip['p50']} us at the median, {trip['p99']} us at the 99th percentile, of {trip['n']}",
        *(f"round {n}: {json.dumps(r, sort_keys=True)}" for n, r in enumerate(rounds, 1)),
    ]
    gw.save("path/bench.txt", "\n".join(lines) + "\n")
    # the connection worked in every round; how fast is for a reader of the file, not for an assertion
    assert all(
        r["rtt_us"]["n"] > 0 and r["up"]["delivered"] > 0 and r["down"]["delivered"] > 0 for r in rounds
    )
