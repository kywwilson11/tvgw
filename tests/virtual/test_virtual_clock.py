"""(ports) The clock port narrowed, on a kernel (design decision 71).

Over the `direct` scenario this module applies CLOCK_PORT=none and probes UDP 123 from the TV: it is
refused, the closing rule counts it and `walls.read_live` (what `tvgw refused` reads) counts it from the
kernel's own listing, while the web and every other row still pass. With the port open, its rule counts
the TV's NTP, and while that count holds a request since the last apply the same setting keeps the port
open and says so (design decision 146). `resolved`,
retired with the hold of DNS answers (design decision 148), is read as the default. The module applies the scenario
again when it ends, so the next module finds the gateway as the apply leaves it.

Run as root on a Linux machine or VM (tests/virtual/README.md):

    sudo env PYTHONPATH=src python3 -m pytest -m virtual tests/virtual -q -p no:cacheprovider
"""

from __future__ import annotations

import sys

import pytest
import vnet

pytestmark = pytest.mark.virtual

DIRECT = {"UPLINK": "direct", "BLOCK_QUIC": "yes", "STRICT_PORTS": "no", "DNSGATE": "count"}
PASS = f"pass:{vnet.GW_WLAN}"
CLOSED = "clock port: closed, NTP to no server"
OPEN = "NTP from the TV, let through"


def conf(**more: str) -> str:
    return vnet.render_conf({**DIRECT, **more})


def ntp(net, target: str) -> str:
    return net.probe("tv", "udp", target, 123)


def zero_count(net, clock) -> None:
    """An apply with the port open writes its rule again, so the TV's NTP of earlier modules, which would
    hold a closing apply back as it must, leaves the count."""
    out = net.apply(net.gw, conf(), script=clock)
    assert out.returncode == 0, out.stderr


@pytest.fixture(scope="module")
def clock(net):
    """A copy of the script whose `tvgw` is a shim running this checkout's, as the gateway's runs: the apply
    asks it for the profile's rule and for the record of the TV's NTP (none here: the sandbox's state
    directory holds no store, so the record says nothing and the live count decides). The scenario is applied again at the end."""
    shim = net.sandbox / "tvgw-clock-shim"
    shim.write_text(
        f'#!/bin/bash\nexec "{sys.executable}" -m tvgw --conf /etc/tvgw/tvgw.conf "$@"\n', encoding="utf-8"
    )
    shim.chmod(0o755)
    text = vnet.APPLY.read_text(encoding="utf-8")
    assert text.count("\nTVGW=/usr/local/bin/tvgw\n") == 1
    text = text.replace("\nTVGW=/usr/local/bin/tvgw\n", f"\nTVGW={shim}\n")
    script = net.sandbox / "tvgw-apply-clock"
    script.write_text(text, encoding="utf-8")
    yield script
    out = net.apply(net.gw, conf())
    assert out.returncode == 0, out.stderr


def test_none_refuses_the_tvs_ntp_and_counts_it_and_nothing_else_changes(net, clock):
    zero_count(net, clock)
    out = net.apply(net.gw, conf(CLOCK_PORT="none"), script=clock)
    assert out.returncode == 0, out.stderr
    assert "the clock port stays open" not in out.stderr
    before = net.counters()
    assert ntp(net, vnet.WEB) == "reject"
    assert net.probe("tv", "tcp", vnet.WEB, 443) == PASS
    assert net.probe("tv", "tcp", vnet.WEB, 80) == PASS
    ticked = vnet.ticked(before, net.counters())
    assert ticked.get(CLOSED, 0) >= 1, ticked
    # what `tvgw refused` reads: the kernel's own listing, through the same parser verify uses
    walls = pytest.importorskip("tvgw.walls")

    def run(cmd: list[str]) -> tuple[int, str]:
        done = net.ns(net.gw, *cmd, check=False)
        return done.returncode, done.stdout

    reading = walls.read_live(0, 1, run=run, read=lambda p: "", mtime=lambda p: None, journal=lambda s: [])
    assert reading.counters_read and reading.live.get(CLOSED, 0) >= 1
    # the rule that lets it through is gone with the open port
    assert OPEN not in net.ns(net.gw, "nft", "list", "table", "inet", "tvgw").stdout


def test_the_open_port_counts_the_tvs_ntp_and_none_stays_open_while_it_holds_a_request(net, clock):
    zero_count(net, clock)
    before = net.counters()
    assert ntp(net, vnet.WEB) == PASS  # the open rule's count now holds it
    assert ntp(net, vnet.BLOCKED) == "reject"  # a manual block refuses it before the clock port's rule
    assert vnet.ticked(before, net.counters()).get(OPEN, 0) == 1
    out = net.apply(net.gw, conf(CLOCK_PORT="none"), script=clock)
    assert out.returncode == 0, out.stderr
    assert "the clock port stays open" in out.stderr and "1 NTP request(s)" in out.stderr
    assert ntp(net, vnet.WEB) == PASS
    assert CLOSED not in net.ns(net.gw, "nft", "list", "table", "inet", "tvgw").stdout


def test_the_retired_resolved_is_read_as_the_default_and_the_port_stays_open(net, clock):
    out = net.apply(net.gw, conf(CLOCK_PORT="resolved"), script=clock)
    assert out.returncode == 0, out.stderr
    assert "CLOCK_PORT=resolved was removed (design decision 148)" in out.stderr
    assert OPEN in net.ns(net.gw, "nft", "list", "table", "inet", "tvgw").stdout
    assert ntp(net, vnet.WEB) == PASS


def test_without_a_tvgw_to_read_the_record_the_port_stays_open(net, clock):
    """The script as it ships, with no /usr/local/bin/tvgw on this machine: nothing can say the TV does
    without NTP, so none is held back and said."""
    zero_count(net, clock)
    out = net.apply(net.gw, conf(CLOCK_PORT="none"))
    assert out.returncode == 0, out.stderr
    assert "could not be read" in out.stderr and ntp(net, vnet.WEB) == PASS


def test_any_after_a_narrowing_opens_the_port_again(net, clock):
    zero_count(net, clock)
    assert net.apply(net.gw, conf(CLOCK_PORT="none"), script=clock).returncode == 0
    assert ntp(net, vnet.WEB) == "reject"
    assert net.apply(net.gw, conf()).returncode == 0
    assert ntp(net, vnet.WEB) == PASS
