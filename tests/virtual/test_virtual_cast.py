"""(cast) The cast door in the namespace gateway (design decision 126), proven on a kernel.

The `direct` scenario is applied with CAST=airplay and the guard loaded over it with its cast lines, as
install.sh renders it then. The internet side's home host (LAN_HOST, a private address) stands for a
phone: it connects to the gateway's uplink address on TCP 7000 and reaches a listener in the TV's
namespace. The TV's UDP to it is refused before that connection, arrives with the gateway's uplink
address as its source while the phone holds it, and is refused again once the set's entry is gone. The
TV's TCP to it is refused throughout. With CAST=off the phone's connection reaches nothing.

The phone sits behind the uplink's router here, so table 100's default route already leads to it and the
apply adds no route of its own.

Run as root on a Linux machine or VM (tests/virtual/README.md):

    sudo env PYTHONPATH=src python3 -m pytest -m virtual tests/virtual -q -p no:cacheprovider
"""

from __future__ import annotations

import contextlib
import subprocess

import pytest
import vnet

pytestmark = pytest.mark.virtual

TEMPLATE = vnet.ROOT / "deploy" / "nftables" / "guard.nft.template"
PHONE = vnet.LAN_HOST  # a private address on the internet side, which serves UDP 5000 and TCP 8000
SETTINGS = {"UPLINK": "direct", "BLOCK_QUIC": "yes", "STRICT_PORTS": "no", "DNSGATE": "count"}


def render(cast: bool) -> str:
    """The guard as install.sh's render_guard makes it, with the cast lines kept or left out."""
    lines = []
    for line in TEMPLATE.read_text(encoding="utf-8").splitlines(keepends=True):
        if line.startswith("#@cast "):
            if not cast:
                continue
            line = line.removeprefix("#@cast ")
        lines.append(line)
    return (
        "".join(lines)
        .replace("__TV_IF__", vnet.TV_IF)
        .replace("__TV_NET__", "10.10.10.0/24")
        .replace("__GW_IP__", vnet.GW_TV)
    )


def load(net, cast: str) -> None:
    conf = vnet.render_conf({**SETTINGS, "CAST": cast})
    out = net.apply(net.gw, conf)
    assert out.returncode == 0, out.stderr
    guard = net.save(f"cast/guard-{cast}.nft", render(cast == "airplay"))
    loaded = net.ns(net.gw, "nft", "-f", str(guard), check=False)
    assert loaded.returncode == 0, loaded.stderr


def forget(net) -> None:
    """The set's entries gone, in both tables, as 60 seconds without a packet would leave them."""
    for table in ("tvgw", "tvgw_guard"):
        net.ns(net.gw, "nft", "flush", "set", "inet", table, "cast_peers", check=False)


def phone_casts(net) -> str:
    return net.probe("wan", "tcp", vnet.GW_WLAN, 7000, src=PHONE)


def tv_udp(net) -> str:
    return net.probe("tv", "udp", PHONE, 5000, timeout="1")


def tv_tcp(net) -> str:
    return net.probe("tv", "tcp", PHONE, 8000, timeout="1")


@pytest.fixture(scope="module")
def door(net):
    """A listener on the TV's port 7000 for this module, and the gateway as it was afterwards."""
    started = len(net.services)
    net.serve(net.tv, ["--tcp", "7000"])
    yield
    for proc, log in net.services[started:]:
        proc.terminate()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=10)
        getattr(log, "close", lambda: None)()
    del net.services[started:]
    net.ns(net.gw, "nft", "delete", "table", "inet", "tvgw_guard", check=False)
    again = net.apply(net.gw, vnet.render_conf(SETTINGS))
    assert again.returncode == 0, again.stderr


def test_the_phone_reaches_the_tv_and_the_tv_answers_it_by_udp_alone_while_it_holds_its_connection(door, net):
    load(net, "airplay")
    forget(net)
    assert not tv_udp(net).startswith("pass"), "the TV's UDP reached the phone before any cast"
    assert not tv_tcp(net).startswith("pass")
    assert phone_casts(net) == f"pass:{PHONE}", "the phone's AirPlay connection did not reach the TV"
    assert tv_udp(net) == f"pass:{vnet.GW_WLAN}", "the TV's timing did not reach the phone as the gateway"
    assert not tv_tcp(net).startswith("pass"), "the TV opened TCP to a casting phone"
    forget(net)
    assert not tv_udp(net).startswith("pass"), "the TV's UDP reached the phone after its entry was gone"
    assert not tv_tcp(net).startswith("pass")


def test_with_the_door_shut_the_phone_reaches_nothing(door, net):
    load(net, "off")
    forget(net)
    assert not phone_casts(net).startswith("pass")
    assert not tv_udp(net).startswith("pass")
    assert not tv_tcp(net).startswith("pass")
