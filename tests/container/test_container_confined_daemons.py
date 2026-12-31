"""The five daemons on the packet path, each run without its sandbox and then under it, and each shown to do its
work both times (design decision 154).

A daemon that cannot start fails the `services` check. One that starts under a sandbox and does less than before
says nothing at all, so being alive proves nothing here: each run is driven, and judged by what it leaves behind,
a packet in a capture, an address in the gate's set, a connection counted, a hold put in and taken out. The
daemon must reach its ready state, its journal must be the same but for times and counts, and the journal of the
confined run may name no refusal.

The gateway is installed as in test_container_confined_jobs.py, with NAME_BINDING=count. The two units that are
off by default get the setting that turns them on, in the guest alone."""

from __future__ import annotations

import json
import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass

import ctr
import pytest
from ctr import GW_IP, TV_IP

pytestmark = pytest.mark.container

UNITS = ctr.ROOT / "deploy" / "systemd"
PCAPS = "/var/lib/tvgw/pcap"
INSTALLED = {"NAME_BINDING": "count"}
TUNNEL = (
    "tvgwtun"  # the VPN client's interface: a veth never brought up, so NetworkManager says nothing of it
)
STRANGER = "api.github.com"  # a name the TV never looks up, at an address no answer of the TV's named
DAY = 86400

# a drop-in under which a unit, with its sandbox and its account, only says what is mounted for it
MOUNTS = """[Service]
Type=oneshot
RemainAfterExit=no
Restart=no
ExecCondition=
ExecStartPre=
ExecStart=
ExecStop=
ExecStart=/bin/cat /proc/self/mountinfo
"""
KERNELS_OWN = re.compile(r"/(proc|sys|dev|tmp|var/tmp)(/|$)")  # the kernel's trees, and the unit's own /tmp

TV_HELLO = """
import socket, ssl, sys
address, name = sys.argv[1:]
unchecked = ssl._create_unverified_context()
with socket.create_connection((address, 443), 10) as s, unchecked.wrap_socket(s, server_hostname=name) as tls:
    tls.sendall(f"HEAD / HTTP/1.1\\r\\nHost: {name}\\r\\nConnection: close\\r\\n\\r\\n".encode()); tls.recv(100)
"""
# the live count judges no address it has not seen answered in its first 15 minutes (nametap.STARTUP_GRACE);
# with that wait at nothing, and the rest of the command as it ships, it asks the resolver now
NO_GRACE = f"""[Service]
ExecStart=
ExecStart={ctr.PYTHON} -c 'from tvgw import cli, nametap; nametap.STARTUP_GRACE = 0.0; raise SystemExit(cli.main(["names-tap"]))'
"""


def hello(gw: ctr.Gateway, address: str, name: str) -> None:
    gw.in_tv(shlex.join(["python3", "-I", "-c", TV_HELLO, address, name]), check=True)


def lookup(gw: ctr.Gateway) -> list[str]:
    """The addresses the gateway's resolver gives the TV for OUTSIDE."""
    addresses = gw.resolve(ctr.OUTSIDE, GW_IP, in_tv=True, timeout=10)
    assert addresses, f"the TV got no address for {ctr.OUTSIDE}"
    return addresses


# ---- each daemon's work: driven, then read from what it left ------------------------------------------


def captured(gw: ctr.Gateway) -> object:
    """The names in the hellos the capture's files hold, and who may read those files."""
    hello(gw, gw.outside_address(), ctr.OUTSIDE)
    fields = "-Y tls.handshake.type==1 -T fields -e tls.handshake.extensions_server_name"
    held = f"for f in {PCAPS}/*.pcap; do tshark -n -r $f {fields} 2>/dev/null; done | sort -u"
    ctr.poll(lambda: ctr.OUTSIDE in gw.sh(held, check=False).stdout, timeout=30)
    owners = gw.sh(f"stat -c '%a %U:%G' {PCAPS}/*.pcap | sort -u", check=False).stdout
    return gw.sh(held, check=False).stdout.split(), owners.strip()


def fed(gw: ctr.Gateway) -> object:
    """Whether the gate's set gained every address the TV was given, and for how long."""
    given = set(lookup(gw))
    held: dict[str, int] = {}

    def gained() -> bool:
        listing = json.loads(gw.sh("nft -j list set inet tvgw_gate resolved4").stdout)
        (found,) = (entry["set"] for entry in listing["nftables"] if "set" in entry)
        held.update({e["elem"]["val"]: e["elem"]["timeout"] for e in found.get("elem", [])})
        return given <= set(held)

    ctr.poll(gained, timeout=30)
    return given <= set(held), sorted(set(held.values()))


def counted(gw: ctr.Gateway) -> object:
    """What the live count's status says of a connection the TV's own lookup explains, and of one it does not,
    whose name the count asked the gateway's resolver for."""
    hello(gw, lookup(gw)[0], ctr.OUTSIDE)
    stranger = gw.sh(f"getent ahostsv4 {STRANGER} | awk 'NR == 1 {{ print $1 }}'").stdout.strip()
    hello(gw, stranger, STRANGER)
    stats: dict[str, int] = {}

    def settled() -> bool:
        stats.update(json.loads(gw.read("/run/tvgw-names/status.json"))["stats"])
        return bool(stats["asked"] and stats["bound"])

    ctr.poll(settled, timeout=40)
    mode = gw.sh("stat -c '%a %U:%G' /run/tvgw-names/status.json").stdout.strip()
    answered = stats["byname_same"] + stats["byname_named"]
    return {key: stats[key] for key in ("bound", "never", "asked", "ask_errors", "lost")}, answered, mode


def held_and_released(gw: ctr.Gateway) -> object:
    """Whether port 53 is held, and a period runs, with the tunnel up, once it is gone, and once it is back."""

    def holding() -> tuple[bool, bool]:
        held = gw.sh("nft list set inet tvgw_seal held").stdout
        return "53 timeout" in held, not gw.sh("test -e /run/tvgw/seal-since", check=False).returncode

    up = holding()
    gw.sh(
        f"ip link del {TUNNEL}; systemctl stop tvgw-vpnseal"
    )  # the client stops: this unit's stop runs first
    gone = holding()
    tunnel(gw)
    gw.sh("systemctl start tvgw-vpnseal")
    return up, gone, holding()


# ---- what each finds at its start ----------------------------------------------------------------------


def tunnel(gw: ctr.Gateway) -> None:
    gw.sh(f"ip link show {TUNNEL} || ip link add {TUNNEL} type veth peer name {TUNNEL}-far")


def no_capture(gw: ctr.Gateway) -> None:
    gw.sh(f"rm -f {PCAPS}/*.pcap")


def headers_mode(gw: ctr.Gateway) -> None:
    """The firewall hands the first packets of each connection to NFLOG, as CAPTURE_MODE=headers has it."""
    no_capture(gw)
    gw.write_settings({**INSTALLED, "CAPTURE_MODE": "headers"})
    gw.sh("systemctl restart tvgw", timeout=300)


def empty_set(gw: ctr.Gateway) -> None:
    gw.sh("nft flush set inet tvgw_gate resolved4")


def no_grace(gw: ctr.Gateway) -> None:
    gw.write("/etc/systemd/system/tvgw-names.service.d/no-grace.conf", NO_GRACE)


def beside_a_vpn(gw: ctr.Gateway) -> None:
    gw.write_settings({**INSTALLED, "VPN_DNS_SEAL": "on", "VPN_IF": TUNNEL})
    tunnel(gw)


@dataclass(frozen=True)
class Daemon:
    """A unit, what it finds, the journal's word that it is ready, its work, what that must leave, and the one
    path it may write."""

    unit: str
    prepare: Callable[[ctr.Gateway], None]
    ready: str
    work: Callable[[ctr.Gateway], object]
    leaves: object
    writes: str | None


CAPTURE = ([ctr.OUTSIDE], "640 tvgw-pcap:nogroup")
DAEMONS = {
    "the capture": Daemon("tvgw-pcap", no_capture, r"^Capturing on 'eth1'", captured, CAPTURE, PCAPS),
    "the DNS gate's feeder": Daemon(
        "tvgw-dnsgate", empty_set, r"^tcpdump: listening on eth1", fed, (True, [DAY]), None
    ),
    "the live name count": Daemon(
        "tvgw-names",
        no_grace,
        r"^tvgw names-tap: counting;",
        counted,
        ({"bound": 1, "never": 1, "asked": 1, "ask_errors": 0, "lost": 0}, 1, "640 root:root"),
        "/run/tvgw-names",
    ),
    "the headers capture": Daemon(
        "tvgw-pcap-headers", headers_mode, r"^Capturing on 'nflog:7'", captured, CAPTURE, PCAPS
    ),
    # last: its stop holds this computer's own lookups, which the others' work needs
    "the seal beside a VPN": Daemon(
        "tvgw-vpnseal",
        beside_a_vpn,
        r"^Finished tvgw-vpnseal",
        held_and_released,
        ((False, False), (True, True), (False, False)),
        "/run/tvgw",
    ),
}


@dataclass(frozen=True)
class Run:
    """One run of a daemon, from its start to its stop: all of it must be the same with the sandbox and without."""

    result: str
    said: tuple[str, ...]
    left: object


@pytest.fixture(scope="module")
def gw(gateway) -> ctr.Gateway:
    """An installed gateway with a TV behind it, and no timer to start anything beside the daemon under test."""
    gateway.keep("settings.conf", gateway.write_settings(INSTALLED))
    gateway.add_tv()
    gateway.sh("tvgw adguard install")
    for stage, passes in (("bringup", (0,)), ("apply", (0, 76))):
        out = gateway.installer(stage)
        assert out.returncode in passes, (out.stdout + out.stderr)[-2000:]
    assert gateway.lease()["ip"] == TV_IP
    gateway.sh("systemctl stop 'tvgw-*.timer'")
    assert ctr.poll(lambda: bool(gateway.resolve(ctr.OUTSIDE, GW_IP, in_tv=True)), timeout=60)
    return gateway


def counts_aside(said: str) -> tuple[str, ...]:
    """A daemon's journal less its times, its process ids and its counts of packets, which TCP decides; in no
    order, since a daemon and the program it started write to it at once."""
    lines = (re.sub(r"\d+(\.\d+)*", "N", line) for line in ctr.timeless(said))
    return tuple(sorted(line.replace("packets", "packet") for line in lines))


def run(gw: ctr.Gateway, daemon: Daemon, unit_text: str) -> Run:
    """One run of `daemon` under `unit_text`: started, ready, at work, stopped."""
    unit = f"{daemon.unit}.service"
    # and systemd's count of its recent starts forgotten: the seal's work alone starts it twice in a run
    gw.sh(f"systemctl stop {unit}; systemctl reset-failed {unit}", check=False)
    daemon.prepare(gw)
    gw.write(f"/etc/systemd/system/{unit}", unit_text)
    since = gw.sh("systemctl daemon-reload; journalctl --sync; date +%s.%N").stdout.strip()
    journal = f"journalctl --sync; journalctl -u {unit} -o cat --no-pager --since @{since}"
    gw.sh(f"systemctl restart {unit}", check=False)
    ready = ctr.poll(lambda: bool(re.search(daemon.ready, gw.sh(journal).stdout, re.MULTILINE)), timeout=60)
    left = daemon.work(gw) if ready is not None else "never ready"
    result = gw.sh(f"systemctl show {unit} -p ActiveState -p NRestarts -p Result").stdout
    gw.sh(f"systemctl stop {unit}")
    said = gw.sh(journal).stdout
    gw.keep(f"{daemon.unit}.txt", f"{unit_text}\n---\n{said}\n---\n{result}{left}\n")
    return Run(result, counts_aside(said), left)


@pytest.mark.parametrize("daemon", DAEMONS.values(), ids=DAEMONS)
def test_a_daemon_does_under_its_sandbox_what_it_does_without_one(gw, daemon):
    shipped = (UNITS / f"{daemon.unit}.service").read_text(encoding="utf-8")
    bare = run(gw, daemon, ctr.unconfined(shipped))
    assert bare.left == daemon.leaves, "\n".join(bare.said)
    assert {"ActiveState=active", "NRestarts=0"} <= set(bare.result.split())
    confined = run(gw, daemon, shipped)
    assert not [line for line in confined.said if ctr.REFUSED.search(line)]
    assert confined == bare


@pytest.mark.parametrize("daemon", DAEMONS.values(), ids=DAEMONS)
def test_a_daemon_may_write_its_own_directory_and_nothing_else(gw, daemon):
    """ProtectSystem=strict alone left all of /run writable, the firewall's records and the locks with it, in
    every unit whose /proc is its own: nothing refused shows it, so the mounts are read."""
    dropin = f"/etc/systemd/system/{daemon.unit}.service.d/zz-mounts.conf"
    gw.sh(f"systemctl stop {daemon.unit}")
    gw.write(dropin, MOUNTS)
    since = gw.sh("systemctl daemon-reload; journalctl --sync; date +%s.%N").stdout.strip()
    gw.sh(f"systemctl start {daemon.unit}")
    said = gw.sh(f"journalctl --sync; journalctl -u {daemon.unit} -o cat --no-pager --since @{since}").stdout
    gw.sh(f"rm {dropin}; systemctl daemon-reload")
    mounts = re.findall(r"^\d+ \d+ \d+:\d+ \S+ (\S+) (r[ow])\b", said, re.MULTILINE)
    assert ("/", "ro") in mounts, said
    writable = {path for path, mode in mounts if mode == "rw" and not KERNELS_OWN.match(path)}
    assert writable == ({daemon.writes} if daemon.writes else set())
