"""The home-side wall on auto, run on a kernel: it counts, then closes with what was used kept open (design
decision 162). Then it is held to what listens now, and comes down when it cannot let ssh in (design decision
163).

tvgw.homeauto itself works on the `gw` namespace here, its commands run there, over install.sh's rendering
(test_virtual_rulesets.home_rendering) and beside the `direct` scenario's inet tvgw and the guard. The internet
namespace stands for the home network. On the gateway a process named sshd listens on 22, and a file share and
an odd program on ports of their own, each in a control group of its own as systemd would put it. The count has
run for 15 days when it starts, and the gateway was on for all of them.

Whether nftables can match the control group of the socket a packet is for turns on the kernel
(CONFIG_NFT_SOCKET), so the tests that depend on it ask this one and hold either way; the artifacts' homeauto/
folder says which way it went.
"""

from __future__ import annotations

import contextlib
import os
import re
import select
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest
import vnet
from test_virtual_guard import TEMPLATE, render
from test_virtual_home import QUICK, from_home
from test_virtual_rulesets import home_rendering

from tvgw import homeauto, homewall, ports, verify
from tvgw.config import Settings

pytestmark = pytest.mark.virtual

CGROUPS = Path(homewall.CGROUPS)
SLICE = "tvgwhome.slice"
SHARE = f"{SLICE}/share.service"
SSH, USED = ("tcp", 22, {}), [("tcp", 4450, {}), ("udp", 4451, {})]
# a program of this test's that nobody asked for, and one of the namespace gateway's (vnet.GW_SERVE)
UNUSED = [("tcp", 7100, QUICK), ("tcp", 8000, QUICK)]
ADDRESS = re.compile(r"\d+\.\d+\.\d+\.\d+|[0-9a-f]{1,4}:[0-9a-f:]*:[0-9a-f]{1,4}")
PASSED, REFUSED = {f"pass:{vnet.WAN_GW}"}, {"drop"}


class Gateway:
    """tvgw.homeauto's hands on the gateway's namespace, and the programs that listen in it."""

    def __init__(self, net, state: Path) -> None:
        self.net, self.programs = net, {}
        self.s = Settings(home_wall="auto", state_dir=str(state), tv_if=vnet.TV_IF, gw_ip=vnet.GW_TV)
        self.home = homewall.Home(
            spool=str(state / "changes.spool"),
            rules=str(state / "home.nft"),
            applied=str(state / "home.applied"),
            used=str(state / "home.used"),
            run=lambda argv, text: self.command(argv, text)[::2],
            look=lambda argv: self.command(argv)[1],
        )

    def command(self, argv: list[str], text: str | None = None) -> tuple[int, str, str]:
        # the network namespace alone: `ip netns exec` would hide /sys/fs/cgroup, where nft looks a path up
        inside = ["nsenter", f"--net=/run/netns/{self.net.gw}", *argv]
        try:
            out = subprocess.run(inside, input=text, capture_output=True, text=True, timeout=60)
        except FileNotFoundError:
            return 1, "", "no nsenter"
        return out.returncode, out.stdout, out.stderr

    def start(self, unit: str, *args: str, name: str = "program") -> None:
        """A program in `unit`'s control group, its process called `name`, listening when this returns."""
        group = CGROUPS / unit
        group.mkdir(parents=True, exist_ok=True)
        python = Path(self.s.state_dir) / name
        if not python.exists():
            python.symlink_to(os.path.realpath(sys.executable))
        argv = self.net.agent_argv(self.net.gw, "serve", *args)
        argv[argv.index(sys.executable)] = str(python)
        # in its group before it opens a socket: the kernel keeps the group a socket was opened in
        joined = ["sh", "-c", 'echo $$ >"$0"/cgroup.procs && exec "$@"', str(group), *argv]
        p = subprocess.Popen(joined, stdout=subprocess.PIPE, text=True, encoding="utf-8")
        self.programs.setdefault(unit, []).append(p)
        ready, _, _ = select.select([p.stdout], [], [], 15)
        assert ready and p.stdout.readline().strip() == "ready", f"{unit} did not start"

    def stop(self, unit: str) -> None:
        """Its processes end, and its control group with them, as when systemd stops a service."""
        for p in self.programs.pop(unit):
            p.kill()
            p.wait(timeout=10)
        for _ in range(50):  # the kernel lets go of a dead process a moment later
            with contextlib.suppress(OSError):
                return (CGROUPS / unit).rmdir()
            time.sleep(0.1)
        raise AssertionError(f"{unit}'s control group is still in use")

    def reboot(self) -> int:
        self.command(["nft", "delete", "table", "inet", homewall.TABLE])
        return homeauto.boot(self.s, self.home)

    def night(self, in_window: bool = True) -> tuple[int, bool]:
        return homeauto.night(self.s, self.home, in_window, lambda since: 14)

    def refresh(self) -> int:
        return homeauto.refresh(self.s, self.home, contextlib.nullcontext)

    def check(self) -> str:
        """What the 10-minute check says of the wall, after FAIL when it fails."""
        with pytest.MonkeyPatch.context() as m:
            m.setattr(homewall, "Home", lambda **kw: self.home)
            read = {homewall.APPLIED: Path(self.home.applied).read_text(encoding="utf-8")}.get
            c = verify.home_wall_check(self.s, self.home.look, read)
        if c.detail == verify.HOME_AUTO_DRIFTED:  # both listings, for whoever reads the run
            self.net.save("homeauto/drifted-loaded.txt", read(homewall.APPLIED))
            self.net.save("homeauto/drifted-live.txt", self.home.look(homeauto.LISTING))
        return c.detail if c.ok else f"FAIL {c.detail}"

    def table(self) -> str:
        return self.command(["nft", "-s", "list", "table", "inet", homewall.TABLE])[1]

    def asked(self) -> set[tuple[str, str]]:
        return set(homeauto.asked(self.home, time.time()) or ())

    def reached(self, *probes) -> set[str]:
        return set(from_home(self.net, probes).values())


def aged(count: homeauto.Count, days: int) -> homeauto.Count:
    day = ports.midnight(time.time() - days * homeauto.DAY)
    return replace(count, used=tuple(replace(u, day=day) for u in count.used))


@pytest.fixture(scope="module")
def gw(net, tmp_path_factory):
    """The gateway of the module's docstring, its wall loaded as an install or a start loads it."""
    conf = vnet.render_conf(
        {"UPLINK": "direct", "BLOCK_QUIC": "yes", "STRICT_PORTS": "no", "DNSGATE": "count"}
    )
    applied = net.apply(net.gw, conf)
    assert applied.returncode == 0, applied.stderr
    guard = net.save("homeauto/guard.nft", render(TEMPLATE.read_text(encoding="utf-8")))
    net.ns(net.gw, "nft", "-f", str(guard))
    state = tmp_path_factory.mktemp("homeauto")
    gateway = Gateway(net, state)
    (state / "home.nft").write_text(home_rendering({}), encoding="utf-8")
    homeauto.write_used(gateway.home, homeauto.Count(time.time() - 15 * homeauto.DAY))
    try:
        gateway.start(f"{SLICE}/ssh.service", "--tcp", "22", name="sshd")
        gateway.start(SHARE, "--tcp", "4450", "--udp", "4451")
        gateway.start(f"{SLICE}/odd.service", "--tcp", "7100")
        assert homeauto.boot(gateway.s, gateway.home) == 0
        yield gateway
    finally:
        for unit in list(gateway.programs):
            gateway.stop(unit)
        with contextlib.suppress(OSError):
            (CGROUPS / SLICE).rmdir()
        for table in (homewall.TABLE, "tvgw_guard"):
            net.ns(net.gw, "nft", "delete", "table", "inet", table, check=False)
        again = net.apply(net.gw, conf)  # inet tvgw back, whatever a test left
        assert again.returncode == 0, again.stderr


@pytest.fixture(scope="module")
def used(gw):
    """The home network asked for ssh and for the file share's two ports while the gateway counted."""
    assert gw.reached(SSH, *USED) == PASSED
    return gw


@pytest.fixture(scope="module")
def closed(used):
    """And then came the night, with an ssh connection open."""
    argv = used.net.agent_argv(used.net.wan, "probe", "hold", vnet.GW_WLAN, "22")
    held = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8")
    assert held.stdout.readline().strip() == f"connected:{vnet.WAN_GW}"
    used.held = held
    try:
        assert used.night() == (0, True)
        yield used
    finally:
        held.kill()
        held.communicate(timeout=5)


def test_while_it_counts_everything_answers_and_the_set_holds_the_ports_and_no_address(used):
    """ssh is accepted before the count, so it is not in it."""
    assert used.asked() == {("tcp", "4450"), ("udp", "4451")}
    table = used.table()
    assert not ADDRESS.search(table) and table.count("drop") == 1 and "home: invalid" in table


def test_a_restart_goes_on_counting_with_the_ports_it_had(used):
    assert used.night(in_window=False) == (0, False)
    today = ports.midnight(time.time())
    lines = [f"tcp 4450 {today:.0f} {SHARE}", f"udp 4451 {today:.0f} {SHARE}"]
    assert Path(used.home.used).read_text(encoding="utf-8").splitlines()[1:] == lines
    homeauto.write_used(used.home, aged(homeauto.read_used(used.home), days=3))
    assert used.reboot() == 0 and used.asked() == {("tcp", "4450"), ("udp", "4451")}
    assert used.reached(USED[0]) == PASSED  # asked for again: its 14 days begin again
    assert used.night(in_window=False) == (0, False)
    days = {u.port: u.day for u in homeauto.read_used(used.home).used}
    assert days == {"4450": today, "4451": ports.midnight(time.time() - 3 * homeauto.DAY)}


def test_after_the_night_ssh_and_what_was_used_answer_and_nothing_else_does(closed):
    assert closed.reached(SSH, *USED) == PASSED
    assert closed.reached(*UNUSED) == REFUSED
    assert ports.read_decided(closed.s.state_dir)[ports.HOME].value == ports.HOME_UP
    assert homeauto.asked(closed.home, time.time()) is None and not ADDRESS.search(closed.table())


def test_an_ssh_connection_open_before_the_wall_lives_through_it(closed):
    closed.held.stdin.write("still here\n")
    closed.held.stdin.flush()
    ready, _, _ = select.select([closed.held.stdout], [], [], 5)
    assert ready and closed.held.stdout.readline().strip() == "echo:still here"


def test_a_start_brings_the_wall_back_as_it_was_decided(closed):
    assert closed.reboot() == 0
    assert closed.reached(SSH, *USED) == PASSED and closed.reached(*UNUSED) == REFUSED


@pytest.mark.parametrize("port", [("tcp", 4460), ("udp", 4461)], ids=["a listening TCP", "a bound UDP"])
def test_a_program_that_opens_a_new_port_is_reached_there_when_the_kernel_tells_programs_apart(closed, port):
    """And when it does not, `tvgw home` says so, and the next night opens the port."""
    proto, number = port
    apart = "socket cgroupv2" in closed.table()
    went = f"{'tells' if apart else 'does not tell'} programs apart ({proto} {number})\n"
    closed.net.save(f"homeauto/kernel-{proto}.txt", f"{os.uname().release} {went}")
    closed.start(SHARE, f"--{proto}", str(number))
    assert closed.reached((proto, number, {} if apart else QUICK)) == (PASSED if apart else REFUSED)
    said = homeauto.state(closed.s, closed.home, lambda since: 14)
    assert (homeauto.NOT_APART in said) is not apart
    assert closed.night() == (0, False) and closed.reached((proto, number, {}), SSH) == PASSED


def test_a_program_that_was_started_again_is_found_by_the_next_night(closed):
    """Its control group is a new one, which a rule loaded before does not name whatever the kernel can do."""
    closed.stop(SHARE)
    closed.start(SHARE, "--tcp", "4470")
    assert closed.reached(("tcp", 4470, QUICK)) == REFUSED
    assert closed.night() == (0, False)
    assert closed.reached(("tcp", 4470, {}), SSH) == PASSED
    assert closed.reached(*UNUSED, ("tcp", 4450, QUICK)) <= {"drop"}


# ---- held to what listens now (design decision 163); each test goes on where the one before it ended ---------
FITS = "up, but for what was used"
SSHD = f"{SLICE}/ssh.service"


@pytest.mark.parametrize(
    ("unit", "name", "args", "moved", "found"),
    [
        (SSHD, "sshd", ["--tcp", "2222"], [("tcp", 2222)], homewall.SSH_SHUT),
        (
            SHARE,
            "program",
            ["--tcp", "4480", "--udp", "4481"],
            [("tcp", 4480), ("udp", 4481)],
            homewall.KEPT_SHUT,
        ),
    ],
    ids=["sshd", "a program that was used"],
)
def test_what_was_started_again_on_another_port_fails_the_check_and_is_let_in_by_a_refresh(
    closed, unit, name, args, moved, found
):
    """On either kernel: the rule for its control group names the one it had before."""
    assert closed.check() == FITS
    closed.stop(unit)
    closed.start(unit, *args, name=name)
    assert closed.reached(*((*pair, QUICK) for pair in moved)) == REFUSED
    assert closed.check() == f"FAIL {found}"
    assert closed.refresh() == 0 and closed.check() == FITS
    assert closed.reached(*((*pair, {}) for pair in moved)) == PASSED
    assert closed.reached(*UNUSED) == REFUSED


@pytest.mark.parametrize("port", [("tcp", 4490), ("udp", 4491)], ids=["a listening TCP", "a bound UDP"])
def test_the_check_follows_a_program_by_its_control_group_only_where_the_kernel_does(closed, port):
    """A second socket in the same group: reached and no finding, or refused and a finding. Never one alone."""
    proto, number = port
    apart = "socket cgroupv2" in closed.table()
    closed.start(SHARE, f"--{proto}", str(number))
    assert closed.reached((proto, number, {} if apart else QUICK)) == (PASSED if apart else REFUSED)
    assert closed.check() == (FITS if apart else f"FAIL {homewall.KEPT_SHUT}")
    assert closed.refresh() == 0 and closed.reached((proto, number, {})) == PASSED


def test_a_refused_program_is_named_by_the_night_without_an_address_and_opened_with_one_command(closed):
    assert closed.reached(UNUSED[0]) == REFUSED
    assert ("tcp", "7100") in homeauto.asked(closed.home, time.time(), homewall.REFUSED_SET)
    assert not ADDRESS.search(closed.table())
    assert closed.night(in_window=False) == (0, False)
    assert homeauto.refused_programs(closed.home)["odd.service"] == ports.midnight(time.time())
    assert homeauto.open_(closed.s, closed.home, contextlib.nullcontext, "odd") == 0
    assert closed.reached(("tcp", 7100, {})) == PASSED and closed.reached(UNUSED[1]) == REFUSED
    assert "odd.service" not in homeauto.refused_programs(closed.home) and closed.check() == FITS


def test_a_rendering_that_cannot_let_ssh_in_ends_in_the_form_that_refuses_nothing(closed, monkeypatch):
    real = homeauto.closing
    monkeypatch.setattr(
        homeauto, "closing", lambda *a: "".join(x for x in real(*a).splitlines(True) if "2222" not in x)
    )
    assert closed.refresh() == homewall.TOOK_DOWN
    assert closed.reached(("tcp", 2222, {}), ("tcp", 8000, {})) == PASSED
    assert homeauto.asked(closed.home, time.time()) is not None and closed.table().count("drop") == 1
    assert ports.read_decided(closed.s.state_dir)[ports.HOME].why == ports.TAKEN_DOWN
    assert closed.night() == (0, False) and closed.reached(("tcp", 8000, {})) == PASSED
