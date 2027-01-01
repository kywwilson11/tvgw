"""(home) The home-side wall on auto (design decision 162): tvgw.homeauto against a computer whose nft, ss and
sshd are stood in for, and whose kernel's set is a dict. The two renderings and the two checks before a load,
what the count keeps and forgets, the decision, and the night, the start and the person's `off` that each load
one of the two. Then (design decision 163) what the 10-minute check finds of a loaded wall, the refresh that
mends it or takes it down, and the programs it refused. tests/virtual/test_virtual_homeauto.py runs the same on a kernel."""

import contextlib
import json
import os
import re
import sqlite3
import time
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
import test_homewall
import test_wallnight
from test_homewall import PREFIX, TEMPLATE

from tvgw import (
    cli,
    db,
    forget,
    guard,
    homeauto,
    homewall,
    ledger,
    ports,
    setup,
    since,
    status,
    updates,
    verify,
    wallnight,
)
from tvgw.config import Settings
from tvgw.homeauto import COUNT_DAYS, DAY, Count, Kept, Used

NOW = 1_765_000_000.0


def midnight(t: float) -> float:
    """ports.midnight in conftest's zone, also while the tests are collected, before it is set."""
    day = datetime.fromtimestamp(t, ZoneInfo("America/Chicago"))
    return day.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()


TODAY = midnight(NOW)
BASE = "\n".join(
    ["add table inet tvgw_home", *(PREFIX + r for r in test_homewall.wanted(False, False, "", ""))]
)
SHARE, SSH = "system.slice/smbd.service", "system.slice/ssh.service"
SESSION = "/user.slice/user-1000.slice/session-2.scope"
LIST = ["nft", "-s", "-t", "list", "table", "inet", "tvgw_home"]
LONG_AGO = NOW - 15 * DAY
UP = ports.Decided(ports.HOME_UP, NOW - DAY, ports.COUNTED)
BY_HAND = ports.Decided(ports.HOME_OPEN, midnight(NOW - DAY), ports.BY_HAND)
OVER = replace(BY_HAND, since=NOW - 31 * DAY)  # the 30 days have passed


def rules(text: str) -> list[str]:
    return [line.removeprefix(PREFIX) for line in text.splitlines() if line.startswith(PREFIX)]


class Computer:
    """A gateway on auto: `listens` holds (program, control group, protocol, local address, port), `asked` and
    `refused` the kernel's sets, None without one, and `loaded` the text nft took last."""

    def __init__(self, tmp_path: Path) -> None:
        self.dir = tmp_path
        self.s = Settings(home_wall="auto", state_dir=str(tmp_path))
        self.listens = [
            ("sshd", f"/{SSH}", "tcp", "0.0.0.0", 22),
            ("smbd", f"/{SHARE}", "tcp", "0.0.0.0", 445),
            ("odd", "/system.slice/odd.service", "tcp", "0.0.0.0", 7100),
        ]
        self.sshd_t = "port 22\naddressfamily any\n"
        self.asked: dict[tuple[str, int], float] | None = None
        self.refused: dict[tuple[str, int], float] | None = None
        self.loaded = ""
        self.groups: dict[str, str] = {}  # the control groups the loaded rules name, by their numbers then
        self.busy = False  # another install holds the lock
        self.refuses = "\0"  # nft refuses a text that holds this
        self.breaks = "\0"  # and fails to load one that holds this
        self.now, self.days, self.said = NOW, 14, []
        for program in (SHARE, SSH):
            (tmp_path / "cgroup" / program).mkdir(parents=True)
        (tmp_path / "home.nft").write_text(BASE, encoding="utf-8")
        self.home = homewall.Home(
            spool=str(tmp_path / "changes.spool"),
            rules=str(tmp_path / "home.nft"),
            tried=str(tmp_path / "home.tried"),
            confirmed=str(tmp_path / "home.confirmed"),
            applied=str(tmp_path / "home.applied"),
            used=str(tmp_path / "home.used"),
            cgroups=str(tmp_path / "cgroup"),
            proc=str(tmp_path / "proc"),
            run=self.run,
            look=self.look,
            clock=lambda: self.now,
        )

    def run(self, argv, text):
        line = " ".join(argv)
        if line == "nft -c -f -":
            return (1, "no such thing") if self.refuses in text else (0, "")
        if line == "nft -f -":
            if self.breaks in text:
                return 1, "busy"
            self.loaded = text
            self.groups = {p: self.number(p) for p in re.findall(r'cgroupv2 level \d+ "(.*?)"', text)}
            if "delete set inet tvgw_home asked" in text:
                self.asked, self.refused = None, self.refused or {}
            else:
                self.refused = None
                back = re.findall(r"(tcp|udp) \. (\d+) timeout 14d expires (\d+)s", text)
                old = self.asked or {}
                self.asked = old | {
                    (p, int(n)): self.now - COUNT_DAYS * DAY + int(left) for p, n, left in back
                }
        elif line.startswith("nft flush set"):
            setattr(self, argv[-1], {})
        elif line.startswith("nft delete table"):
            self.loaded, self.asked, self.refused = "", None, None
        return 0, ""

    def number(self, program: str) -> str:
        """A control group's, which one made again under the same name does not have."""
        path = self.dir / "cgroup" / program
        return str(path.stat().st_ino) if path.exists() else ""

    def restart(self, program: str) -> None:
        """The old group stays on disk under a name of its own, so that no group made later gets its number:
        the kernel hands a control group's number out once, and a file system may hand a directory's out
        again."""
        old = self.dir / "cgroup" / program
        self.restarts = getattr(self, "restarts", 0) + 1
        old.rename(old.with_name(f"gone{self.restarts}"))
        old.mkdir()

    def look(self, argv):
        line = " ".join(argv)
        if line == "sshd -T":
            return self.sshd_t
        if line == "ss -H -tulpn":
            return "".join(self.socket(pid, *row) for pid, row in enumerate(self.listens, 100))
        if line.startswith("nft -j list set inet tvgw_home "):
            held = getattr(self, argv[-1])
            return "" if held is None else self.as_json(held)
        assert line == "nft -s -t list table inet tvgw_home"
        listed = [f"\t\t{rule}" for rule in rules(self.loaded)]
        for (
            program,
            number,
        ) in self.groups.items():  # by its name only while that is still the group it matches
            if self.number(program) != number:
                listed = [rule.replace(f'"{program}"', number) for rule in listed]
        listed.insert(0, "\tset refused {" if self.asked is None else "\tset asked {")
        return "\n".join(["table inet tvgw_home {", *listed, "}\n"]) if self.loaded else ""

    def socket(self, pid: int, program, cgroup, proto, address, port) -> str:
        (self.dir / "proc" / str(pid)).mkdir(parents=True, exist_ok=True)
        (self.dir / "proc" / str(pid) / "cgroup").write_text(f"0::{cgroup}\n", encoding="utf-8")
        held = f'users:(("{program}",pid={pid},fd=3))' if program else ""
        return f"{proto} LISTEN 0 50 {address}:{port} 0.0.0.0:* {held}\n"

    def as_json(self, held) -> str:
        elem = [
            {"elem": {"val": {"concat": [proto, port]}, "expires": int(COUNT_DAYS * DAY - (self.now - last))}}
            for (proto, port), last in held.items()
        ]
        return json.dumps({"nftables": [{"metainfo": {}}, {"set": {"name": "asked", "elem": elem}}]})

    def night(self, in_window: bool = True) -> tuple[int, bool]:
        return homeauto.night(self.s, self.home, in_window, lambda since: self.days, self.said.append)

    def counted(self, *used: Used, since: float = LONG_AGO, decided: ports.Decided | None = None) -> None:
        homeauto.write_used(self.home, Count(since, used))
        ports.put_decided(self.s.state_dir, ports.HOME, decided)

    def used(self) -> Count:
        return homeauto.read_used(self.home)

    def decided(self) -> ports.Decided | None:
        return ports.read_decided(self.s.state_dir).get(ports.HOME)

    def form(self) -> str:
        return "" if not self.loaded else "counting" if self.asked is not None else "closed"

    @contextlib.contextmanager
    def lock(self):
        if self.busy:
            raise setup.InstallBusy("another install is running")
        yield

    def refresh(self, **how) -> int:
        return homeauto.refresh(self.s, self.home, self.lock, **how)

    def open(self, what: str) -> int:
        return homeauto.open_(self.s, self.home, self.lock, what)

    def check(self) -> verify.Check:
        """The 10-minute check's finding."""
        files = {homewall.APPLIED: self.home.applied}
        read = lambda path: verify.read_file(files[path])  # noqa: E731
        with pytest.MonkeyPatch.context() as m:
            m.setattr(homewall, "Home", lambda **k: self.home)
            return verify.home_wall_check(self.s, self.look, read)

    def state(self) -> list[str]:
        return homeauto.state(self.s, self.home, lambda since: self.days)


@pytest.fixture
def pc(tmp_path) -> Computer:
    return Computer(tmp_path)


def heard(program: str, cgroup: str, proto: str, port: str) -> guard.Heard:
    return guard.Heard(None, proto, port, "", program, cgroup)


# ---- the two renderings --------------------------------------------------------------------------------


def test_both_forms_differ_from_the_owners_wall_in_its_last_rule_alone():
    assert TEMPLATE.rstrip().splitlines()[-1] == homeauto.FINAL


def test_the_counting_form_refuses_nothing_and_keeps_a_protocol_and_a_port_only():
    text = homeauto.counting(BASE)
    *same, asked_for, last = rules(text)
    assert same == rules(BASE)[:-1]
    assert asked_for == (
        'meta l4proto { tcp, udp } update @asked { meta l4proto . th dport } comment "home: asked for"'
    )
    assert last.startswith("counter accept ")
    assert [r for r in rules(text) if "drop" in r] == [
        'ct state invalid counter drop comment "home: invalid"'
    ]
    assert "{ type inet_proto . inet_service; flags dynamic,timeout; timeout 14d; size 131072; }" in text


@pytest.mark.parametrize("base", ["", BASE + "\n" + PREFIX + "accept", BASE.replace("counter drop", "drop")])
def test_a_rendering_that_does_not_end_as_the_installer_writes_it_gives_neither_form(pc, base):
    for form in (homeauto.counting, lambda text: homeauto.closing(text, (), {"22"})):
        with pytest.raises(ValueError, match="does not end with the wall's last rule"):
            form(base)
    (pc.dir / "home.nft").write_text(base, encoding="utf-8")
    pc.counted()
    assert pc.night() == (1, False) and pc.form() == ""


@pytest.mark.parametrize("age", [0, 1, 13])
def test_a_day_put_back_in_the_set_is_read_back_as_the_same_day(pc, age):
    used = Used("tcp", "445", SHARE, midnight(NOW - age * DAY))
    pc.run(["nft", "-f", "-"], homeauto.counting(BASE, [used], NOW))
    found = homeauto.asked(pc.home, NOW)
    assert list(found) == [("tcp", "445")] and midnight(found["tcp", "445"]) == used.day


@pytest.mark.parametrize("day", [0.0, NOW - 15 * DAY], ids=["forgotten", "too long ago"])
def test_a_day_that_says_nothing_any_more_is_not_put_back(day):
    assert "add element" not in homeauto.counting(BASE, [Used("tcp", "445", SHARE, day)], NOW)


KEPT = [
    Kept("", frozenset({("tcp", "2049")})),
    Kept(SHARE, frozenset({("tcp", "445"), ("udp", "138"), ("udp", "137"), ("tcp", "22")})),
    Kept(SSH, frozenset({("tcp", "22")})),
]


@pytest.mark.parametrize("apart", [(), (SHARE, SSH)], ids=["ports alone", "and the programs"])
def test_the_closing_form_is_the_wall_with_ssh_and_what_is_kept_before_its_last_rule(apart):
    """A port that is open already gets no second rule, and ssh's are first."""
    text = homeauto.closing(BASE, KEPT, {"22", "2222"}, apart)
    group = 'socket cgroupv2 level 2 "{}" accept comment "home: {}"'
    wanted = [
        *rules(BASE)[:-1],
        'tcp dport { 2222 } accept comment "home: ssh"',
        'tcp dport { 2049 } accept comment "home: the system itself"',
        'tcp dport { 445 } accept comment "home: smbd.service"',
        'udp dport { 137, 138 } accept comment "home: smbd.service"',
        *([group.format(SHARE, "smbd.service"), group.format(SSH, "ssh")] if apart else []),
        'meta l4proto { tcp, udp } update @refused { meta l4proto . th dport } comment "home: refused"',
        rules(BASE)[-1],
    ]
    assert rules(text) == wanted
    for form, gone in ((text, "asked"), (homeauto.counting(BASE), "refused")):  # each without the other's set
        added, deleted = (form.index(f"{x} set inet tvgw_home {gone}") for x in ("add", "delete"))
        assert added < deleted  # there may be none to delete


def test_a_long_program_name_fits_the_kernels_comment():
    name = "x" * 200 + ".service"
    (rule,) = rules(homeauto.closing(BASE, [Kept(name, frozenset({("tcp", "9")}))], ()))[-3:-2]
    assert len(re.search(r'comment "(.*)"', rule)[1]) < 128


@pytest.mark.parametrize(
    ("text", "shut"),
    [
        (BASE, ["2222"]),
        (homeauto.closing(BASE, (), {"2222"}), []),
        (BASE.replace("{ 22 }", "{ 23 }"), ["22", "2222"]),
        (BASE.replace("tcp dport { 22 }", "udp dport { 22 }"), ["22", "2222"]),
    ],
)
def test_an_ssh_port_that_no_rule_accepts_before_the_last_one_is_found(text, shut):
    assert homeauto.shuts_ssh(text, {"22", "2222"}) == shut


# ---- what listens, and what is kept -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("cgroup", "program"),
    [
        (f"/{SHARE}", SHARE),
        (
            r"/system.slice/system-a\x2db.slice/a@b.service/payload",
            r"system.slice/system-a\x2db.slice/a@b.service",
        ),
        ("/machine.slice/box.scope/inner", "machine.slice/box.scope"),
        (SESSION, "user.slice/user-1000.slice"),
        ("/user.slice/user-1000.slice/user@1000.service/app.slice/x.service", "user.slice/user-1000.slice"),
        ("/init.scope", ""),  # systemd, for a program it has yet to start
        ("/", ""),
        ("", ""),
        ('/a".service', ""),  # nothing that could end nft's string
    ],
)
def test_a_program_is_its_service_or_its_logins_slice(cgroup, program):
    assert homeauto.program_of(cgroup) == program


def test_a_socket_the_kernel_holds_is_heard_without_a_program_and_the_tvs_side_is_not(pc):
    pc.listens = [
        ("", "", "tcp", "0.0.0.0", 2049),
        ("dnsmasq", "/system.slice/dnsmasq.service", "udp", f"0.0.0.0%{pc.s.tv_if}", 67),
        ("AdGuardHome", "/system.slice/AdGuardHome.service", "tcp", pc.s.gw_ip, 53),
    ]
    assert homeauto.listeners(pc.s, pc.home) == [guard.Heard(None, "tcp", "2049", "")]


@pytest.mark.parametrize(
    ("listens", "named", "starting", "found"),
    [
        ([("sshd", 22)], "port 22\n", False, {"22"}),
        ([("sshd", 2222)], "", False, {"2222"}),  # its settings could not be read
        ([("sshd", 22)], "port 2222\n", False, {"22", "2222"}),  # changed, and not restarted yet
        ([("systemd", 22)], "port 22\nport 23\n", False, {"22", "23"}),  # systemd listens for it
        ([("dropbear", 2222)], "port 22\n", False, set()),  # another ssh server: not seen, so not vouched for
        ([], "port 22\n", False, set()),
        ([], "port 22\n", True, {"22"}),
        ([], "", True, set()),
    ],
)
def test_sshs_ports_are_those_it_listens_on_and_those_its_settings_name(pc, listens, named, starting, found):
    pc.sshd_t = named
    now = [heard(program, "", "tcp", str(port)) for program, port in listens]
    assert homeauto.ssh_ports(pc.home, now, starting) == found


@pytest.mark.parametrize(
    ("used", "listens", "kept"),
    [
        # a program is kept with the ports it has now, asked for or not
        ([("445", SHARE)], [("445", f"/{SHARE}"), ("139", f"/{SHARE}")], {SHARE: {"445", "139"}}),
        ([("5000", SHARE)], [("6000", f"/{SHARE}")], {SHARE: {"6000"}}),
        # a port that nothing listens on is not
        ([("445", SHARE)], [], {SHARE: set()}),
        ([("2049", "")], [], {}),
        ([("2049", "")], [("2049", "")], {"": {"2049"}}),
        ([("2049", "")], [("2049", ""), ("111", "")], {"": {"2049"}}),  # and no other of the kernel's
        ([], [("7100", "/system.slice/odd.service")], {}),
    ],
)
def test_what_is_kept_is_the_programs_that_were_used_with_their_ports_of_now(used, listens, kept):
    count = Count(0, tuple(Used("tcp", port, program) for port, program in used))
    found = homeauto.keep(count, [heard("x", cgroup, "tcp", port) for port, cgroup in listens])
    assert {k.program: {port for _, port in k.ports} for k in found} == kept


@pytest.mark.parametrize(("cgroup", "kept"), [(f"/{SSH}", [SSH]), (SESSION, [])])
def test_sshd_is_kept_though_nobody_used_it_but_never_everything_a_login_runs(cgroup, kept):
    found = homeauto.keep(Count(0), [heard("sshd", cgroup, "tcp", "22")])
    assert [k.program for k in found] == kept


OLD = midnight(NOW - 3 * DAY)


@pytest.mark.parametrize(
    ("before", "asked", "listens", "after"),
    [
        ([], {"445": NOW}, [SHARE], [(SHARE, TODAY)]),
        ([], {"445": NOW}, [], []),  # nothing listens there, and nothing ever did
        ([(SHARE, OLD)], {"445": NOW}, [], [(SHARE, TODAY)]),  # it has moved on, and was there when asked for
        ([(SHARE, OLD)], {"445": NOW}, ["b.service"], [(SHARE, OLD), ("b.service", TODAY)]),
        ([(SHARE, TODAY)], {"445": NOW - 2 * DAY}, [SHARE], [(SHARE, TODAY)]),
        ([(SHARE, OLD)], {}, [], [(SHARE, OLD)]),
        ([(SHARE, midnight(NOW - 14 * DAY))], {}, [], [(SHARE, midnight(NOW - 14 * DAY))]),
        ([(SHARE, midnight(NOW - 15 * DAY))], {}, [], []),
        ([(SHARE, 0.0)], {}, [], [(SHARE, 0.0)]),  # its day was forgotten
    ],
)
def test_the_count_keeps_each_port_under_the_program_that_listened_when_it_was_asked_for(
    before, asked, listens, after
):
    count = Count(5.0, tuple(Used("tcp", "445", program, day) for program, day in before))
    found = homeauto.remember(
        count,
        {("tcp", port): last for port, last in asked.items()},
        [heard("x", f"/{program}", "tcp", "445") for program in listens],
        NOW,
    )
    assert found.since == 5.0 and sorted((u.program, u.day) for u in found.used) == sorted(after)


def test_the_file_comes_back_as_it_was_written_and_a_line_that_cannot_be_read_is_left_out(pc):
    used = (Used("tcp", "2049", "", TODAY), Used("udp", "137", SHARE))
    homeauto.write_used(pc.home, Count(NOW, used))
    path = Path(pc.home.used)
    assert path.read_text() == f"since {NOW:.0f}\ntcp 2049 {TODAY:.0f} -\nudp 137 0 {SHARE}\n"
    assert path.stat().st_mode & 0o777 == 0o600 and pc.used() == Count(NOW, used)
    path.write_text(path.read_text() + "tcp 1 0 a b\nsctp 9 0 x\n")
    assert pc.used() == Count(NOW, used)
    path.write_text("tcp 445 0 -\n")
    assert pc.used() is None


# ---- the decision ----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("counted", "days_up", "was", "up"),
    [
        (14, 7, None, True),
        (13.9, 14, None, False),
        (14, 6, None, False),
        (60, 14, BY_HAND, False),
        (60, 14, OVER, True),
        (60, 14, replace(OVER, since=NOW - 29 * DAY, why=ports.TAKEN_DOWN), False),
    ],
)
def test_the_wall_goes_up_after_14_days_with_this_computer_on_for_7_and_never_while_held_off(
    counted, days_up, was, up
):
    decided = homeauto.decide(NOW - counted * DAY, days_up, was, NOW)
    assert decided == (ports.Decided("up", NOW, "counted") if up else was)
    assert homeauto.decide(NOW, 0, UP, NOW) is UP  # once up it stays up


def test_the_days_up_are_those_with_a_check_of_the_gateways_own():
    conn = db.connect(":memory:")
    for t in (NOW - 9 * DAY, NOW - DAY, NOW - DAY + 600, NOW):
        conn.execute("INSERT INTO verify(t, ok) VALUES (?, 1)", (t,))
    assert homeauto.days_up(conn, NOW - 8 * DAY) == 2


# ---- the night -------------------------------------------------------------------------------------------


def test_a_night_closes_to_everything_but_ssh_and_what_was_used_and_the_next_follows_its_ports(pc):
    pc.counted()
    pc.asked = {("tcp", 445): NOW - DAY, ("tcp", 9999): NOW}  # nothing listens on 9999
    assert pc.night() == (0, True) and pc.form() == "closed" and pc.decided() == replace(UP, since=NOW)
    assert homewall.admitted(pc.loaded) - homewall.admitted(BASE) == {("tcp", "445")}
    assert f'"{SHARE}"' in pc.loaded and f'"{SSH}"' in pc.loaded
    yesterday = midnight(NOW - DAY)
    assert sorted(pc.used().used) == [Used("tcp", "22", SSH), Used("tcp", "445", SHARE, yesterday)]
    assert Path(pc.home.applied).read_text() == pc.look(LIST)
    pc.listens[1] = ("smbd", f"/{SHARE}", "tcp", "0.0.0.0", 4450)
    assert pc.night() == (0, False) and pc.decided().since == NOW and pc.said == []
    assert homewall.admitted(pc.loaded) - homewall.admitted(BASE) == {("tcp", "4450")}
    del pc.listens[1]  # it does not run tonight: its port closes, and it is not forgotten
    assert pc.night() == (0, False) and homewall.admitted(pc.loaded) == homewall.admitted(BASE)
    assert Used("tcp", "4450", SHARE) in pc.used().used


@pytest.mark.parametrize(
    ("change", "since"),
    [({}, NOW - DAY), ({"days": 6}, LONG_AGO), ({"window": False}, LONG_AGO)],
    ids=["counting", "too few days on", "by day"],
)
def test_until_then_the_night_keeps_the_count_and_refuses_nothing(pc, change, since):
    pc.counted(since=since)
    pc.days = change.get("days", 14)
    window = change.get("window", True)
    assert pc.night(window) == (0, False) and pc.form() == "counting" and pc.decided() is None
    pc.asked = {("tcp", 445): NOW}
    text, pc.loaded = pc.loaded, "as it was"
    assert pc.night(window) == (0, False) and pc.loaded == "as it was", "a count that runs is left alone"
    assert pc.used() == Count(since, (Used("tcp", "445", SHARE, TODAY),)) and "drop" in text


@pytest.mark.parametrize("decided", [None, UP], ids=["counting", "up"])
@pytest.mark.parametrize(
    ("fault", "why"),
    [
        ("no sshd", homeauto.NO_SSH),
        ("nft", "nft refused its rules: no such thing"),
        ("ssh shut", "it would close ssh's port 22"),
        ("load", "nft did not load its rules: busy"),
    ],
)
def test_a_wall_that_fails_a_check_is_not_loaded(pc, monkeypatch, decided, fault, why):
    """Neither a new one, where the count goes on, nor the renewal of one that stands."""
    pc.counted(Used("tcp", "445", SHARE, TODAY), decided=decided)
    pc.loaded, pc.asked = "before", None if decided else {}
    if fault == "no sshd":
        del pc.listens[0]
    elif fault == "ssh shut":
        monkeypatch.setattr(homeauto, "closing", lambda *a: BASE.replace("{ 22 }", "{ 23 }"))
    elif fault == "nft":
        pc.refuses = "445"
    else:
        pc.breaks = "445"
    assert pc.night() == (int(decided is not None), False)
    assert pc.loaded == "before" and pc.decided() == decided
    assert pc.said == [f"tvgw home: the home-side wall was not {'renewed' if decided else 'put up'}: {why}"]


def test_a_kernel_that_cannot_tell_programs_apart_gets_the_ports_alone_and_tvgw_home_says_so(pc):
    pc.refuses = "socket cgroupv2"
    pc.counted(Used("tcp", "445", SHARE, TODAY))
    assert pc.night() == (0, True) and "cgroupv2" not in pc.loaded
    assert pc.state() == [
        f"up since {time.strftime('%Y-%m-%d', time.localtime(NOW))}: closed to your home network, but for:",
        "  ssh (tcp 22)",
        "  smbd.service (tcp 445)",
        "This computer's kernel cannot tell programs apart, so a program that changes its port is reachable"
        " there only about 10 minutes later.",
    ]


def test_a_night_whose_record_cannot_be_read_or_written_leaves_the_wall_open(pc, monkeypatch):
    def unreadable(since):
        raise sqlite3.OperationalError("locked")

    pc.counted()
    assert homeauto.night(pc.s, pc.home, True, unreadable, pc.said.append) == (1, False)
    assert pc.form() == "" and "locked" in pc.said[0]

    def full(*a):
        raise OSError("disk full")

    monkeypatch.setattr(ports, "put_decided", full)
    assert pc.night() == (1, False) and pc.form() == "counting" and "disk full" in pc.said[1]


def test_without_the_installers_rendering_a_night_does_nothing(pc):
    (pc.dir / "home.nft").unlink()
    assert pc.night() == (0, False) and pc.said == [homewall.NOT_RENDERED] and pc.used() is None


# ---- a start, and a person -----------------------------------------------------------------------------


@pytest.mark.parametrize("begin", [lambda pc: homeauto.boot(pc.s, pc.home), Computer.night])
@pytest.mark.parametrize("decided", [None, BY_HAND, UP])
def test_a_count_that_begins_knows_nothing_of_what_was_decided_on_an_older_one(pc, decided, begin):
    """The line of the older decision stayed, and the next night closed what nobody had counted."""
    ports.put_decided(pc.s.state_dir, ports.HOME, decided)
    begin(pc)
    assert pc.form() == "counting" and pc.used() == Count(NOW)
    assert pc.decided() == (BY_HAND if decided == BY_HAND else None)
    assert pc.night() == (0, False) and pc.form() == "counting"


def test_a_start_loads_the_count_with_its_ports_or_the_wall_as_the_last_night_built_it(pc):
    """The programs have yet to start: none listens, and none has a control group."""
    pc.listens = []
    (pc.dir / "cgroup" / SHARE).rmdir()
    pc.counted(Used("tcp", "445", SHARE, TODAY))
    assert homeauto.boot(pc.s, pc.home) == 0
    assert pc.form() == "counting" and list(pc.asked) == [("tcp", 445)]
    pc.counted(Used("tcp", "445", SHARE, TODAY), decided=UP)
    assert homeauto.boot(pc.s, pc.home) == 0 and pc.form() == "closed"
    assert ("tcp", "445") in homewall.admitted(pc.loaded) and f'"{SHARE}"' not in pc.loaded


def test_an_install_while_it_counts_keeps_what_the_set_holds(pc):
    """The set knows the second, and the file the day."""
    pc.counted(Used("tcp", "445", SHARE, OLD))
    pc.asked = {("tcp", 445): NOW}
    assert homeauto.boot(pc.s, pc.home) == 0 and pc.asked == {("tcp", 445): NOW}


def test_a_start_that_cannot_see_ssh_stays_open_for_now_and_says_so(pc, capsys):
    pc.counted(Used("tcp", "445", SHARE, TODAY), decided=UP)
    pc.listens, pc.sshd_t = pc.listens[1:], ""
    assert homeauto.boot(pc.s, pc.home) == 0 and pc.form() == "counting" and pc.decided() == UP
    assert homeauto.NO_SSH in capsys.readouterr().out
    assert pc.state() == [
        "open for now: the wall did not come back when this computer started. The gateway tries again a few"
        " minutes after the start, and each night."
    ]


@pytest.mark.parametrize(("breaks", "code"), [("\0", 0), ("@asked", 1)])
def test_a_start_fails_only_when_nothing_could_be_loaded(pc, capsys, breaks, code):
    pc.breaks = breaks
    assert homeauto.boot(pc.s, pc.home) == code
    assert ("nft did not load its rules: busy" in capsys.readouterr().err) is bool(code)
    (pc.dir / "home.nft").unlink()
    assert homeauto.boot(pc.s, pc.home) == 0 and "is not there" in capsys.readouterr().out


@pytest.mark.parametrize("loads", [True, False])
def test_off_opens_at_once_and_for_thirty_days(pc, capsys, loads):
    pc.counted(Used("tcp", "445", SHARE, TODAY), decided=UP)
    homeauto.boot(pc.s, pc.home)
    pc.breaks = "\0" if loads else "@asked"
    assert homeauto.off(pc.s, pc.home) == 0
    assert pc.form() == ("counting" if loads else "") and pc.decided() == ports.taken_down(
        "home", NOW, ports.BY_HAND
    )
    assert homewall.DOWN in capsys.readouterr().out
    assert [f[:3] for f in test_homewall.spooled(pc.home)] == [["home", "wall", "off"]]
    pc.breaks = "\0"
    assert pc.night() == (0, False) and pc.form() == "counting"


@pytest.mark.parametrize("why", [ports.BY_HAND, ports.TAKEN_DOWN])
def test_tvgw_home_says_who_took_the_wall_down_and_until_when(pc, why):
    pc.counted(decided=replace(BY_HAND, why=why))
    homeauto.boot(pc.s, pc.home)
    (said,) = pc.state()
    day, until = (time.strftime("%Y-%m-%d", time.localtime(BY_HAND.since + d * DAY)) for d in (0, 30))
    who = "You" if why == ports.BY_HAND else "The gateway"
    assert said == f"open: {who} took the wall down on {day}, and the gateway leaves it down until {until}."


@pytest.mark.parametrize(
    ("days", "fault", "why"),
    [
        (6, "", "this computer was on for only 6 of the last 14"),
        (14, "no sshd", homeauto.NO_SSH),
        (14, "nft", "nft refuses its rules: no such thing"),
        (14, "", "it goes up in the next night"),
    ],
)
def test_tvgw_home_says_what_a_counted_wall_waits_for(pc, days, fault, why):
    pc.counted(Used("tcp", "445", SHARE, TODAY))
    homeauto.boot(pc.s, pc.home)
    pc.days = days
    if fault == "no sshd":
        del pc.listens[0]
    elif fault:
        pc.refuses = "445"
    first, second = pc.state()
    assert first.startswith("counting since ") and "refusing nothing" in first
    assert second == f"The 14 days are over, and the wall is not up yet: {why}."
    pc.counted(since=NOW - DAY)
    assert len(pc.state()) == 1


def test_tvgw_home_says_when_nothing_is_loaded(pc):
    assert pc.state() == [homeauto.NOT_LOADED]


def test_what_is_open_is_read_from_the_rules_the_kernel_holds(pc):
    pc.loaded = homeauto.closing(BASE, KEPT, {"22"}, [SHARE])
    assert homeauto.opened(pc.look(LIST)) == [
        "  ssh (tcp 22)",
        "  the system itself (tcp 2049)",
        "  smbd.service (tcp 445, udp 137, udp 138, any port it listens on)",
    ]


@pytest.mark.parametrize(
    ("argv", "code", "said"),
    [
        ([], 0, "counting since"),
        (["boot"], 0, ""),
        (["off"], 0, homewall.DOWN),
        (["try"], 1, homeauto.NOT_TRIED),
        (["confirm"], 1, homeauto.NOT_TRIED),
        (["off", "--timer"], 0, homewall.DOWN),  # the timer of a try made before
        (["refresh"], 0, homeauto.NOT_UP),
        (["refresh", "--down"], 0, homeauto.NOT_UP),
        (["open", "smbd"], 0, "smbd stays open to your home network when the gateway closes the rest."),
        (["open"], 2, "goes with open only"),
        (["off", "smbd"], 2, "goes with open only"),
        (["off", "--down"], 2, "--down with refresh"),
    ],
)
def test_each_action_on_auto(pc, monkeypatch, capsys, argv, code, said):
    homeauto.boot(pc.s, pc.home)
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    monkeypatch.setattr(homewall, "Home", lambda **k: pc.home)
    monkeypatch.setattr(cli.config, "load", lambda *a, **k: pc.s)
    monkeypatch.setenv(setup.LOCKED, "1")  # as the gateway's own fix runs it, under the lock it holds
    assert cli.main(["home", *argv]) == code
    out = capsys.readouterr()
    assert said in (out.err if code else out.out)
    assert pc.form() == ("" if "--timer" in argv else "counting")


# ---- forget, and verify --------------------------------------------------------------------------------


def test_forget_takes_the_days_and_keeps_the_ports_and_the_programs(pc, monkeypatch):
    """The kernel's set says when each port was last asked for: a night that read it would put the days back."""
    homeauto.write_used(pc.home, Count(LONG_AGO, (Used("udp", "137", SHARE, OLD),), (("odd.service", OLD),)))
    pc.asked = {("tcp", 445): NOW}
    homeauto.forget(pc.s, pc.home)
    assert pc.used() == Count(LONG_AGO, (Used("tcp", "445", SHARE), Used("udp", "137", SHARE)))
    assert pc.asked == {}
    pc.asked, pc.refused = None, {("tcp", 7100): NOW}
    homeauto.forget(pc.s, pc.home)
    assert pc.refused == {}


@pytest.mark.parametrize("dry_run", [True, False])
def test_tvgw_forget_lists_the_file_and_cuts_its_days(pc, monkeypatch, dry_run):
    monkeypatch.setattr(homewall, "Home", lambda **k: pc.home)
    s = replace(
        pc.s, db_path=str(pc.dir / "none.db"), pcap_dir=str(pc.dir / "pcap"), auto_rules=str(pc.dir / "no")
    )
    count = Count(
        LONG_AGO, (Used("tcp", "445", SHARE, TODAY), Used("tcp", "22", SSH)), (("odd.service", OLD),)
    )
    homeauto.write_used(pc.home, count)
    done = forget.run(s, dry_run=dry_run, live=lambda d: set(), backup=lambda *a: None)
    assert [(x.action, x.count) for x in done.steps if x.what == pc.home.used] == [("keep", 1), ("cut", 2)]
    assert [u.day for u in pc.used().used] == [0.0, TODAY if dry_run else 0.0]


LISTED = "table inet tvgw_home {\n\tset asked {\n\t}\n\ttcp dport 22 accept\n}\n"
CLOSED = 'table inet tvgw_home {\n\ttcp dport 22 accept\n\tsocket cgroupv2 level 2 "a/b" accept\n}\n'
SIZED = "table inet tvgw_home {\n\tset refused {\n\t\tsize 131072\t# count 3\n\t}\n\ttcp dport 22 accept\n}\n"


@pytest.mark.parametrize(
    ("live", "kept", "detail"),
    [
        (LISTED, LISTED, "counting what the home network uses"),
        (CLOSED, CLOSED, "up, but for what was used"),
        (CLOSED, "", "up, but for what was used"),  # no listing kept is no drift, as for the guard
        (CLOSED.replace('"a/b"', "118584"), CLOSED, "up, but for what was used"),  # the program ended
        (CLOSED.replace("22", "23"), CLOSED, verify.HOME_AUTO_DRIFTED),
        ("", CLOSED, verify.HOME_AUTO_NOT_LOADED),
        # nft 1.1.2 on Linux 6.15 and later: how many entries a set holds now is no drift
        (SIZED.replace("count 3", "count 4"), SIZED, "up, but for what was used"),
        (SIZED.replace("131072", "65536"), SIZED, verify.HOME_AUTO_DRIFTED),
    ],
)
def test_home_wall_on_auto_warns_when_nothing_is_loaded_or_it_was_changed_by_hand(live, kept, detail):
    """Nothing listens here that it could shut out."""

    def run(cmd):
        return live if cmd == ["nft", "-s", "-t", "list", "table", "inet", "tvgw_home"] else ""

    c = verify.home_wall_check(Settings(home_wall="auto"), run, {homewall.APPLIED: kept}.get)
    assert (
        c.ok
        and c.detail == detail
        and c.warn is (detail in (verify.HOME_AUTO_DRIFTED, verify.HOME_AUTO_NOT_LOADED))
    )


# ---- held to what listens now (design decision 163) -----------------------------------------------------


@pytest.fixture
def up(pc) -> Computer:
    """The wall is up, for ssh on 22 and the file share on 445."""
    pc.counted(Used("tcp", "445", SHARE, TODAY))
    assert pc.night() == (0, True) and pc.check().detail == "up, but for what was used"
    return pc


def moves(pc: Computer, i: int, port: int, restarted: bool) -> None:
    program, cgroup, proto, address, _ = pc.listens[i]
    pc.listens[i] = (program, cgroup, proto, address, port)
    if restarted:
        pc.restart(cgroup[1:])


NEW_SSH, NEW_PORT = (0, 2222), (1, 4450)


@pytest.mark.parametrize("apart", [True, False], ids=["the kernel tells programs apart", "it does not"])
@pytest.mark.parametrize(
    ("moved", "restarted", "found"),
    [
        ([], False, ("", "")),
        ([], True, ("", "")),  # on the port it had
        ([NEW_SSH], True, (homewall.SSH_SHUT, homewall.SSH_SHUT)),
        ([NEW_PORT], True, (homewall.KEPT_SHUT, homewall.KEPT_SHUT)),
        ([NEW_PORT, NEW_SSH], True, (homewall.SSH_SHUT, homewall.SSH_SHUT)),  # ssh is said first
        ([NEW_SSH], False, ("", homewall.SSH_SHUT)),  # reached by its control group, where the kernel can
        ([NEW_PORT], False, ("", homewall.KEPT_SHUT)),
    ],
)
def test_the_check_fails_when_the_wall_shuts_out_ssh_or_a_program_that_was_used(
    pc, apart, moved, restarted, found
):
    if not apart:
        pc.refuses = "socket cgroupv2"
    pc.counted(Used("tcp", "445", SHARE, TODAY))
    pc.night()
    for i, port in moved:
        moves(pc, i, port, restarted)
    if restarted and not moved:
        pc.restart(SHARE)
    c, shut = pc.check(), found[0 if apart else 1]
    assert (c.ok, c.warn, c.detail) == (not shut, False, shut or "up, but for what was used")
    assert pc.refresh() == 0 and pc.check().ok, "what it found, a refresh mends"


def test_a_port_systemd_holds_for_a_program_is_not_let_in_by_the_programs_rule(up):
    """The kernel keeps the control group a socket was opened in, which is systemd's."""
    up.sshd_t = "port 2222\n"
    up.listens[0] = ("sshd", f"/{SSH}", "tcp", "0.0.0.0", 2222)
    assert up.check().ok
    up.listens.append(("systemd", "/init.scope", "tcp", "0.0.0.0", 2222))
    assert up.check().detail == homewall.SSH_SHUT


def test_a_rule_listed_by_its_groups_number_lets_the_program_in_while_that_is_its_number(up):
    moves(up, 1, 4450, restarted=False)
    listing = up.look(LIST).replace(f'"{SHARE}"', up.number(SHARE))
    assert up.number(SHARE) in listing and homeauto.misfit(up.s, up.home, listing) == ""


def test_nothing_is_found_of_a_program_nobody_used_nor_while_the_gateway_counts(up):
    up.listens.append(("odd", "/system.slice/odd.service", "tcp", "0.0.0.0", 7200))
    assert up.check().ok
    homeauto.off(up.s, up.home)
    moves(up, *NEW_SSH, restarted=True)
    assert up.check().ok and up.form() == "counting"


def test_the_two_findings_have_plain_words_of_their_own():
    fix = (
        "The gateway renders the wall again by itself, and takes it down if it cannot. To do it now: sudo tvgw"
        " home refresh."
    )
    said = {d: verify.in_plain_words(verify.Check("home_wall", False, d)) for d in verify.PLAIN_FOUND}
    assert said == {
        homewall.SSH_SHUT: (
            "The wall on the home side does not let ssh in on a port it listens on.",
            "You may not be able to reach this computer over ssh.",
            fix,
        ),
        homewall.KEPT_SHUT: (
            "A program the home network uses on this computer is not reachable through the wall on the home"
            " side.",
            "A device at home may not reach it.",
            fix,
        ),
    }
    other = verify.Check("home_wall", True, verify.HOME_AUTO_DRIFTED, warn=True)
    assert verify.in_plain_words(other) == verify.PLAIN["home_wall"]
    assert "home_wall" not in verify.SETTLING  # a start or an install holds neither finding back


def test_a_refresh_renders_the_wall_for_what_listens_now_and_keeps_what_does_not_run_at_the_moment(
    up, capsys
):
    used, decided = up.used(), up.decided()
    del up.listens[1]
    up.listens[0] = ("sshd", f"/{SSH}", "tcp", "0.0.0.0", 2222)
    assert up.refresh() == 0
    assert capsys.readouterr().out == "tvgw home: the gateway rendered the wall on its home side again\n"
    assert {("tcp", "22"), ("tcp", "2222"), ("tcp", "445")} <= homewall.admitted(up.loaded)
    assert set(up.used().used) - {Used("tcp", "2222", SSH)} == set(used.used) - {Used("tcp", "22", SSH)}
    assert (
        up.decided() == decided
        and up.form() == "closed"
        and Path(up.home.applied).read_text() == up.look(LIST)
    )


def test_sshd_stopped_at_a_refresh_keeps_the_wall_with_the_ports_its_settings_name(up, capsys):
    decided = up.decided()
    del up.listens[0]
    assert up.refresh() == 0
    assert capsys.readouterr().out == "tvgw home: the gateway rendered the wall on its home side again\n"
    assert ("tcp", "22") in homewall.admitted(up.loaded) and up.form() == "closed" and up.decided() == decided


@pytest.mark.parametrize("loads", [True, False], ids=["it counts again", "nothing is loaded"])
@pytest.mark.parametrize(
    ("fault", "why"),
    [
        ("no sshd", homeauto.NO_SSH),
        ("nft", "nft refused its rules: no such thing"),
        ("load", "nft did not load its rules: busy"),
        ("loaded wrong", homewall.SSH_SHUT),
        ("no rendering", "is not there"),
        ("no count", "nothing says any more what it is to keep open"),
        ("gave up", "rendering it again did not help"),
    ],
)
def test_a_wall_that_cannot_be_right_comes_down_at_once_and_for_thirty_days(
    up, monkeypatch, capsys, fault, why, loads
):
    if fault == "no sshd":
        del up.listens[0]
        up.sshd_t = ""
    elif fault == "nft":
        up.refuses = "445"
    elif fault == "load":
        up.breaks = "dport { 445 }"
    elif fault == "loaded wrong":
        monkeypatch.setattr(homeauto, "misfit", lambda *a: homewall.SSH_SHUT)
    elif fault == "no rendering":
        (up.dir / "home.nft").unlink()
    elif fault == "no count":
        os.unlink(up.home.used)
    if not loads:
        up.breaks = "add table" if fault == "load" else "@asked"
    assert up.refresh(down=fault == "gave up") == homewall.TOOK_DOWN
    assert up.form() == ("counting" if loads and fault != "no rendering" else "")
    assert up.decided() == ports.taken_down("home", NOW) and "drop" not in rules(up.loaded)[-1:]
    assert test_homewall.spooled(up.home) == [["ports", "down", "home", "watch"]]
    assert f"takes the wall on its home side down: {why}" in capsys.readouterr().out.replace(
        up.home.rules + " ", ""
    )
    up.breaks = up.refuses = "\0"
    assert up.refresh() == 0 and up.night() == (0, False) and up.form() != "closed", "it stays down"
    assert homeauto.decide(LONG_AGO, 14, up.decided(), NOW + 31 * DAY).value == "up"


def test_a_wall_that_cannot_be_taken_down_is_said_and_is_not_written_down_as_down(up, monkeypatch, capsys):
    up.breaks = "@asked"
    monkeypatch.setattr(up, "run", lambda argv, text: (1, "busy"))
    up.home = replace(up.home, run=up.run)
    assert up.refresh() == 1 and up.decided().value == ports.HOME_UP
    assert "could not be taken down" in capsys.readouterr().err


def test_a_full_disk_neither_keeps_a_wrong_wall_up_nor_takes_a_right_one_down(up, monkeypatch, capsys):
    def full(*a):
        raise OSError("disk full")

    monkeypatch.setattr(homeauto, "write_used", full)
    assert up.refresh() == 1 and up.form() == "closed" and "disk full" in capsys.readouterr().err
    monkeypatch.setattr(ports, "put_decided", full)
    assert up.refresh(down=True) == homewall.TOOK_DOWN and up.form() == "counting"


@pytest.mark.parametrize("act", [Computer.refresh, lambda pc: pc.open("odd")])
def test_while_an_install_holds_the_lock_nothing_is_changed(up, capsys, act):
    up.busy, before, used = True, up.loaded, up.used()
    moves(up, *NEW_SSH, restarted=True)
    assert act(up) == 0 and up.loaded is before and up.used() == used
    assert capsys.readouterr().out == "tvgw home: another install is running; nothing was changed\n"


def test_a_start_names_the_programs_once_they_run(pc):
    """The wall loads before them, so until the refresh no rule names one that takes a new port."""
    pc.counted(Used("tcp", "445", SHARE, TODAY), decided=UP)
    listens, pc.listens = pc.listens, []
    (pc.dir / "cgroup" / SHARE).rmdir()
    assert homeauto.boot(pc.s, pc.home) == 0 and f'"{SHARE}"' not in pc.loaded
    pc.listens = listens
    (pc.dir / "cgroup" / SHARE).mkdir()
    assert pc.refresh() == 0 and f'"{SHARE}"' in pc.loaded


def test_the_refresh_after_a_start_is_a_timers_and_taking_the_wall_down_is_no_failure():
    units = {
        x: (test_homewall.ROOT / f"deploy/systemd/tvgw-home-refresh.{x}").read_text()
        for x in ("timer", "service")
    }
    assert f"\nOnActiveSec={homeauto.AFTER_START}\n" in units["timer"] and homeauto.AFTER_START == 180
    assert "\nExecStart=/usr/local/bin/tvgw home refresh\n" in units["service"]
    assert f"\nSuccessExitStatus={homewall.TOOK_DOWN}\n" in units["service"]
    minutes = int(re.search(r"^TimeoutStartSec=(\d+)min$", units["service"], re.M)[1])
    assert minutes * 60 > setup.LOCK_WAIT and "tvgw-home-refresh" in verify.JOBS


def test_what_the_gateway_took_down_is_one_line_of_the_ledger_and_of_the_status():
    row = ledger._spool_row([f"{NOW:.0f}", "ports", "down", "home", "watch"], Settings(), None)
    assert (row.kind, row.subject, row.detail) == ("wall_down", "home", {"by": "watch"})
    assert since.ledger_words("wall_failed_home", 1) == "the gateway took the wall on its home side down"


def test_an_update_is_not_put_back_for_a_wall_the_gateway_mends_itself(monkeypatch):
    """A program that an update restarted may listen on another port."""
    checks = [{"name": name, "ok": False} for name in ("home_wall", "disk")]
    monkeypatch.setattr(updates, "_run", lambda *a, **k: (1, json.dumps({"checks": checks})))
    assert updates.live_env(Settings(), None, "/etc/x.conf").verify() == ["disk"]


# ---- a program the wall refused (design decision 163) ----------------------------------------------------
ODD = "system.slice/odd.service"
LINE = (
    "A device on your home network tried to reach {0} on this computer, and the gateway refused it. If that was"
    " yours, run: sudo tvgw home open {0}"
)


@pytest.mark.parametrize(
    ("refused", "told", "after"),
    [
        ({7100: NOW}, {}, {ODD: TODAY}),
        ({9999: NOW}, {}, {}),  # nothing listens there
        ({3000: NOW, 8443: NOW, 53: NOW}, {}, {}),  # tvgw's own, and what serves the TV
        ({445: NOW, 139: NOW, 2049: NOW}, {}, {}),  # kept open, and refused before it was
        ({631: NOW}, {}, {"tcp:631": TODAY}),  # no program can be named
        ({632: NOW}, {}, {"system.slice/cups.service": TODAY}),  # systemd holds it too
        ({7100: NOW}, {ODD: OLD}, {ODD: OLD}),
        ({7100: NOW}, {ODD: midnight(NOW - 7 * DAY)}, {ODD: TODAY}),
        ({7100: NOW - 2 * DAY}, {ODD: midnight(NOW - 7 * DAY)}, {ODD: midnight(NOW - 7 * DAY)}),  # not since
    ],
)
def test_a_refused_program_is_told_once_and_again_only_when_it_is_refused_a_week_later(refused, told, after):
    count = Count(0, (Used("tcp", "445", SHARE), Used("tcp", "2049", "")), tuple(told.items()))
    listens = [
        ("445", SHARE), ("139", SHARE), ("7100", ODD), ("2049", ""), ("631", ""), ("632", "init.scope"),
        ("632", "system.slice/cups.service"), ("3000", "system.slice/AdGuardHome.service"),
        ("8443", "system.slice/tvgw-web.service"), ("53", "system.slice/dnsmasq.service"),
    ]  # fmt: skip
    found = homeauto.tell(
        count,
        {("tcp", str(port)): last for port, last in refused.items()},
        [heard("x", f"/{program}", "tcp", port) for port, program in listens],
        NOW,
    )
    assert dict(found.told) == after and found.used == count.used


def test_the_night_reads_what_was_refused_and_the_status_and_the_brief_name_it(up, monkeypatch, status_file):
    up.refused = {("tcp", 7100): NOW}
    assert up.night(in_window=False) == (0, False) and up.used().told == ((ODD, TODAY),)
    assert f"told {TODAY:.0f} {ODD}\n" in Path(up.home.used).read_text()
    monkeypatch.setattr(homewall, "Home", lambda **k: up.home)
    for t, lines in ((NOW, [LINE.format("odd.service")]), (TODAY + 7 * DAY, [status.FINE])):
        verify.keep_after(up.s, verify.Result(checks=[], t=t))
        status_file.write_text(f"ok {t:.0f} 50\n")
        os.utime(verify.beside(verify.NOTES), (t, t))
        said = []
        assert status.main(now=t, out=said.append, mark=False) == status.FINE_EXIT
        assert said[2:3] == lines
    for a, b, lines in ((NOW - DAY, NOW, 1), (NOW, NOW + DAY, 1), (NOW + DAY, NOW + 2 * DAY, 0)):
        o = {"since": a, "until": b}
        cli._with_walls(o, None, up.s)
        assert o["port_walls"] == [LINE.format("odd.service")] * lines
    homeauto.off(up.s, up.home)
    assert homeauto.notes(up.s, up.home, NOW) == {}, "an open wall refuses nothing"


def test_a_brief_by_an_account_that_may_not_read_the_file_names_no_program(pc, monkeypatch):
    def denied(path):
        raise PermissionError(path)

    monkeypatch.setattr(homewall, "_read", denied)
    assert homeauto.brief_lines(pc.home, 0, NOW) == []


@pytest.mark.parametrize(
    ("what", "line"),
    [
        ("odd", Used("tcp", "7100", ODD, TODAY)),
        ("odd.service", Used("tcp", "7100", ODD, TODAY)),
        ("tcp:7100", Used("tcp", "7100", "", TODAY)),
    ],
)
def test_open_lets_a_program_in_at_once_and_keeps_it_as_used_today(up, capsys, what, line):
    homeauto.write_used(up.home, replace(up.used(), told=((ODD, TODAY), ("tcp:9", TODAY))))
    assert up.open(what) == 0 and up.form() == "closed"
    assert ("tcp", "7100") in homewall.admitted(up.loaded)
    assert line in up.used().used and up.used().told == (("tcp:9", TODAY),)
    assert capsys.readouterr().out.endswith(f"{what} is open to your home network, and stays open.\n")
    up.refused = {("tcp", 7100): NOW}
    assert up.night() == (0, False) and ("tcp", "7100") in homewall.admitted(up.loaded)
    assert up.used().told == (("tcp:9", TODAY),)


@pytest.mark.parametrize("what", ["nothing", "tcp:0", "tcp:", "udp:70000", "tcp:1 tcp:2", "sctp:9", ""])
def test_open_refuses_what_it_cannot_find(up, capsys, what):
    used = up.used()
    assert up.open(what) == 1 and up.used() == used and "tvgw home: " in capsys.readouterr().err


def test_open_before_the_count_began_says_what_to_run(pc, capsys):
    assert pc.open("odd") == 1 and homeauto.NOT_LOADED in capsys.readouterr().err


@pytest.mark.parametrize("wall", ["off", "on"])
@pytest.mark.parametrize("argv", [["refresh"], ["open", "smbd"]])
def test_refresh_and_open_go_with_auto_only(pc, monkeypatch, capsys, wall, argv):
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    monkeypatch.setattr(cli.config, "load", lambda *a, **k: replace(pc.s, home_wall=wall))
    assert cli.main(["home", *argv]) == 1 and homeauto.NOT_AUTO in capsys.readouterr().err


# ---- the night of tvgw-walls.service, and the installer ---------------------------------------------------


@pytest.mark.parametrize("port_walls", ["auto", "no"])
def test_the_walls_night_goes_on_to_the_home_side_and_notes_it(tmp_path, port_walls):
    gw = test_wallnight.Gateway(tmp_path, strict=ports.WAITING)
    gw.s = replace(
        gw.s, home_wall="auto", strict_ports=port_walls, clock_port=port_walls.replace("no", "any")
    )
    ports.write_decided(str(tmp_path), {"home": UP, "strict": test_wallnight.USES_IT})
    assert gw.night(home=lambda: gw.calls.append("home") or (0, True)) == 0 and gw.calls == ["lock", "home"]
    assert ("strict" in gw.decided()) is (port_walls == "auto") and gw.decided()["home"] == UP
    assert gw.spooled == [["ports", "up", "home"]]
    words = "the gateway closed itself to your home network, but for what was used from it"
    assert gw.logged == [since.Event(test_wallnight.NIGHT, "wall", "home", words)]
    assert since.parse(since.line_of(gw.logged[0])) == gw.logged[0]
    row = ledger._spool_row([f"{NOW:.0f}", *gw.spooled[0]], gw.s, None)
    assert (row.kind, row.subject) == ("wall_up", "home")
    assert gw.night(home=lambda: (1, False)) == 1 and len(gw.spooled) == 1


@pytest.mark.parametrize("port_walls", ["auto", "no"])
def test_a_home_side_wall_that_is_off_has_no_night_and_keeps_no_decision(tmp_path, port_walls):
    gw = test_wallnight.Gateway(tmp_path, strict=ports.WAITING)
    gw.s = replace(gw.s, strict_ports=port_walls, clock_port=port_walls.replace("no", "any"))
    ports.write_decided(str(tmp_path), {"home": UP})
    assert gw.night(home=lambda: gw.calls.append("home") or (1, True)) == 0
    assert "home" not in gw.calls and gw.decided() == {}


def test_the_real_night_reads_the_record_and_the_window(pc, monkeypatch, lg):
    with db.connect(str(pc.dir / "tvgw.db")) as conn:
        conn.execute("INSERT INTO verify(t, ok) VALUES (?, 1)", (NOW,))
    s = replace(pc.s, db_path=str(pc.dir / "tvgw.db"))
    monkeypatch.setattr(wallnight.updates, "window_open", lambda s, t: "the window")
    monkeypatch.setattr(homeauto, "night", lambda s, home, window, days_up: (window, days_up(0)))
    assert wallnight.live_env(s, lg).home() == ("the window", 1)


def test_on_auto_the_installer_renders_the_wall_and_has_its_unit_load_it(tmp_path):
    """What a person tried or confirmed by hand goes: the count starts open."""
    rules_, kept = test_homewall.home_files(tmp_path)
    (tmp_path / "state").mkdir()
    for path in (kept, tmp_path / "state" / "run-home.tried"):
        path.write_text("x\n", encoding="utf-8")
    rc, err, calls = test_homewall.install(tmp_path, "home_wall", HOME_WALL="auto")
    assert (rc, err) == (0, "") and rules_.read_text() == test_homewall.rendered(tmp_path / "again")
    assert not kept.exists() and not (tmp_path / "state" / "run-home.tried").exists()
    assert calls == [
        f"nft -c -f {rules_}.new",
        "systemctl stop tvgw-home-revert.timer",
        "systemctl -q enable tvgw-home.service",
        "systemctl restart tvgw-home.service",
        "systemctl -q enable tvgw-home-refresh.timer",
        "systemctl restart tvgw-home-refresh.timer",
    ]


@pytest.mark.parametrize("value", ["on", "off"])
def test_leaving_auto_takes_down_what_the_gateway_loaded_by_itself(tmp_path, value):
    (tmp_path / "state").mkdir()
    used = tmp_path / "state" / "home.used"
    used.write_text("since 1\n", encoding="utf-8")
    rc, _, calls = test_homewall.install(tmp_path, "home_wall", active=("tvgw-guard",), HOME_WALL=value)
    assert rc == 0 and not used.exists()
    assert "nft delete table inet tvgw_home" in calls and "systemctl -q disable tvgw-home.service" in calls
    assert "systemctl -q disable --now tvgw-home-refresh.timer" in calls
