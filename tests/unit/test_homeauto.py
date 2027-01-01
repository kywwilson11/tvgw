"""(home) The home-side wall on auto (design decision 162): tvgw.homeauto against a computer whose nft, ss and
sshd are stood in for, and whose kernel's set is a dict. The two renderings and the two checks before a load,
what the count keeps and forgets, the decision, and the night, the start and the person's `off` that each load
one of the two. tests/virtual/test_virtual_homeauto.py runs the same on a kernel."""

import json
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

from tvgw import cli, db, forget, guard, homeauto, homewall, ledger, ports, since, verify, wallnight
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
    """A gateway on auto: `listens` holds (program, control group, protocol, local address, port), `asked` the
    kernel's set, None without one, and `loaded` the text nft took last."""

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
        self.loaded = ""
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
            if "delete set" in text:
                self.asked = None
            else:
                back = re.findall(r"(tcp|udp) \. (\d+) timeout 14d expires (\d+)s", text)
                old = self.asked or {}
                self.asked = old | {
                    (p, int(n)): self.now - COUNT_DAYS * DAY + int(left) for p, n, left in back
                }
        elif line.startswith("nft flush set"):
            self.asked = {}
        elif line.startswith("nft delete table"):
            self.loaded, self.asked = "", None
        return 0, ""

    def look(self, argv):
        line = " ".join(argv)
        if line == "sshd -T":
            return self.sshd_t
        if line == "ss -H -tulpn":
            return "".join(self.socket(pid, *row) for pid, row in enumerate(self.listens, 100))
        if line == "nft -j list set inet tvgw_home asked":
            return "" if self.asked is None else self.as_json()
        assert line == "nft -s -t list table inet tvgw_home"
        listed = [f"\t\t{rule}" for rule in rules(self.loaded)]
        if self.asked is not None:
            listed.insert(0, "\tset asked {")
        return "\n".join(["table inet tvgw_home {", *listed, "}\n"]) if self.loaded else ""

    def socket(self, pid: int, program, cgroup, proto, address, port) -> str:
        (self.dir / "proc" / str(pid)).mkdir(parents=True, exist_ok=True)
        (self.dir / "proc" / str(pid) / "cgroup").write_text(f"0::{cgroup}\n", encoding="utf-8")
        held = f'users:(("{program}",pid={pid},fd=3))' if program else ""
        return f"{proto} LISTEN 0 50 {address}:{port} 0.0.0.0:* {held}\n"

    def as_json(self) -> str:
        elem = [
            {"elem": {"val": {"concat": [proto, port]}, "expires": int(COUNT_DAYS * DAY - (self.now - last))}}
            for (proto, port), last in self.asked.items()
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
        rules(BASE)[-1],
    ]
    assert rules(text) == wanted
    assert text.index("add set inet") < text.index("delete set inet")  # there may be none to delete


def test_a_long_program_name_fits_the_kernels_comment():
    name = "x" * 200 + ".service"
    (rule,) = rules(homeauto.closing(BASE, [Kept(name, frozenset({("tcp", "9")}))], ()))[-2:-1]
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
        " again only after the next night.",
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


def test_a_start_that_cannot_see_ssh_stays_open_until_the_night_and_says_so(pc, capsys):
    pc.counted(Used("tcp", "445", SHARE, TODAY), decided=UP)
    pc.listens, pc.sshd_t = pc.listens[1:], ""
    assert homeauto.boot(pc.s, pc.home) == 0 and pc.form() == "counting" and pc.decided() == UP
    assert homeauto.NO_SSH in capsys.readouterr().out
    assert pc.state() == [
        "open for now: the wall did not come back when this computer started. The gateway puts it up again"
        " tonight."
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
    ],
)
def test_each_action_on_auto(pc, monkeypatch, capsys, argv, code, said):
    homeauto.boot(pc.s, pc.home)
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    monkeypatch.setattr(homewall, "Home", lambda **k: pc.home)
    monkeypatch.setattr(cli.config, "load", lambda *a, **k: pc.s)
    assert cli.main(["home", *argv]) == code
    out = capsys.readouterr()
    assert said in (out.err if code else out.out)
    assert pc.form() == ("" if "--timer" in argv else "counting")


# ---- forget, and verify --------------------------------------------------------------------------------


def test_forget_takes_the_days_and_keeps_the_ports_and_the_programs(pc, monkeypatch):
    """The kernel's set says when each port was last asked for: a night that read it would put the days back."""
    pc.counted(Used("udp", "137", SHARE, OLD))
    pc.asked = {("tcp", 445): NOW}
    homeauto.forget(pc.s, pc.home)
    assert pc.used() == Count(LONG_AGO, (Used("tcp", "445", SHARE), Used("udp", "137", SHARE)))
    assert pc.asked == {}


@pytest.mark.parametrize("dry_run", [True, False])
def test_tvgw_forget_lists_the_file_and_cuts_its_days(pc, monkeypatch, dry_run):
    monkeypatch.setattr(homewall, "Home", lambda **k: pc.home)
    s = replace(
        pc.s, db_path=str(pc.dir / "none.db"), pcap_dir=str(pc.dir / "pcap"), auto_rules=str(pc.dir / "no")
    )
    pc.counted(Used("tcp", "445", SHARE, TODAY), Used("tcp", "22", SSH))
    done = forget.run(s, dry_run=dry_run, live=lambda d: set(), backup=lambda *a: None)
    assert [(x.action, x.count) for x in done.steps if x.what == pc.home.used] == [("keep", 1), ("cut", 1)]
    assert [u.day for u in pc.used().used] == [0.0, TODAY if dry_run else 0.0]


LISTED = "table inet tvgw_home {\n\tset asked {\n\t}\n\ttcp dport 22 accept\n}\n"
CLOSED = 'table inet tvgw_home {\n\ttcp dport 22 accept\n\tsocket cgroupv2 level 2 "a/b" accept\n}\n'


@pytest.mark.parametrize(
    ("live", "kept", "detail"),
    [
        (LISTED, LISTED, "counting what the home network uses"),
        (CLOSED, CLOSED, "up, but for what was used"),
        (CLOSED, "", "up, but for what was used"),  # no listing kept is no drift, as for the guard
        (CLOSED.replace('"a/b"', "118584"), CLOSED, "up, but for what was used"),  # the program ended
        (CLOSED.replace("22", "23"), CLOSED, verify.HOME_AUTO_DRIFTED),
        ("", CLOSED, verify.HOME_AUTO_NOT_LOADED),
    ],
)
def test_home_wall_on_auto_warns_when_nothing_is_loaded_or_it_was_changed_by_hand(live, kept, detail):
    def run(cmd):
        return live if cmd == ["nft", "-s", "-t", "list", "table", "inet", "tvgw_home"] else ""

    c = verify.home_wall_check(Settings(home_wall="auto"), run, {homewall.APPLIED: kept}.get)
    assert (
        c.ok
        and c.detail == detail
        and c.warn is (detail in (verify.HOME_AUTO_DRIFTED, verify.HOME_AUTO_NOT_LOADED))
    )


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
    ]


@pytest.mark.parametrize("value", ["on", "off"])
def test_leaving_auto_takes_down_what_the_gateway_loaded_by_itself(tmp_path, value):
    (tmp_path / "state").mkdir()
    used = tmp_path / "state" / "home.used"
    used.write_text("since 1\n", encoding="utf-8")
    rc, _, calls = test_homewall.install(tmp_path, "home_wall", active=("tvgw-guard",), HOME_WALL=value)
    assert rc == 0 and not used.exists()
    assert "nft delete table inet tvgw_home" in calls and "systemctl -q disable tvgw-home.service" in calls
