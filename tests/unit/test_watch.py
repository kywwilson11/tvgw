"""The watch over the gateway's own blocks (design decision 158): the live reading's lines as stays, which of
them is a quick exit, which block was behind it, and the two looks that take such a block back. And the repair
(159): the name a shared list refused, allowed on trial, kept or taken back. The filter and the store are
test_machine.py's, the apps' pictures test_didit.py's."""

import dataclasses
import json
import os
import re
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest
from appfront_store import HOME, NF, YT, Store, evening
from conftest import NOW, ROOT, UNITS, exec_lines, pin_paths
from test_didit import NEW_APP, SETTINGS, opened, stored, worked_before
from test_machine import NAME, RULE, World
from test_machine import w as machine_gateway  # noqa: F401 - the fixture `w` below is it

from tvgw import (
    adguard,
    aghinstall,
    cli,
    db,
    didit,
    ledger,
    localrules,
    machine,
    ports,
    since,
    tvlive,
    verify,
    walls,
    watch,
)

T = evening(3, 20.0) + 14 * 60  # 20:14 on the store's fourth evening
MB = 1024 * 1024
OTHER = "||other.example^"
HDMI = "com.webos.app.hdmi1"


def line(t: float, kind: str, **fields) -> str:
    return json.dumps({"t": t, "kind": kind, **fields}, sort_keys=True) + "\n"


def front(t: float, app_id: str, tx: int | None = None) -> str:
    """The line of an app that came to the front, with the port's counter."""
    return line(t, "app", appId=app_id, **({} if tx is None else {"tx": tx, "rx": 1}))


def quick(t: float = T, app_id: str = NF, seconds: float = 15, down: int = 9000) -> list[str]:
    """The app came to the front at `t` and the TV was back at its home screen `seconds` later."""
    return [front(t, app_id, 5000), front(t + seconds, HOME, 5000 + down)]


# ---- the lines as stays ----------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("lines", "ended"),
    [
        ([front(T, NF, 100), front(T + 9, HOME, 350)], [(NF, 9, 250, HOME, False)]),
        ([front(T, NF), front(T + 9, HOME, 350)], [(NF, 9, None, HOME, False)]),
        ([front(T, NF, 100), front(T + 9, HOME)], [(NF, 9, None, HOME, False)]),
        ([front(T, NF, 100), front(T + 9, HOME, 100)], [(NF, 9, 0, HOME, False)]),
        ([front(T, NF, 100), front(T + 9, HOME, 99)], [(NF, 9, None, HOME, False)]),  # the counter began again
        ([front(T, NF, 100), line(T + 1, "power", state="Active", tx=200), line(T + 2, "alive"), "{cut",
          front(T + 9, HOME, 350)], [(NF, 9, 250, HOME, False)]),
        ([front(T, HOME, 1), front(T + 1, NF, 100), front(T + 9, YT, 350)],
         [(HOME, 1, 99, NF, False), (NF, 8, 250, YT, True)]),
        # what ends the session or the TV's evening ends the stay, and hides how the next app came to the front
        *(([front(T, NF, 100), cut, front(T + 9, HOME, 350), front(T + 12, NF, 400)],
           [(NF, 4, None, None, False), (HOME, 3, 50, NF, False)])
          for cut in (line(T + 4, "power", state="Active Standby"), line(T + 4, "session.down", why="lost"),
                      line(T + 4, "session.up"), line(T + 4, "clock", step=9), line(T + 4, "watch.stop"))),
    ],
)  # fmt: skip
def test_the_lines_read_as_stays_each_with_what_came_down_and_what_the_tv_showed_next(lines, ended):
    *found, last = watch.stays(lines)
    assert [(x.app, x.end - x.start, x.down, x.then, x.heard) for x in found] == ended
    assert last.end is None and lines[last.line] == lines[-1]


def test_nothing_in_front_is_no_stay_and_the_place_before_says_whether_the_first_was_heard():
    assert watch.stays([line(T, "session.up"), line(T, "power", state="Active")]) == []
    assert [x.heard for x in watch.stays(quick(), heard=True)] == [True, True]


@pytest.mark.parametrize(
    ("change", "is_one"),
    [
        ({}, True),
        ({"end": T + 59}, True),
        ({"end": T + 60}, False),
        ({"end": T + 61}, False),
        ({"end": None, "then": None}, False),  # still in front
        ({"down": didit.LITTLE_DOWN - 1}, True),
        ({"down": didit.LITTLE_DOWN}, False),
        ({"down": None}, False),
        ({"app": HOME}, False),
        ({"app": SETTINGS}, False),
        ({"app": HDMI}, False),
        ({"app": "airplay"}, False),
        ({"then": YT}, False),
        ({"then": None}, False),  # the TV went off, or the session was lost
        ({"heard": False}, False),  # it was in front before anyone listened
    ],
)
def test_a_quick_exit_is_an_app_back_at_the_home_screen_within_a_minute_with_little_down(change, is_one):
    stay = {"line": 0, "app": NF, "start": T, "heard": True, "end": T + 15, "down": 9000, "then": HOME}
    assert watch.quick_exit(watch.Stay(**{**stay, **change})) is is_one


def refused(t: float, rule: str | None = RULE, filter_id: int | None = 0, blocked=True) -> adguard.DnsRecord:
    name = NAME if rule is None else rule.strip("|^")
    return adguard.DnsRecord(
        t, "192.0.2.10", name, "A", None, blocked, "FilteredBlackList", rule, filter_id, None, False, 0.1
    )


@pytest.mark.parametrize(
    ("record", "found"),
    [
        (refused(T - didit.SLACK), [RULE]),
        (refused(T - didit.SLACK - 0.1), []),
        (refused(T + 15 + didit.SLACK), [RULE]),
        (refused(T + 15 + didit.SLACK + 0.1), []),
        (refused(T, "||list.example^"), []),
        (
            refused(T, filter_id=48),
            [],
        ),  # a shared list holds the same rule, and would refuse the name without it
        (refused(T, None, None), []),
        (refused(T, blocked=False), []),
    ],
)
def test_a_block_is_behind_a_stay_when_it_refused_something_in_its_minutes(record, found):
    stay = watch.Stay(0, NF, T, True, T + 15, 9000, HOME)
    assert watch.behind(stay, [record], [OTHER, RULE]) == found


# ---- the live look ---------------------------------------------------------------------------------------
class Bench:
    """A gateway with two blocks of its own in force, an app it has seen working, and the watch over them."""

    def __init__(self, w: World, blocks: tuple[str, ...] = (RULE, OTHER)):
        self.w, self.now = w, T + 60
        self.events = Path(w.s.state_dir) / tvlive.EVENTS_FILE
        self.record = Store(w.s.db_path)
        worked_before(self.record, NF, "nflxvideo.net", 21.0)
        for rule in blocks:
            localrules.add_machine_rule(w.s.auto_rules, rule, "It reports viewing.", T - 86400)
        w.filter.apply([])
        w.settle()  # the record of both
        self.log: list[adguard.DnsRecord] = []
        self.reaches: float | None = None  # where the filter's log ends; None: now
        self.read_from: list[float] = []
        self.opened = 0
        self.kernel: list[walls.Sample] = []  # what the port walls logged
        self.said: list[str] = []

    def refusals(self, since: float):
        self.read_from.append(since)
        reaches = self.now if self.reaches is None else self.reaches
        return [r for r in self.log if since <= r.t <= reaches], reaches

    def store(self):
        self.opened += 1
        return db.connect(self.w.s.db_path, readonly=True)

    @property
    def watch(self) -> watch.Watch:
        system = watch.System(
            lambda: self.w.filter.system,
            self.refusals,
            self.store,
            lambda since: [x for x in self.kernel if x.t >= since],
            lambda: self.now,
            self.said.append,
        )
        return watch.Watch(self.w.s, self.w.prof, system)

    def heard(self, *lines: str) -> None:
        with open(self.events, "a", encoding="utf-8") as fh:
            fh.writelines(lines)

    def look(self, *lines: str) -> list[str]:
        """The live reading wrote `lines`, and the watch looked: the blocks that stand, in the filter too."""
        self.heard(*lines)
        self.watch.look()
        return self.standing()

    def standing(self) -> list[str]:
        assert self.w.filter.own() == self.w.file()
        return self.w.file()


@pytest.fixture
def w(machine_gateway) -> World:  # noqa: F811
    return machine_gateway


@pytest.fixture
def b(w, tmp_path, monkeypatch) -> Bench:
    (tmp_path / "run").mkdir()
    monkeypatch.setattr(watch, "RUN", str(tmp_path / "run"))
    return Bench(w)


@pytest.fixture
def on(b) -> Bench:
    """The same gateway once the watch has found its place: the TV is on, its home screen in front."""
    assert b.look(line(T - 600, "session.up"), front(T - 600, HOME, 1)) == [RULE, OTHER]
    return b


def test_a_block_that_refused_something_as_an_app_failed_to_start_is_taken_back_at_once(on):
    on.log = [refused(T + 2), refused(T - 900, OTHER), refused(T + 2, "||list.example^", 48)]
    assert on.look(quick()[0]) == [RULE, OTHER] and on.opened == 0 and on.read_from == []
    assert on.look(quick()[1]) == [OTHER]
    assert on.w.rows()[RULE][::2] == ["reverted", "an app failed to start behind it"]
    assert localrules.machine_taken_back(on.w.s.auto_rules) == {NAME: "2026-10-26"}
    assert on.said == [watch.TOOK_BACK] and NAME not in watch.TOOK_BACK
    assert on.read_from == [T - didit.SLACK] and on.opened == 1


@pytest.mark.parametrize(
    "lines",
    [
        quick(app_id=NEW_APP),  # never seen working: its exit proves nothing
        quick(seconds=61),
        quick(down=2 * MB),
        quick(T - 3600),  # nothing was refused then
    ],
)
def test_an_exit_that_proves_nothing_takes_nothing_back(on, lines):
    on.log = [refused(T + 2), refused(T + 2, OTHER)]
    assert on.look(*lines) == [RULE, OTHER] and on.said == []


def test_a_look_reads_no_stay_twice_and_keeps_the_one_still_in_front(on):
    on.look(*quick())
    assert len(on.read_from) == 1
    assert on.look() == on.look(line(T + 20, "alive")) == [RULE, OTHER] and len(on.read_from) == 1
    on.look(*quick(T + 30))
    assert len(on.read_from) == 2
    assert on.events.read_bytes()[watch.read_place().at :] == quick(T + 30)[1].encode()


def test_without_a_place_the_watch_starts_at_the_end_with_the_app_in_front(b):
    """After a restart the stays that ended are old; the one not ended yet is judged when it ends."""
    b.log = [refused(T + 2), refused(T + 32, OTHER)]
    again = quick(T + 30)
    assert b.look(*quick(), again[0]) == [RULE, OTHER]
    assert b.look(again[1]) == [RULE]


def test_a_file_cut_short_is_read_from_its_start_and_a_line_cut_short_when_it_is_whole(on):
    on.look(*[line(T - 500 + i, "alive") for i in range(9)])
    on.events.write_bytes(b"")  # logrotate's copytruncate
    on.log = [refused(T + 2)]
    last = quick()[1]
    assert on.look(front(T - 5, HOME, 1), quick()[0], last[:20]) == [RULE, OTHER]
    assert on.look(last[20:]) == [OTHER]


def test_no_file_of_lines_is_nothing_to_do(b):
    b.watch.look()
    assert b.standing() == [RULE, OTHER] and not b.read_from


def test_lines_written_while_the_watch_looks_are_read_before_it_ends(on):
    """The path unit does not see a change while its service runs."""
    on.log = [refused(T + 2), refused(T + 32, OTHER)]
    first, real = quick(seconds=10), on.refusals
    on.refusals = lambda since: (on.read_from or on.heard(*quick(T + 30)), real(since))[1]
    assert on.look(*first) == []


def test_a_filter_that_has_not_written_the_minute_down_is_asked_again_and_then_at_the_next_look(on):
    """AdGuard Home keeps its last lookups in memory, and a gateway without its password reads the file."""
    on.reaches = T
    on.log = [refused(T + 2)]
    assert on.look(*quick()) == [RULE, OTHER]
    assert len(on.read_from) == watch.LOG_TRIES and len(on.w.filter.slept) == watch.LOG_TRIES - 1
    on.reaches = T + 15
    assert on.look(line(T + 90, "alive")) == [OTHER]


def test_a_minute_the_filter_never_wrote_down_is_waited_for_an_hour_at_most(on):
    on.reaches, on.now = T, T + 15 + watch.LOG_WAIT + 1
    on.look(*quick())
    assert len(on.read_from) == 1 and on.look(line(T + 90, "alive")) and len(on.read_from) == 1


def test_while_something_else_changes_the_rules_the_block_waits_for_the_next_look(on, monkeypatch):
    on.log = [refused(T + 2)]
    with localrules.exclusive(on.w.s.state_dir):
        assert on.look(*quick()) == [RULE, OTHER]
    assert set(on.said) == {machine.LOCKED}
    assert on.look() == [OTHER]


def test_what_an_earlier_look_could_not_write_to_the_filter_is_made_good_first(on):
    localrules.remove_machine_rule(on.w.s.auto_rules, OTHER, taken_back=T)
    on.log = [refused(T + 2)]
    assert on.look(*quick()) == []


def test_a_gateway_with_no_block_of_its_own_reads_neither_log_nor_store(on):
    for rule in (RULE, OTHER):
        localrules.remove_machine_rule(on.w.s.auto_rules, rule)
    on.w.settle()
    assert on.look(*quick()) == []
    on.watch.settled()
    assert not on.read_from and not on.opened


# ---- the hourly question ---------------------------------------------------------------------------------
def asked(b: Bench) -> Path:
    return Path(b.w.s.state_dir) / watch.ASKED


def refused_then(b: Bench, t: float, rule: str) -> None:
    b.w.sql(
        "INSERT INTO dns(t, qname, qtype, blocked, rule) VALUES (?, ?, 'A', 1, ?)", t, rule.strip("|^"), rule
    )


@pytest.mark.parametrize(
    "seconds",
    [15, 200],  # one quick exit, which alone is never shown to the owner, and a start that stalled
)
def test_the_hourly_question_takes_back_what_the_live_look_could_not_see(b, seconds):
    stored(b.record, opened(T - 600, (NF, T, seconds)))
    refused_then(b, T + 2, RULE)
    refused_then(b, T - 300, OTHER)
    # the block had refused the same before, so nothing calls it a likely cause
    refused_then(b, T - 86400, RULE)
    b.now = T + 4 * 3600
    b.watch.settled()
    assert b.standing() == [OTHER] and b.w.rows()[RULE][2] == ledger.FAILED_BEHIND
    assert asked(b).read_text() == f"{b.now:.0f}\n"


def test_an_hourly_reading_alone_is_enough_for_the_hourly_question(b):
    b.record.reading(T, "Active", NF)
    b.record.reading(T + 3600, "Active", NF)
    refused_then(b, T + 1800, RULE)
    b.now = T + 5 * 3600
    b.watch.settled()
    assert b.standing() == [OTHER]


def test_a_start_that_had_not_settled_at_the_last_question_is_asked_about_again(b):
    stored(b.record, opened(T - 600, (NF, T, 15)))
    refused_then(b, T + 2, RULE)
    for hours, standing in ((1, [RULE, OTHER]), (2, [RULE, OTHER]), (3, [RULE, OTHER]), (4, [OTHER])):
        b.now = T + hours * 3600
        b.watch.settled()
        assert b.standing() == standing, hours


@pytest.mark.parametrize(
    ("last", "since"),
    [
        (None, T - watch.overlap()),
        ("not a time", T - watch.overlap()),
        (T - 3600, T - 3600 - watch.overlap()),
        (T + 86400, T - watch.overlap()),  # the clock went back
        (T - 40 * 86400, T - watch.LONGEST),
    ],
)
def test_the_hourly_question_starts_where_the_last_ended_less_what_was_settling(b, monkeypatch, last, since):
    froms = []

    def nothing(conn, prof, t, now, gw_ip):
        froms.append((t, now, gw_ip))
        return didit.Verdict("unknown", t, now, [], 0, 0, None, "")

    monkeypatch.setattr(watch.didit, "since", nothing)
    if last is not None:
        asked(b).write_text(f"{last}\n", encoding="utf-8")
    b.now = T
    b.watch.settled()
    assert froms == [(since, T, b.w.s.gw_ip)]


def test_the_hourly_question_is_asked_again_while_the_rules_are_held(b):
    stored(b.record, opened(T - 600, (NF, T, 15)))
    refused_then(b, T + 2, RULE)
    b.now = T + 4 * 3600
    with localrules.exclusive(b.w.s.state_dir):
        b.watch.settled()
    assert b.standing() == [RULE, OTHER] and not asked(b).exists()
    b.watch.settled()
    assert b.standing() == [OTHER] and asked(b).exists()


def test_the_hourly_question_first_mends_a_filter_that_missed_a_take_back(b):
    localrules.remove_machine_rule(b.w.s.auto_rules, RULE, taken_back=T)
    b.watch.settled()
    assert b.standing() == [OTHER]


# ---- the repair (design decision 159) --------------------------------------------------------------------
STRONG, STRONG2 = "cdn9.nflxvideo.net", "x.nflxvideo.net"  # under a site the app reached on earlier evenings
NEW, NEW2 = "a.start.example", "b.start.example"  # nothing is known of them but that they were refused
DAY = 86400


def allow(name: str) -> str:
    return f"@@||{name}^"


class Repair(Bench):
    """The same gateway with no block of its own, AUTO_ALLOW=on, and shared lists that refuse three names."""

    def __init__(self, w: World, auto_allow: str = "on"):
        w.s = w.filter.s = dataclasses.replace(w.s, auto_allow=auto_allow)
        w.filter.system = dataclasses.replace(w.filter.system, now=lambda: self.now)
        super().__init__(w, ())
        self.list = w.lists(*(f"||{name}^" for name in (STRONG, STRONG2, NEW, NEW2)))

    def fails(self, *names: str, at: float = T, app: str = NF, known: bool = True) -> list[str]:
        """The app failed at `at` while `names` were refused to the TV, and the watch looked a minute later.
        Without `known` the live reading could not say what came down."""
        self.log += [refused(at + 2, f"||{name}^", self.list) for name in names]
        self.now = at + 60
        lines = quick(at, app)
        return self.look(*(lines if known else [re.sub(r', "tx": \d+', "", ln) for ln in lines]))

    def works(self, at: float, seconds: float = 90, down: int = 2 * MB) -> list[str]:
        self.now = at + seconds
        return self.look(*quick(at, seconds=seconds, down=down))

    def recorded(self, at: float, seconds: float, *names: str, down: int = 0, own: str | None = None) -> None:
        """The same in the store alone, which the hourly question reads."""
        stored(self.record, opened(at - 600, (NF, at, seconds)))
        if down:
            self.record.talk(at + 2, "nflxvideo.net", down_=down)
        for name in names:
            self.w.sql(
                "INSERT INTO dns(t, qname, qtype, blocked, rule, filter_id) VALUES (?, ?, 'A', 1, ?, ?)",
                at + 2, name, own or f"||{name}^", 0 if own else self.list,
            )  # fmt: skip

    def asked_at(self, t: float) -> list[str]:
        self.now = t
        self.watch.settled()
        return self.standing()

    def state(self) -> list[tuple[str, str]]:
        return [(e.name, e.trial) for e in localrules.machine_allows(self.w.s.auto_rules)]

    def dropped(self) -> list[tuple[str, str]]:
        found = localrules.dropped_allows(self.w.s.auto_rules, self.now)
        return [(d.name, d.app) for d in found]


@pytest.fixture
def r(w, tmp_path, monkeypatch) -> Repair:
    (tmp_path / "run").mkdir()
    monkeypatch.setattr(watch, "RUN", str(tmp_path / "run"))
    bench = Repair(w)
    bench.look(line(T - 600, "session.up"), front(T - 600, HOME, 1))
    return bench


def test_a_name_of_a_site_the_app_uses_is_allowed_at_its_first_failed_start(r):
    assert r.fails(NEW, STRONG) == [allow(STRONG)]
    assert r.state() == [(STRONG, NF)] and r.said == [watch.ALLOWED]
    assert (
        STRONG not in watch.ALLOWED + watch.NO_ALLOW + watch.ALLOW_OUT
    )  # the journal dates it to the second


@pytest.mark.parametrize(
    ("before", "gap", "allowed"),
    [
        (None, 60, [NEW]),
        (None, 15 + didit.CLUSTER, [NEW]),
        (None, 16 + didit.CLUSTER, []),  # two evenings' chances, not one app that will not start
        ("refused", 60, []),  # the list refused it while the app worked
        ("worked", 60, []),  # the app started between the two
    ],
)
def test_a_name_never_refused_before_is_allowed_once_the_app_has_failed_twice_in_ten_minutes(
    r, before, gap, allowed
):
    if before == "refused":
        refused_then(r, T - DAY, f"||{NEW}^")
    assert r.fails(NEW) == []
    if before == "worked":
        r.works(T + 20, 70)
        gap += 60
    assert r.fails(NEW, at=T + gap) == [allow(name) for name in allowed]


def test_one_name_is_allowed_for_each_failed_start_and_the_next_one_when_it_did_not_help(r):
    assert r.fails(NEW, NEW2) == []
    assert r.fails(NEW, NEW2, at=T + 100) == [allow(NEW)]
    assert r.look() == [allow(NEW)]
    assert r.fails(NEW2, at=T + 200) == [allow(NEW2)] and r.dropped() == [(NEW, NF)]
    assert r.w.rows()[allow(NEW)] == ["reverted", "repair", "the app still failed"]
    assert r.works(T + 300) == [allow(NEW2)] and r.state() == [(NEW2, "")]
    assert r.said == [watch.ALLOWED, watch.ALLOW_OUT, watch.ALLOWED]


@pytest.mark.parametrize(
    ("at", "then", "state"),
    [
        (T + 40, (), [(STRONG, NF)]),  # it began before the allow was made, at T + 60
        (T + 90, (STRONG,), [(STRONG, NF)]),  # the filter still refused the name: the allow was not in force
        (T + 90, (), []),
    ],
)
def test_only_a_start_with_the_allow_in_force_says_that_it_did_not_help(r, at, then, state):
    r.fails(STRONG)
    r.fails(*then, at=at)
    assert r.state() == state


@pytest.mark.parametrize(
    ("seconds", "down", "state"),
    [
        (60, 2 * MB, ""),
        (59, 2 * MB, NF),  # left within a minute, with something down: it says nothing
        (200, 9000, NF),  # back at the home screen with almost nothing down: it may have stalled
        (didit.STALL_MAX, 9000, ""),
    ],
)
def test_the_allow_is_kept_once_the_app_stays_in_front(r, seconds, down, state):
    r.fails(STRONG)
    assert r.works(T + 100, seconds, down) == [allow(STRONG)]
    assert r.state() == [(STRONG, state)]
    assert r.w.rows()[allow(STRONG)][0] == (None if state else "kept")


def test_a_start_that_failed_is_answered_once_though_the_record_shows_it_for_hours(r):
    """The live look allowed the name, and the app started: the hourly question meets the same failed start."""
    r.recorded(T, 15, STRONG, STRONG2)
    r.fails(STRONG, STRONG2)
    r.works(T + 100)
    for hours in (4, 5, 6):
        assert r.asked_at(T + hours * 3600) == [allow(STRONG)]
    assert r.state() == [(STRONG, "")] and r.said == [watch.ALLOWED]


def test_the_hourly_question_repairs_what_the_live_look_could_not_see_and_ends_its_trial(r):
    r.recorded(T, 200, STRONG)  # it stalled
    assert r.fails(STRONG, known=False) == [] and r.asked_at(T + 3600) == []
    assert r.asked_at(T + 4 * 3600) == [allow(STRONG)] and r.state() == [(STRONG, NF)]
    r.recorded(T + 5 * 3600, 300, down=3 * MB)
    r.asked_at(T + 6 * 3600)
    assert r.state() == [(STRONG, NF)]  # its bytes have not settled
    r.asked_at(T + 9 * 3600)
    assert r.state() == [(STRONG, "")]


def test_the_record_ends_a_trial_that_did_not_help(r):
    r.fails(STRONG)
    r.recorded(T + 3600, 200)
    assert r.asked_at(T + 5 * 3600) == [] and r.dropped() == [(STRONG, NF)]


def test_an_app_that_worked_since_needs_no_allow(r):
    r.recorded(T, 15, STRONG)
    r.recorded(T + 1200, 900, down=3 * MB)
    assert r.asked_at(T + 6 * 3600) == []


@pytest.mark.parametrize(("days", "state"), [(14, [(STRONG, NF)]), (14.1, [])])
def test_an_allow_nothing_proved_in_two_weeks_goes_and_may_be_tried_again(r, days, state):
    r.fails(STRONG)
    r.asked_at(T + 60 + days * DAY)
    assert r.state() == state and r.dropped() == []
    assert r.w.rows()[allow(STRONG)][2] == ("never shown to help" if not state else localrules.ALLOW_REASON)


def forgotten(r: Repair) -> None:
    assert localrules.forget_viewing(r.w.s.auto_rules, r.w.s.state_dir)


@pytest.mark.parametrize(("days", "stands"), [(13, True), (14.9, False)])
def test_after_a_forget_no_start_ends_a_trial_and_the_allow_goes_two_weeks_after_its_day(r, days, stands):
    """Which app the allow was for is gone, so neither look may count a start of that app, or of any."""
    r.fails(STRONG)
    forgotten(r)
    assert r.works(T + 200) == [allow(STRONG)] and r.fails(at=T + 400) == [allow(STRONG)]
    r.recorded(T + 1200, 900, down=3 * MB)
    assert r.asked_at(T + 6 * 3600) == [allow(STRONG)]
    (entry,) = localrules.machine_allows(r.w.s.auto_rules)
    assert entry.on_trial and entry.trial == ""
    assert r.asked_at(T + days * DAY) == ([allow(STRONG)] if stands else []) and r.dropped() == []


@pytest.mark.parametrize(("days", "again"), [(29, []), (31, [allow(STRONG)])])
def test_after_a_forget_a_name_that_did_not_help_is_held_off_for_every_app(r, days, again):
    worked_before(r.record, YT, "nflxvideo.net", 22.0)
    r.fails(STRONG)
    assert r.fails(at=T + 100) == []
    forgotten(r)
    assert r.dropped() == [(STRONG, "")]
    worked_before(r.record, YT, "nflxvideo.net", days * 24 - 48 + 21.0)
    assert r.fails(STRONG, at=T + days * DAY, app=YT) == again


def test_a_kept_allow_goes_when_no_shared_list_refuses_the_name_any_more(r):
    r.fails(STRONG)
    r.works(T + 100)
    assert r.asked_at(T + DAY) == [allow(STRONG)]
    r.w.lists(f"||{NEW}^")
    assert r.asked_at(T + 2 * DAY) == [] and r.dropped() == []
    assert r.w.rows()[allow(STRONG)] == ["reverted", "repair", "the list no longer refuses it"]


@pytest.mark.parametrize(("days", "again"), [(29, []), (31, [allow(STRONG)])])
def test_a_name_that_did_not_help_is_not_tried_again_for_thirty_days(r, days, again):
    r.fails(STRONG)
    assert r.fails(at=T + 100) == []
    worked_before(r.record, NF, "nflxvideo.net", days * 24 - 48 + 21.0)  # its picture is of the last 28 days
    assert r.fails(STRONG, at=T + days * DAY) == again


@pytest.mark.parametrize("hourly", [False, True])
def test_a_block_of_the_gateways_own_behind_the_same_start_goes_and_nothing_is_allowed(r, hourly):
    localrules.add_machine_rule(r.w.s.auto_rules, RULE, "x", T - DAY)
    r.w.settle()
    r.recorded(T, 15, STRONG)
    r.recorded(T, 15, NAME, own=RULE)
    if not hourly:
        r.log = [refused(T + 2)]
        assert r.fails(STRONG) == []
    assert r.asked_at(T + 4 * 3600) == r.asked_at(T + 5 * 3600) == []
    assert list(localrules.machine_taken_back(r.w.s.auto_rules)) == [NAME] and r.said == [watch.TOOK_BACK]


@pytest.mark.parametrize("auto_allow", ["off", "on"])
def test_off_allows_nothing_and_still_ends_the_trial_of_what_stands(r, auto_allow):
    r.fails(STRONG)
    r.w.s = r.w.filter.s = dataclasses.replace(r.w.s, auto_allow=auto_allow)
    stands = [allow(NEW)] if auto_allow == "on" else []
    assert r.fails(NEW, at=T + 100) == stands
    assert r.dropped() == [(STRONG, NF)]


def test_off_reads_neither_the_log_nor_the_store_for_a_failed_start(w, tmp_path, monkeypatch):
    (tmp_path / "run").mkdir()
    monkeypatch.setattr(watch, "RUN", str(tmp_path / "run"))
    off = Repair(w, "off")
    off.look(line(T - 600, "session.up"), front(T - 600, HOME, 1))
    assert off.fails(STRONG) == off.asked_at(T + 4 * 3600) == []
    assert not off.read_from and not off.opened


def test_a_gateway_with_no_record_yet_has_nothing_to_repair(r):
    os.unlink(r.w.s.db_path)
    r.store = None
    assert r.fails(STRONG) == r.asked_at(T + 4 * 3600) == []


def test_an_app_never_seen_working_and_a_day_with_no_allow_left_get_none(r, monkeypatch):
    assert r.fails(STRONG, app=NEW_APP) == []
    monkeypatch.setattr(machine, "ALLOWS_A_DAY", 0)
    assert r.fails(STRONG, at=T + 100) == []


def test_while_something_else_changes_the_rules_the_repair_waits_for_the_next_look(r, monkeypatch):
    with localrules.exclusive(r.w.s.state_dir):
        assert r.fails(STRONG) == []
    assert r.look() == [allow(STRONG)]
    with localrules.exclusive(r.w.s.state_dir):
        r.works(T + 100)
        assert r.state() == [(STRONG, NF)]
    r.look()
    assert r.state() == [(STRONG, "")]


# ---- a port wall the gateway put up (design decision 161) -------------------------------------------------
WALL_UP = T - 3600  # when the night's run put them up


class Walled(Repair):
    """The same gateway with both port walls on auto, and put up by the gateway."""

    def __init__(self, w: World, **more):
        super().__init__(w)
        w.s = w.filter.s = dataclasses.replace(w.s, strict_ports="auto", clock_port="auto", **more)
        for wall, value in ports.UP.items():
            ports.put_decided(w.s.state_dir, wall, ports.Decided(value, WALL_UP, ports.CLEAN))

    def refuses(self, *walls_: str, at: float = T + 2) -> None:
        self.kernel += [walls.Sample(at, PREFIX[wall], "udp", "203.0.113.5", 5222) for wall in walls_]

    def up(self) -> list[str]:
        """The walls that stand, and each that does not is down by the watch's word, dated by its day."""
        found = ports.read_decided(self.w.s.state_dir)
        down = {w: d for w, d in found.items() if d.value != ports.UP[w]}
        assert all(d == ports.taken_down(w, self.now) for w, d in down.items())
        return sorted(found.keys() - down.keys())

    def asked_for(self) -> list[str]:
        """The walls tvgw-walls.service is asked to open."""
        return watch.read_text(watch.beside(ports.REQUEST)).split()


PREFIX = {"strict": "tvgw-oddport", "clock": "tvgw-ntp"}


@pytest.fixture
def wd(w, tmp_path, monkeypatch) -> Walled:
    (tmp_path / "run").mkdir()
    monkeypatch.setattr(watch, "RUN", str(tmp_path / "run"))
    bench = Walled(w)
    bench.look(line(T - 600, "session.up"), front(T - 600, HOME, 1))
    return bench


@pytest.mark.parametrize("hourly", [False, True])
@pytest.mark.parametrize("shut", [("strict",), ("clock",), ("clock", "strict")])
def test_a_wall_that_refused_something_as_an_app_failed_to_start_is_taken_down_and_nothing_is_allowed(
    wd, shut, hourly
):
    """A shared list refused a name the app uses in the same minutes, which alone would be allowed at once."""
    wd.refuses(*shut)
    wd.recorded(T, 15, STRONG)
    assert (wd.asked_at(T + 4 * 3600) if hourly else wd.fails(STRONG)) == []
    assert wd.up() == sorted({"clock", "strict"} - set(shut)) and sorted(wd.asked_for()) == list(shut)
    assert sorted(wd.said) == sorted(watch.OPENED[wall] for wall in shut)
    wd.look()
    for hours in (5, 6):  # the record shows the same start for hours
        assert wd.asked_at(T + hours * 3600) == []
    assert len(wd.said) == len(shut)


@pytest.mark.parametrize("hourly", [False, True])
def test_a_block_of_the_gateways_own_behind_the_same_start_goes_alone_and_the_wall_stays(wd, hourly):
    localrules.add_machine_rule(wd.w.s.auto_rules, RULE, "x", T - DAY)
    wd.w.settle()
    wd.refuses("strict")
    wd.recorded(T, 15, NAME, own=RULE)
    wd.log = [refused(T + 2)]
    assert (wd.asked_at(T + 4 * 3600) if hourly else wd.fails()) == []
    assert wd.up() == ["clock", "strict"] and wd.said == [watch.TOOK_BACK] and wd.asked_for() == []


@pytest.mark.parametrize(
    ("at", "stands"),
    [
        (T - didit.SLACK, False),
        (T - didit.SLACK - 0.1, True),
        (T + 15 + didit.SLACK, False),
        (T + 15 + didit.SLACK + 0.1, True),
    ],
)
def test_only_what_a_wall_refused_in_the_starts_minutes_counts(wd, at, stands):
    wd.refuses("strict", at=at)
    wd.fails()
    assert ("strict" in wd.up()) is stands


def test_a_sample_from_before_the_wall_went_up_was_let_through(wd):
    """The same line is logged while the wall only counts."""
    ports.put_decided(wd.w.s.state_dir, "strict", ports.Decided("yes", T + 3, ports.CLEAN))
    wd.refuses("strict", at=T + 2)
    wd.fails()
    assert wd.up() == ["clock", "strict"]


@pytest.mark.parametrize("home", ["up", "open"])
def test_the_home_side_walls_line_is_none_of_the_watchs(wd, home):
    """Its line, taken down on the day of a start, was looked up among the port walls, which ended the hourly
    question with an error (design decision 163)."""
    line = ports.Decided(home, ports.midnight(T), ports.TAKEN_DOWN if home == "open" else ports.COUNTED)
    for wall in ports.UP:
        ports.put_decided(wd.w.s.state_dir, wall, None)
    ports.put_decided(wd.w.s.state_dir, ports.HOME, line)
    wd.refuses("strict")
    wd.recorded(T, 15, STRONG)
    assert wd.asked_at(T + 4 * 3600) == [allow(STRONG)]
    assert ports.read_decided(wd.w.s.state_dir) == {ports.HOME: line} and wd.asked_for() == []


@pytest.mark.parametrize("app", [NEW_APP, SETTINGS])
def test_an_app_never_seen_working_takes_no_wall_down(wd, app):
    wd.refuses("strict")
    wd.fails(app=app)
    assert wd.up() == ["clock", "strict"]


@pytest.mark.parametrize("owners", [{"strict_ports": "yes"}, {"strict_ports": "yes", "clock_port": "none"}])
def test_a_wall_the_owner_wrote_is_never_taken_down(wd, owners):
    """The same start is then repaired as it would be without a wall."""
    wd.w.s = wd.w.filter.s = dataclasses.replace(wd.w.s, **owners)
    wd.refuses("strict")
    wd.recorded(T, 15, STRONG)
    before = ports.read_decided(wd.w.s.state_dir)
    assert wd.fails(STRONG) == wd.asked_at(T + 4 * 3600) == [allow(STRONG)]
    assert ports.read_decided(wd.w.s.state_dir) == before and wd.asked_for() == []


def test_with_no_repair_and_no_block_a_wall_goes_down_without_waiting_for_the_filters_log(wd):
    wd.w.s = wd.w.filter.s = dataclasses.replace(wd.w.s, auto_allow="off")
    wd.refuses("strict")
    wd.fails()
    assert wd.up() == ["clock"] and wd.read_from == [] and wd.w.filter.slept == []


def test_a_kernel_log_that_cannot_be_read_is_said_and_the_start_is_repaired(wd):
    def unreadable(since):
        raise RuntimeError("journalctl rc=1: no journal")

    wd.kernel = type("Unreadable", (), {"__iter__": lambda self: unreadable(0)})()
    assert wd.fails(STRONG) == [allow(STRONG)] and wd.up() == ["clock", "strict"]
    assert wd.said[0] == (
        "tvgw watch: what the port walls refused could not be read: journalctl rc=1: no journal"
    )


def test_the_real_system_reads_both_walls_samples_from_the_kernels_log(w, monkeypatch):
    asked = []

    def journal(since, pattern):
        asked.append((since, pattern))
        return [f"{T + 2:.6f} gw kernel: tvgw-ntp: IN=eth0 DST=203.0.113.9 PROTO=UDP SPT=1 DPT=123"]

    monkeypatch.setattr(watch.ingest, "journal_kernel_lines", journal)
    (sample,) = watch.live(w.s, w.prof).samples(T + 0.5)
    assert (sample.t, sample.prefix) == (T + 2, "tvgw-ntp")
    assert asked == [(f"@{int(T)}", "(tvgw-oddport|tvgw-ntp): ")]


def test_an_app_that_worked_is_judged_without_reading_what_only_a_failed_start_needs(tmp_path):
    """The path unit starts this at every change of the app in front."""
    conf, run = tmp_path / "tvgw.conf", tmp_path / "run"
    conf.write_text(f"AUTO_ALLOW=on\nSTRICT_PORTS=auto\nAUTO_RULES={tmp_path}/auto.rules\n", encoding="utf-8")
    run.mkdir()
    lines = [front(T - 9, HOME, 1), *quick(T, seconds=1200, down=50 * MB)]
    (tmp_path / tvlive.EVENTS_FILE).write_text("".join(lines), encoding="utf-8")
    (run / watch.PLACE).write_text('{"at": 0, "heard": true, "end": 1}', encoding="utf-8")
    code = (
        "import sys; from tvgw import config, profile, watch;"
        f" watch.RUN = {str(run)!r}; s = config.load({str(conf)!r});"
        " import dataclasses; s = dataclasses.replace(s, state_dir=sys.argv[1]);"
        " assert watch.main(s, profile.load('lg-webos')) == 0;"
        " print(*sorted(m[5:] for m in sys.modules if m.startswith('tvgw.')))"
    )
    done = subprocess.run(
        [sys.executable, "-c", code, str(tmp_path)],
        capture_output=True,
        text=True,
        check=True,
        env=os.environ,
    )
    heavy = {
        "machine",
        "analyst",
        "policy",
        "listguard",
        "adguardcfg",
        "aghinstall",
        "didit",
        "verify",
        "ports",
    }
    assert not heavy & set(done.stdout.split()) and "watch" in done.stdout.split()
    assert json.loads((run / watch.PLACE).read_text())["at"] == len("".join(lines[:2]).encode())


def test_tvgw_status_says_who_opened_a_port_wall_again(w):
    """(decision 161) Counted with the change ledger's rows, and dated by no second of the TV's use."""
    told = (("strict", "watch"), ("clock", "watch"), ("clock", "owner"), ("clock", "nobody"))
    rows = [
        ledger._spool_row([f"{NOW + i}", "ports", "down", *words], w.s, None) for i, words in enumerate(told)
    ]
    assert rows.pop() is None
    with closing(db.connect(w.s.db_path)) as conn, conn:
        ledger.write(conn, rows)
    for t in (NOW - 100, NOW + 100):
        w.sql("INSERT INTO ingest_runs(t, seconds, warnings) VALUES (?, 1, '[]')", t)
    w.sql("INSERT INTO verify(t, ok) VALUES (?, 1)", NOW - 50)
    with closing(db.connect(w.s.db_path)) as conn:
        found = since._ledger(conn, verify.Result(t=NOW + 200))
    assert [e.words for e in found] == [
        "the gateway opened the clock port again after an app failed to start",
        "the gateway opened the unusual ports again after an app failed to start",
        "the clock port was opened again by hand",
    ]
    assert all(since.parse(since.line_of(e)) == e for e in found)


def test_the_watchs_folder_is_the_recorded_runs():
    source = (ROOT / "src/tvgw/verify.py").read_text(encoding="utf-8")
    assert f'STATUS = "{watch.RUN}/status.txt"' in source  # the constant itself is a test's own folder here


# ---- what is told ----------------------------------------------------------------------------------------
def test_tvgw_status_says_what_the_watch_took_back_and_has_other_words_for_what_a_person_did(w):
    """`tvgw machine take-back` and a line deleted by hand are no failed app."""
    for name, why in (
        (NAME, ledger.FAILED_BEHIND),
        ("b.example.net", ledger.FAILED_BEHIND),
        ("c.example.net", "by the owner"),
    ):
        w.sql("UPDATE auto_rules SET added_t = added_t - 86401")  # one a day
        assert w.add(name) == ""
        w.take_back(f"||{name}^", why)
    for t in (NOW - 100, NOW + 100):
        w.sql("INSERT INTO ingest_runs(t, seconds, warnings) VALUES (?, 1, '[]')", t)
    w.sql("INSERT INTO verify(t, ok) VALUES (?, 1)", NOW - 50)
    with closing(db.connect(w.s.db_path)) as conn:
        found = since._ledger(conn, verify.Result(t=NOW + 200))
    assert [e.words for e in found] == [
        "the gateway added 3 blocks of its own",
        "the gateway took back 2 blocks of its own after an app failed to start",
        "a block of the gateway's own was taken out",
    ]
    assert all(since.parse(since.line_of(e)) == e for e in found)
    assert since.ledger_words(since.BY_WATCH, 1) == (
        "the gateway took back a block of its own after an app failed to start"
    )
    with closing(db.connect(w.s.db_path)) as conn:
        assert f"The gateway took back its own block of {NAME}: an app failed to start behind it." in (
            ledger.own_blocks(conn, NOW - 10, NOW + 10)
        )


def test_tvgw_status_counts_the_allows_by_what_became_of_them(w):
    names = [f"n{i}.start.example" for i in range(5)]
    for name in names:
        assert w.allow(name) == ""
    machine.keep(w.s, allow(names[0]), w.filter.system)
    for name, why in zip(
        names[1:], (ledger.STILL_FAILED, ledger.UNPROVEN, ledger.UNLISTED, "by the owner"), strict=True
    ):
        w.take_back(allow(name), why)
    for t in (NOW - 100, NOW + 100):
        w.sql("INSERT INTO ingest_runs(t, seconds, warnings) VALUES (?, 1, '[]')", t)
    w.sql("INSERT INTO verify(t, ok) VALUES (?, 1)", NOW - 50)
    with closing(db.connect(w.s.db_path)) as conn:
        found = since._ledger(conn, verify.Result(t=NOW + 200))
    assert {e.words for e in found} == {
        "the gateway allowed 5 names a shared list refused, after an app failed to start",
        "the app started after that, so the gateway's allow stays",
        "the gateway took back 2 allows that did not help",
        "2 allows of the gateway's own were taken out",
    }
    assert since.ledger_words("machine_allow_add", 1) == (
        "the gateway allowed a name a shared list refused, after an app failed to start"
    )
    assert since.ledger_words(since.NO_HELP, 1) == "the gateway took back an allow that did not help"
    assert all(since.parse(since.line_of(e)) == e for e in found)


# ---- the filter's log --------------------------------------------------------------------------------------
def test_the_filters_log_is_read_from_its_file_and_from_its_page_where_it_has_a_password(w, lg, monkeypatch):
    def entry(t: str, name: str) -> dict:
        return {"T": t, "IP": w.s.tv_ip, "QH": name, "QT": "A",
                "Result": {"IsFiltered": True, "Reason": 3, "Rules": [{"Text": f"||{name}^"}]}}  # fmt: skip

    log = Path(w.s.adguard_querylog)
    log.parent.mkdir()
    log.write_text(json.dumps(entry("2026-10-26T09:00:05Z", "file.example")) + "\n", encoding="utf-8")
    at = adguard.parse_time("2026-10-26T09:00:05Z")
    monkeypatch.setattr(watch.time, "time", lambda: at + 60)
    monkeypatch.setattr(aghinstall, "credentials", lambda cfg: (_ for _ in ()).throw(aghinstall.NoPassword()))
    found, reaches = watch.live(w.s, lg).refusals(at - 5)
    assert [(r.qname, r.rule, r.filter_id) for r in found] == [("file.example", "||file.example^", 0)]
    assert reaches == at  # no further than the newest line the file holds
    assert watch.live(w.s, lg).refusals(at + 5) == ([], at + 5)

    page = {"data": [{"time": "2026-10-26T09:00:09Z", "client": w.s.tv_ip, "question": {"name": "page.example"},
                      "reason": "FilteredBlockList", "rules": [{"text": "||page.example^", "filter_list_id": 0}]}],
            "oldest": ""}  # fmt: skip
    monkeypatch.setattr(aghinstall, "credentials", lambda cfg: ("user", "password"))
    monkeypatch.setattr(aghinstall, "querylog", lambda *a, **kw: page)
    found, reaches = watch.live(w.s, lg).refusals(at - 5)
    assert [r.qname for r in found] == ["file.example", "page.example"] and reaches == at + 60


# ---- tvgw watch and its units -------------------------------------------------------------------------------
@pytest.mark.parametrize("requested", [True, False])
def test_the_command_looks_and_asks_the_record_only_when_the_hourly_job_left_its_request(
    b, tmp_path, monkeypatch, requested
):
    ran = []
    monkeypatch.setattr(watch.Watch, "look", lambda self: ran.append("look"))
    monkeypatch.setattr(watch.Watch, "settled", lambda self: ran.append("settled"))
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    pin_paths(monkeypatch, state_dir=str(tmp_path))
    conf = tmp_path / "tvgw.conf"
    conf.write_text("", encoding="utf-8")
    request = Path(watch.beside(watch.REQUEST))
    if requested:
        request.touch()
    assert cli.main(["--conf", str(conf), "watch"]) == 0
    assert ran == ["look", "settled"][: 1 + requested] and not request.exists()
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    assert cli.main(["--conf", str(conf), "watch"]) == 2


def test_a_request_is_gone_before_the_watch_begins(b, monkeypatch):
    """A run that stops asks the record again at the next hour, and not at every line until then."""
    request = Path(watch.beside(watch.REQUEST))
    request.touch()

    def broken(self):
        raise OSError("disk")

    monkeypatch.setattr(watch.Watch, "look", broken)
    with pytest.raises(OSError, match="disk"):
        watch.main(b.w.s, b.w.prof)
    assert not request.exists()


def test_the_units_start_the_watch_for_a_line_of_the_live_reading_and_for_the_hourly_jobs_request(b):
    path = (UNITS / verify.WATCH_PATH).read_text(encoding="utf-8")
    assert re.findall(r"^Path\w+=.*$", path, re.M) == [
        f"PathModified=/var/lib/tvgw/{tvlive.EVENTS_FILE}",
        f"PathChanged=/run/tvgw/{watch.REQUEST}",  # not Exists: see the unit
    ]
    assert exec_lines("tvgw-watch.service") == [("ExecStart", "/usr/local/bin/tvgw watch")]
    service = (UNITS / "tvgw-watch.service").read_text(encoding="utf-8")
    # systemd gives a unit started six times in ten seconds up, and the path unit with it
    assert "\nStartLimitIntervalSec=0\n" in service
    assert "\nLogLevelMax=notice\n" in service and "\nSyslogLevel=notice\n" in service


def test_the_hourly_job_leaves_its_request_last_and_may_write_it():
    script = (ROOT / "deploy" / "bin" / "tvgw-analyze").read_text(encoding="utf-8")
    *_, said, request = [x for x in script.splitlines() if x and not x.startswith("#")]
    assert "latest refreshed" in said and request == f"[ ! -d /run/tvgw ] || : >/run/tvgw/{watch.REQUEST}"
    unit = (UNITS / "tvgw-analyze.service").read_text(encoding="utf-8")
    assert "-/run/tvgw" in re.search(r"^ReadWritePaths=(.*)$", unit, re.M).group(1).split()


@pytest.mark.parametrize(
    ("enabled", "stamp", "works", "asked", "said"),
    [
        ("disabled", False, True, ["enable", "restart"], ""),
        ("enabled", True, True, ["enable", "restart"], ""),
        ("disabled", True, True, [], "stays off"),
        ("disabled", False, False, ["enable"], "WARNING"),
    ],
)
def test_the_installer_starts_the_watch_and_leaves_it_off_where_its_owner_disabled_it(
    tmp_path, enabled, stamp, works, asked, said
):
    text = (ROOT / "deploy" / "install.sh").read_text(encoding="utf-8")
    (block,) = re.findall(r"^if \[ -e \"\$STAMPS/tvgw-watch\" \].*?^fi\n", text, re.M | re.S)
    if stamp:
        (tmp_path / "tvgw-watch").touch()
    fake = f"systemctl() {{ [ $1 != is-enabled ] || {{ echo {enabled}; return 1; }}; echo $1 >&3; {str(works).lower()}; }}"
    script = f"exec 3>{tmp_path}/asked\nset -euo pipefail\nSTAMPS={tmp_path}\n{fake}\n{block}"
    out = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert out.returncode == 0 and (tmp_path / "asked").read_text().split() == asked
    assert said in out.stdout + out.stderr and bool(out.stdout + out.stderr) == bool(said)
    assert (tmp_path / "tvgw-watch").exists() == (stamp or works)
