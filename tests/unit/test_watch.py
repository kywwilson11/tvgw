"""The watch over the gateway's own blocks (design decision 158): the live reading's lines as stays, which of
them is a quick exit, which block was behind it, and the two looks that take such a block back. The filter and
the store are test_machine.py's, the apps' pictures test_didit.py's."""

import json
import re
import subprocess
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
    since,
    tvlive,
    verify,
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

    def __init__(self, w: World):
        self.w, self.now = w, T + 60
        self.events = Path(w.s.state_dir) / tvlive.EVENTS_FILE
        self.record = Store(w.s.db_path)
        worked_before(self.record, NF, "nflxvideo.net", 21.0)
        for rule in (RULE, OTHER):
            localrules.add_machine_rule(w.s.auto_rules, rule, "It reports viewing.", T - 86400)
        w.filter.apply([])
        w.settle()  # the record of both
        self.log: list[adguard.DnsRecord] = []
        self.reaches: float | None = None  # where the filter's log ends; None: now
        self.read_from: list[float] = []
        self.opened = 0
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
            self.w.filter.system, self.refusals, self.store, lambda: self.now, self.said.append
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
    monkeypatch.setattr(verify, "STATUS", str(tmp_path / "run" / "status.txt"))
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
    assert b.standing() == [OTHER] and b.w.rows()[RULE][2] == watch.WHY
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
        (None, T - watch.OVERLAP),
        ("not a time", T - watch.OVERLAP),
        (T - 3600, T - 3600 - watch.OVERLAP),
        (T + 86400, T - watch.OVERLAP),  # the clock went back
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


# ---- what is told ----------------------------------------------------------------------------------------
def test_tvgw_status_says_what_the_watch_took_back_and_has_other_words_for_what_a_person_did(w):
    """`tvgw machine take-back` and a line deleted by hand are no failed app."""
    for name, why in ((NAME, watch.WHY), ("b.example.net", watch.WHY), ("c.example.net", "by the owner")):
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
    request = Path(verify.beside(watch.REQUEST))
    if requested:
        request.touch()
    assert cli.main(["--conf", str(conf), "watch"]) == 0
    assert ran == ["look", "settled"][: 1 + requested] and not request.exists()
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    assert cli.main(["--conf", str(conf), "watch"]) == 2


def test_a_request_is_gone_before_the_watch_begins(b, monkeypatch):
    """A run that stops asks the record again at the next hour, and not at every line until then."""
    request = Path(verify.beside(watch.REQUEST))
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
