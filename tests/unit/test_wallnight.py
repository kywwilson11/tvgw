"""(ports) The night run that puts a port wall on auto up (design decision 160), and the apply that opens one
again (design decision 161): tvgw.wallnight, every way it touches the gateway stood in by a fake whose apply
builds what `walls.decided` says, as tvgw-apply does (tests/unit/test_clock_port.py), or is undone, or fails."""

from __future__ import annotations

import contextlib
import re
import sqlite3
from dataclasses import replace
from pathlib import Path

import pytest
from conftest import NOW, ROOT, pin_paths

from tvgw import cli, db, ledger, ports, probe, setup, since, updates, verify, wallnight
from tvgw.config import Settings

DAY = 86400
NIGHT = NOW + 100
TESTS = {"tv_probe": "on", "apply_confirm": "revert", "revert_supported": "yes"}
DOWN_TODAY = ports.Decided("no", ports.midnight(NIGHT), ports.TAKEN_DOWN)
UP = ports.Decided("yes", NIGHT, ports.CLEAN)
CLOCK_UP = ports.Decided("none", NIGHT, ports.CLEAN)
USES_IT = ports.Decided("no", NOW - 20 * DAY, ports.USES_IT)


class Gateway:
    """A gateway whose two readings are `states`, and whose applies end as `codes` says (0 when it runs out)."""

    def __init__(self, tmp_path, strict=ports.READY, clock=ports.WAITING, quiet=True, codes=()) -> None:
        self.s = Settings(strict_ports="auto", clock_port="auto", state_dir=str(tmp_path), **TESTS)
        self.states = {"strict": strict, "clock": clock}
        self.is_quiet, self.codes = quiet, list(codes)
        self.watched = self.passed = self.tested = True
        self.requests: list[list[str]] = []  # what the watch asks, one a look
        self.built = dict(ports.DOWN)
        self.held_open: set[str] = set()  # the apply's own hold of the clock port
        self.calls: list[str] = []
        self.files: list[dict] = []  # what each apply found decided
        self.said: list[str] = []
        self.spooled: list[list[str]] = []
        self.logged: list[since.Event] = []

    def decided(self) -> dict[str, ports.Decided]:
        return ports.read_decided(self.s.state_dir)

    def read(self, now: float):
        assert now == NIGHT
        return (
            [
                ports.Readiness(wall, state, "", self.built[wall], NOW - 20 * DAY, online_days=14)
                for wall, state in self.states.items()
            ],
            False,
            self.watched,
        )

    def apply(self) -> int | None:
        self.calls.append("apply")
        found = self.decided()
        self.files.append(found)
        code = self.codes.pop(0) if self.codes else 0
        if code == 0:
            self.built = {
                w: found[w].value if w in found and w not in self.held_open else ports.DOWN[w]
                for w in ports.UP
            }
        return code

    def quiet(self) -> bool:
        self.calls.append("quiet")
        return self.is_quiet

    @contextlib.contextmanager
    def lock(self):
        self.calls.append("lock")
        yield

    def env(self, **more) -> wallnight.Env:
        env = wallnight.Env(
            read=self.read,
            applied=lambda: {"STRICT_PORTS": "auto", "STRICT_PORTS_USED": self.built["strict"],
                             "CLOCK_PORT": "auto", "CLOCK_PORT_USED": self.built["clock"]},
            quiet=self.quiet,
            lock=self.lock,
            apply=self.apply,
            reopen=lambda: self.calls.append("at once") or self.apply(),
            passed=lambda: self.passed,
            tested=lambda since: self.tested and since == NIGHT,
            requested=lambda: self.requests.pop(0) if self.requests else [],
            spool=self.spooled.append,
            log=self.logged.extend,
            say=self.said.append,
            clock=lambda: NIGHT,
        )  # fmt: skip
        return replace(env, **more)

    def night(self, **more) -> int:
        return wallnight.run(self.s, self.env(**more))

    def stands(self, *walls: str) -> None:
        """Those walls are up, as the gateway put them."""
        ports.write_decided(
            self.s.state_dir, {w: ports.Decided(ports.UP[w], NOW, ports.CLEAN) for w in walls}
        )
        self.built |= {w: ports.UP[w] for w in walls}
        self.states |= dict.fromkeys(walls, ports.ON)


def test_a_ready_wall_goes_up_and_is_noted_in_the_ledger_and_the_status_log(tmp_path):
    gw = Gateway(tmp_path)
    assert gw.night() == 0
    assert gw.decided() == {"strict": UP} and gw.built["strict"] == "yes"
    assert gw.calls == ["lock", "quiet", "apply"]
    assert gw.spooled == [["ports", "up", "strict"]]
    assert gw.logged == [
        since.Event(NIGHT, "wall", "strict", "the gateway closed the ports the TV never used")
    ]
    assert since.parse(since.line_of(gw.logged[0])) == gw.logged[0]
    row = ledger._spool_row([f"{NIGHT:.0f}", *gw.spooled[0]], gw.s, None)
    assert (row.kind, row.subject) == ("wall_up", "strict") and "wall_up" in since.ROUTINE


def test_both_walls_go_up_one_apply_each_and_the_failure_of_one_keeps_the_other(tmp_path):
    """A test that fails after an apply must name one change."""
    gw = Gateway(tmp_path, clock=ports.READY, codes=[wallnight.UNDONE])
    assert gw.night() == 0
    undone = {"strict": ports.Decided("no", NIGHT, ports.UNDONE, 1)}
    assert gw.files == [{"strict": UP}, undone, undone | {"clock": CLOCK_UP}]  # up, down, the other up
    assert gw.decided() == undone | {"clock": CLOCK_UP} and gw.built == {"strict": "no", "clock": "none"}
    assert [e.words for e in gw.logged] == ["the gateway closed the clock port, which the TV never used"]
    again = Gateway(tmp_path / "both", clock=ports.READY)
    (tmp_path / "both").mkdir()
    assert again.night() == 0 and again.files == [{"strict": UP}, {"strict": UP, "clock": CLOCK_UP}]


@pytest.mark.parametrize("was", [{}, {"strict": USES_IT}], ids=["nothing decided", "the TV used it"])
@pytest.mark.parametrize(
    ("codes", "why", "rc"),
    [
        ([wallnight.UNDONE], "the gateway's own test failed after it", 0),
        ([1], "the apply failed", 1),
        ([None], "the apply failed", 1),
        ([wallnight.UNDONE, 1], "the gateway's own test failed after it", 1),  # nor could it be put back
    ],
)
def test_an_apply_that_did_not_put_the_wall_up_leaves_the_firewall_as_it_was(tmp_path, was, codes, why, rc):
    """The file says at most that an apply was undone. And it applies once more: tvgw-apply holds an undone apply back, and verify fails, until its inputs
    change."""
    gw = Gateway(tmp_path, codes=codes)
    ports.write_decided(str(tmp_path), was)
    assert gw.night() == rc
    left = {"strict": ports.Decided("no", NIGHT, ports.UNDONE, 1)} if codes[0] == wallnight.UNDONE else was
    assert gw.decided() == left and gw.files == [{"strict": UP}, left] and gw.spooled == gw.logged == []
    assert gw.said == [
        f"tvgw ports: these ports could not be closed: {why}. The firewall is as it was before"
    ]


def test_a_wall_the_apply_left_open_is_not_called_up(tmp_path):
    """tvgw-apply's own hold of the clock port is the last word: the TV sent NTP since the reading."""
    gw = Gateway(tmp_path, strict=ports.WAITING, clock=ports.READY)
    gw.held_open = {"clock"}
    assert gw.night() == 0 and gw.decided() == {} and gw.logged == []
    assert "the clock port could not be closed: the apply left it open" in gw.said[0]


def test_an_apply_that_raises_leaves_no_wall_in_the_file(tmp_path):
    gw = Gateway(tmp_path)

    def killed():
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        gw.night(apply=killed)
    assert gw.decided() == {}


def test_while_the_tv_is_in_use_no_wall_goes_up_and_what_else_was_decided_is_kept(tmp_path):
    gw = Gateway(tmp_path, clock=ports.BLOCKED, quiet=False)
    assert gw.night() == 0 and gw.calls == ["lock", "quiet"]
    assert gw.decided() == {"clock": ports.Decided("any", NIGHT, ports.USES_IT)}
    assert gw.said == [f"tvgw ports: {updates.NOT_QUIET}; nothing was closed tonight"]


@pytest.mark.parametrize(
    ("states", "was"),
    [
        ((ports.WAITING, ports.WAITING), {}),
        ((ports.READY, ports.WAITING), {"strict": ports.Decided("no", NOW, ports.TAKEN_DOWN)}),
        ((ports.READY, ports.WAITING), {"strict": ports.Decided("no", NOW, ports.TEST_FAILED)}),
        ((ports.BLOCKED, ports.WAITING), {"strict": USES_IT}),
    ],
)
def test_with_nothing_to_put_up_the_tv_is_not_watched_and_nothing_is_written(tmp_path, states, was):
    gw = Gateway(tmp_path, *states)
    if was:
        ports.write_decided(str(tmp_path), was)
    before = {p.name: p.stat().st_ino for p in tmp_path.iterdir()}
    assert gw.night() == 0 and gw.calls == ["lock"] and gw.said == []
    assert {p.name: p.stat().st_ino for p in tmp_path.iterdir()} == before


def test_a_wall_that_is_up_already_is_not_applied_again(tmp_path):
    gw = Gateway(tmp_path, strict=ports.ON)
    gw.built["strict"] = "yes"
    ports.write_decided(str(tmp_path), {"strict": UP})
    assert gw.night() == 0 and gw.calls == ["lock"] and gw.decided() == {"strict": UP}


def test_a_wall_set_by_hand_is_neither_decided_nor_kept_in_the_file(tmp_path):
    gw = Gateway(tmp_path, clock=ports.READY)
    gw.s = replace(gw.s, strict_ports="no")
    ports.write_decided(str(tmp_path), {"strict": USES_IT})
    assert gw.night() == 0 and gw.decided() == {"clock": CLOCK_UP}


@pytest.mark.parametrize("was", [{}, {"strict": UP}])
def test_with_no_wall_on_auto_it_only_forgets_what_it_had_decided(tmp_path, was):
    """(decision 161) The file stayed, and a wall set back to auto months later went up at the next apply, with
    nothing counted since."""
    gw = Gateway(tmp_path)
    gw.s = replace(gw.s, strict_ports="yes", clock_port="none")  # the reference gateway's
    if was:
        ports.write_decided(str(tmp_path), was)
    assert gw.night() == 0 and gw.calls == [] and list(tmp_path.iterdir()) == []


# ---- only what can be tested, watched and undone goes up (design decision 161) ---------------------------


@pytest.mark.parametrize(
    "setting", [{"tv_probe": "off"}, {"apply_confirm": "report"}, {"revert_supported": "no"}]
)
def test_no_wall_goes_up_where_an_apply_is_not_tested_and_undone(tmp_path, setting):
    gw = Gateway(tmp_path)
    gw.s = replace(gw.s, **setting)
    assert gw.night() == 0 and gw.calls == ["lock"] and gw.decided() == {}
    assert gw.said == [
        "tvgw ports: a change to the firewall cannot be tested and undone here; nothing was closed"
    ]


def test_no_wall_goes_up_on_a_tv_whose_state_nothing_reads(tmp_path):
    gw = Gateway(tmp_path, clock=ports.READY)
    gw.watched = False
    assert gw.night() == 0 and gw.calls == ["lock"] and gw.decided() == {}


@pytest.mark.parametrize("nights", [0, 2])
def test_a_night_on_which_the_test_before_did_not_pass_closes_nothing_and_says_so_until_the_next(
    tmp_path, nights
):
    """An apply made then goes ahead unconfirmed, so the wall could stand untested."""
    gw = Gateway(tmp_path)
    gw.passed = False
    if nights:
        ports.write_decided(str(tmp_path), {"strict": ports.Decided("no", NOW, ports.UNDONE, nights)})
    assert gw.night() == 0 and gw.calls == ["lock", "quiet"]
    assert gw.decided() == {"strict": ports.Decided("no", NIGHT, ports.UNTESTED, nights)}
    gw.is_quiet = False
    assert gw.night() == 0
    assert gw.decided() == ({"strict": ports.Decided("no", NIGHT, ports.UNTESTED, nights)} if nights else {})


def test_an_apply_that_went_ahead_without_its_test_is_taken_back(tmp_path):
    """Another test was under way, say: tvgw-apply waits eight seconds for its own and then starts at once."""
    gw = Gateway(tmp_path)
    gw.tested = False
    assert gw.night() == 0 and gw.calls == ["lock", "quiet", "apply", "apply"] and gw.spooled == []
    assert (
        gw.decided() == {"strict": ports.Decided("no", NIGHT, ports.UNTESTED)} and gw.built["strict"] == "no"
    )
    assert "did not pass before it" in gw.said[0]


@pytest.mark.parametrize("wall", ["strict", "clock"])
def test_after_three_nights_undone_the_gateway_stops_trying_and_says_it_once(tmp_path, wall):
    """It tried every quiet night, for ever."""
    ready = {"strict": ports.WAITING, "clock": ports.WAITING} | {wall: ports.READY}
    gw = Gateway(tmp_path, **ready, codes=[wallnight.UNDONE, 0] * 3)
    for night in (1, 2):
        assert gw.night() == 0 and gw.logged == []
        assert gw.decided()[wall] == ports.Decided(ports.DOWN[wall], NIGHT, ports.UNDONE, night)
    assert gw.night() == 0
    assert gw.decided() == {wall: ports.Decided(ports.DOWN[wall], NIGHT, ports.TEST_FAILED)}
    assert [(e.kind, e.subject, e.words) for e in gw.logged] == [("wall", wall, wallnight.GAVE_UP[wall])]
    assert since.parse(since.line_of(gw.logged[0])) == gw.logged[0]
    assert gw.night() == 0 and gw.calls[-1] == "lock" and len(gw.logged) == 1


# ---- a wall opened again (design decision 161) -----------------------------------------------------------


def test_what_the_watch_took_down_is_opened_at_once_and_noted(tmp_path):
    """Whatever the TV is doing, and without the installer's lock: an app the owner wants does not start."""
    gw = Gateway(tmp_path, clock=ports.READY, quiet=False)
    gw.stands("strict")
    ports.put_decided(str(tmp_path), "strict", DOWN_TODAY)
    gw.requests = [["strict"]]
    assert gw.night() == 0 and gw.calls == ["at once", "apply"]  # and the night's own decision is the night's
    assert gw.built["strict"] == "no" and gw.decided() == {"strict": DOWN_TODAY}
    assert gw.spooled == [["ports", "down", "strict", "watch"]] and gw.logged == []
    row = ledger._spool_row([f"{NIGHT:.0f}", *gw.spooled[0]], gw.s, None)
    assert (row.kind, row.subject, row.detail) == ("wall_down", "strict", ledger.BY_WATCH)


def test_a_wall_another_apply_has_opened_already_is_noted_and_not_applied_again(tmp_path):
    gw = Gateway(tmp_path)
    ports.write_decided(str(tmp_path), {"strict": DOWN_TODAY})
    gw.requests = [["strict"]]
    assert gw.night() == 0 and gw.calls == [] and len(gw.spooled) == 1


def test_what_the_watch_asks_while_the_night_runs_is_done_before_it_ends(tmp_path):
    """The path unit does not see a request made while its service runs."""
    gw = Gateway(tmp_path, strict=ports.WAITING)
    gw.stands("clock")

    def quiet_night():
        ports.put_decided(str(tmp_path), "clock", ports.taken_down("clock", NIGHT))
        gw.requests = [["clock"]]
        return True

    gw.states["strict"] = ports.READY
    gw.requests = [[]]
    assert gw.night(quiet=quiet_night) == 0
    assert gw.built == {"strict": "yes", "clock": "any"}  # and the file's other line was not written over
    assert gw.spooled == [["ports", "up", "strict"], ["ports", "down", "clock", "watch"]]


@pytest.mark.parametrize("code", [1, wallnight.UNDONE, None])
def test_a_wall_that_could_not_be_opened_fails_the_job_and_is_opened_by_the_next_night(tmp_path, code):
    gw = Gateway(tmp_path, quiet=False, codes=[code])
    gw.stands("strict")
    ports.put_decided(str(tmp_path), "strict", DOWN_TODAY)
    gw.requests = [["strict"]]
    assert gw.night() == 1 and gw.spooled == [] and "could not be opened again" in gw.said[0]
    assert gw.night() == 0 and gw.built["strict"] == "no" and len(gw.spooled) == 1
    assert gw.calls == ["at once", "apply", "lock", "at once", "apply"]


@pytest.mark.parametrize("asked", ["other", "strict"])
def test_a_request_opens_no_wall_the_owner_wrote_and_none_the_file_says_is_up(tmp_path, asked):
    gw = Gateway(tmp_path)
    gw.stands("strict")
    gw.requests = [[asked]]
    assert gw.night() == 0
    gw.requests = [[asked]]
    gw.s = replace(gw.s, strict_ports="yes")
    ports.write_decided(str(tmp_path), {"strict": DOWN_TODAY})
    assert gw.night() == 0 and gw.calls == [] and gw.spooled == []


@pytest.mark.parametrize("walls", [("strict",), ("strict", "clock")])
def test_by_hand_every_wall_the_gateway_put_up_is_opened_for_thirty_days(tmp_path, walls):
    gw = Gateway(tmp_path)
    gw.stands(*walls)
    assert wallnight.open_by_hand(gw.s, gw.env()) == 0 and gw.calls == ["at once", "apply"]
    assert gw.built == ports.DOWN
    assert {(d.why, d.since) for d in gw.decided().values()} == {(ports.BY_HAND, ports.midnight(NIGHT))}
    assert sorted(x[2:] for x in gw.spooled) == sorted([w, "owner"] for w in walls)
    gw.states = dict.fromkeys(ports.UP, ports.READY)
    assert gw.night() == 0 and gw.built["strict"] == "no"  # held off


def test_by_hand_a_wall_of_the_owners_and_an_open_one_are_left(tmp_path):
    gw = Gateway(tmp_path)
    gw.built["strict"] = "yes"
    gw.s = replace(gw.s, strict_ports="yes")
    assert wallnight.open_by_hand(gw.s, gw.env()) == 0 and gw.calls == [] and gw.decided() == {}
    assert gw.said == ["tvgw ports: the gateway has closed no port by itself, so there is nothing to open"]


def test_a_held_lock_or_an_unreadable_record_changes_nothing(tmp_path):
    gw = Gateway(tmp_path)

    def busy():
        raise setup.InstallBusy("another install is running")

    def unreadable(now):
        raise sqlite3.OperationalError("unable to open database file")

    assert gw.night(lock=busy) == 0 and gw.night(read=unreadable) == 1
    assert gw.calls == ["lock"] and list(tmp_path.iterdir()) == []
    assert gw.said == [
        "tvgw ports: another install is running; nothing was changed tonight",
        "tvgw ports: the record could not be read (unable to open database file); nothing was changed",
    ]


def test_a_note_that_cannot_be_written_takes_no_wall_down(tmp_path):
    gw = Gateway(tmp_path)

    def full(fields):
        raise OSError("No space left on device")

    assert gw.night(spool=full) == 0 and gw.decided() == {"strict": UP} and len(gw.logged) == 1
    assert gw.said[-1] == "tvgw ports: the change could not be noted: No space left on device"


def test_the_real_env_reads_the_record_and_runs_the_installed_apply(tmp_path, monkeypatch, lg):
    path = tmp_path / "tvgw.db"
    with contextlib.closing(db.connect(str(path))) as conn:
        ports.keep_ntp_seen(conn, NOW, 3)
        conn.commit()
    applied = tmp_path / "settings.applied"
    applied.write_text("STRICT_PORTS=auto\nSTRICT_PORTS_USED=yes\n")
    monkeypatch.setattr(verify, "SETTINGS_APPLIED", str(applied))
    apply = tmp_path / "tvgw-apply"
    apply.write_text("#!/bin/sh\nexit 3\n")
    apply.chmod(0o755)
    monkeypatch.setattr(wallnight.doctor, "TVGW_APPLY", str(apply))
    monkeypatch.setenv(probe.SPACING_ENV, "0")
    env = wallnight.live_env(Settings(strict_ports="auto", db_path=str(path)), lg)
    (strict, clock), held, watched = env.read(NOW + 1)
    assert (strict.in_force, clock.in_force, held, watched) == ("yes", "any", True, False)
    assert env.read(NOW + 15 * DAY)[1] is False  # what the forget kept vouches for two weeks
    assert env.apply() == 3
    apply.write_text('#!/bin/sh\n[ "$*" = --retry ] && exit 7\n')
    assert env.reopen() == 7
    apply.unlink()
    assert env.apply() is None
    applied.write_text("not a settings file =\n")
    assert env.applied().get("STRICT_PORTS") is None


@pytest.mark.parametrize(
    ("words", "passed"),
    [
        (f"{NOW - 899:.0f} pass -", True),
        (f"{NOW - 901:.0f} pass -", False),
        (f"{NOW:.0f} fail ports", False),
        ("", False),
    ],
)
def test_the_gateways_test_passed_when_its_last_run_did_as_lately_as_an_apply_asks(
    tmp_path, monkeypatch, lg, words, passed
):
    (tmp_path / "probe.last").write_text(words)
    monkeypatch.setattr(wallnight.probe, "LAST", str(tmp_path / "probe.last"))
    monkeypatch.setattr(wallnight.time, "time", lambda: NOW)
    assert wallnight.live_env(Settings(), lg).passed() is passed


def test_the_script_is_asked_what_it_says(tmp_path, monkeypatch, lg):
    """The two facts read from tvgw-apply's own files, as the script writes them."""
    script = (ROOT / "deploy/nftables/tvgw-apply").read_text(encoding="utf-8")
    assert f"at <= {wallnight.PASSED_LATELY})" in script and f"</run/{probe.LAST[5:]}" in script
    assert f"LAST_GOOD={Path(wallnight.KEPT).parent}\n" in script
    kept = script[script.index('if [ "$CONFIRM_PRE" = pass ]') :]
    assert kept.index('"$LAST_GOOD.new/attempt"') < kept.index("load_table")
    monkeypatch.setattr(wallnight, "KEPT", str(tmp_path / "attempt"))
    env = wallnight.live_env(Settings(), lg)
    assert env.tested(0) is False
    (tmp_path / "attempt").touch()
    made = (tmp_path / "attempt").stat().st_mtime
    assert env.tested(made) and not env.tested(made + 1)


def test_the_watchs_request_is_read_once(tmp_path, monkeypatch, lg):
    monkeypatch.setattr(verify, "STATUS", str(tmp_path / "status.txt"))
    env = wallnight.live_env(Settings(), lg)
    assert env.requested() == []
    (tmp_path / ports.REQUEST).write_text("strict\nclock\n")
    assert env.requested() == ["strict", "clock"] and env.requested() == []


@pytest.mark.parametrize(
    ("flag", "said"),
    [
        ("--decide", "no port wall is on auto, so there is nothing to decide"),
        ("--open", "the gateway has closed no port by itself, so there is nothing to open"),
    ],
)
def test_the_commands_need_root(tmp_path, monkeypatch, capsys, flag, said):
    conf = tmp_path / "tvgw.conf"
    conf.write_text("")
    pin_paths(monkeypatch, state_dir=str(tmp_path))
    monkeypatch.setattr(verify, "STATUS", str(tmp_path / "status.txt"))
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    with pytest.raises(SystemExit, match="needs root"):
        cli.main(["--conf", str(conf), "ports", flag])
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    assert cli.main(["--conf", str(conf), "ports", flag]) == 0
    assert capsys.readouterr().out == f"tvgw ports: {said}\n"


def test_the_timer_is_enabled_watched_and_cleaned_up_and_the_unit_outlasts_its_applies():
    unit = (ROOT / "deploy/systemd/tvgw-walls.service").read_text(encoding="utf-8")
    assert "\nExecStart=/usr/local/bin/tvgw ports --decide\n" in unit
    minutes = int(re.search(r"^TimeoutStartSec=(\d+)min$", unit, re.M)[1])
    # quiet.decide's wait, two applies a wall, and one that opens what the watch took down meanwhile
    assert minutes * 60 > 120 + 5 * wallnight.APPLY_LIMIT
    install = (ROOT / "deploy/install.sh").read_text(encoding="utf-8")
    assert re.search(r"^systemctl enable --now .* tvgw-walls\.timer$", install, re.M)
    assert "tvgw-walls.timer" in verify.SERVICES and "tvgw-walls" in verify.JOBS
    scripts = {n: (ROOT / "packaging/scripts" / n).read_text(encoding="utf-8") for n in ("prerm", "postrm")}
    assert "systemctl stop tvgw-walls.path tvgw-walls.timer tvgw-walls.service" in scripts["prerm"]
    assert str(Path(updates.WALLS_DROPIN).parent) in scripts["postrm"]


def test_the_path_unit_watches_for_the_watchs_request_and_is_started_by_every_install():
    path = (ROOT / "deploy/systemd/tvgw-walls.path").read_text(encoding="utf-8")
    assert re.findall(r"^Path\w+=.*$", path, re.M) == [f"PathChanged=/run/tvgw/{ports.REQUEST}"]
    install = (ROOT / "deploy/install.sh").read_text(encoding="utf-8")
    assert (
        "\nif ! { systemctl enable tvgw-walls.path && systemctl restart tvgw-walls.path; }; then\n" in install
    )
    assert "tvgw-walls.path" in verify.SERVICES
