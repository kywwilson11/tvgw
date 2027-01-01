"""(ports) The night run that puts a port wall on auto up (design decision 160): tvgw.wallnight, every way it
touches the gateway stood in by a fake whose apply builds what `walls.decided` says, as tvgw-apply does
(tests/unit/test_clock_port.py), or is undone, or fails."""

from __future__ import annotations

import contextlib
import re
import sqlite3
from dataclasses import replace
from pathlib import Path

import pytest
from conftest import NOW, ROOT

from tvgw import cli, db, ledger, ports, setup, since, updates, verify, wallnight
from tvgw.config import Settings

DAY = 86400
NIGHT = NOW + 100
UP = ports.Decided("yes", NIGHT, ports.CLEAN)
CLOCK_UP = ports.Decided("none", NIGHT, ports.CLEAN)
USES_IT = ports.Decided("no", NOW - 20 * DAY, ports.USES_IT)


class Gateway:
    """A gateway whose two readings are `states`, and whose applies end as `codes` says (0 when it runs out)."""

    def __init__(self, tmp_path, strict=ports.READY, clock=ports.WAITING, quiet=True, codes=()) -> None:
        self.s = Settings(strict_ports="auto", clock_port="auto", state_dir=str(tmp_path))
        self.states = {"strict": strict, "clock": clock}
        self.is_quiet, self.codes = quiet, list(codes)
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
        return [
            ports.Readiness(wall, state, "", self.built[wall], NOW - 20 * DAY, online_days=14)
            for wall, state in self.states.items()
        ], False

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

    def night(self, **more) -> int:
        env = wallnight.Env(
            read=self.read,
            applied=lambda: {"STRICT_PORTS": "auto", "STRICT_PORTS_USED": self.built["strict"],
                             "CLOCK_PORT": "auto", "CLOCK_PORT_USED": self.built["clock"]},
            quiet=self.quiet,
            lock=self.lock,
            apply=self.apply,
            spool=self.spooled.append,
            log=self.logged.extend,
            say=self.said.append,
            clock=lambda: NIGHT,
        )  # fmt: skip
        return wallnight.night(self.s, replace(env, **more))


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
    assert gw.files == [{"strict": UP}, {}, {"clock": CLOCK_UP}]  # up, as it was, the other up
    assert gw.decided() == {"clock": CLOCK_UP} and gw.built == {"strict": "no", "clock": "none"}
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
def test_an_apply_that_did_not_put_the_wall_up_leaves_the_file_and_the_firewall_as_they_were(
    tmp_path, was, codes, why, rc
):
    """And applies once more: tvgw-apply holds an undone apply back, and verify fails, until its inputs
    change."""
    gw = Gateway(tmp_path, codes=codes)
    ports.write_decided(str(tmp_path), was)
    assert gw.night() == rc
    assert gw.decided() == was and gw.files == [{"strict": UP}, was] and gw.spooled == gw.logged == []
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


def test_with_no_wall_on_auto_it_does_nothing(tmp_path):
    gw = Gateway(tmp_path)
    gw.s = replace(gw.s, strict_ports="yes", clock_port="none")  # the reference gateway's
    assert gw.night() == 0 and gw.calls == [] and list(tmp_path.iterdir()) == []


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
    env = wallnight.live_env(Settings(strict_ports="auto", db_path=str(path)), lg)
    (strict, clock), held = env.read(NOW + 1)
    assert (strict.in_force, clock.in_force, held) == ("yes", "any", True)
    assert env.read(NOW + 15 * DAY)[1] is False  # what the forget kept vouches for two weeks
    assert env.apply() == 3
    apply.unlink()
    assert env.apply() is None
    applied.write_text("not a settings file =\n")
    assert env.applied().get("STRICT_PORTS") is None


def test_the_command_needs_root_and_runs_the_night(tmp_path, monkeypatch, capsys):
    conf = tmp_path / "tvgw.conf"
    conf.write_text("")
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    with pytest.raises(SystemExit, match="needs root"):
        cli.main(["--conf", str(conf), "ports", "--decide"])
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    assert cli.main(["--conf", str(conf), "ports", "--decide"]) == 0
    assert capsys.readouterr().out == "tvgw ports: no port wall is on auto, so there is nothing to decide\n"


def test_the_timer_is_enabled_watched_and_cleaned_up_and_the_unit_outlasts_its_applies():
    unit = (ROOT / "deploy/systemd/tvgw-walls.service").read_text(encoding="utf-8")
    assert "\nExecStart=/usr/local/bin/tvgw ports --decide\n" in unit
    minutes = int(re.search(r"^TimeoutStartSec=(\d+)min$", unit, re.M)[1])
    assert minutes * 60 > 120 + 4 * wallnight.APPLY_LIMIT  # quiet.decide's wait, two applies a wall
    install = (ROOT / "deploy/install.sh").read_text(encoding="utf-8")
    assert re.search(r"^systemctl enable --now .* tvgw-walls\.timer$", install, re.M)
    assert "tvgw-walls.timer" in verify.SERVICES and "tvgw-walls" in verify.JOBS
    scripts = {n: (ROOT / "packaging/scripts" / n).read_text(encoding="utf-8") for n in ("prerm", "postrm")}
    assert "systemctl stop tvgw-walls.timer tvgw-walls.service" in scripts["prerm"]
    assert str(Path(updates.WALLS_DROPIN).parent) in scripts["postrm"]
