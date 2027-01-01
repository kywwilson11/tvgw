"""(decision 165) AdGuard Home runs as a user of its own, or as root again in the same run with the reason kept.

`Box` is the computer: systemd, the user database and an AdGuard Home that answers as the test says. It starts
as a real one does, so an order of steps that would leave the TV without its resolver shows: run as its user it
stops at once unless its settings are that user's. Who owns a file is the Box's to say, since these tests have no
root; the container tier does the same with the real ones."""

import contextlib
import json
import os
import re
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import ROOT
from test_packaging import postrm, run_script  # noqa: F401 (run_script: what postrm uses)

from tvgw import adguardcfg, aghinstall, aghuser, cli, forget, heal, verify
from tvgw.aghuser import DROPIN, RECORD, Ids, MoveError, Record, TookBack, Was
from tvgw.config import Settings

AGH, ROOT_IDS = Ids(993, 990), Ids(0, 0)
INSTALL = (ROOT / "deploy" / "install.sh").read_text(encoding="utf-8")
# the whole table of decision 165, for the files a Box holds: the owner, the group and the mode of each
AS_USER = {
    "": Was(0, 990, 0o1775),  # others could list it and go in, and still can
    "AdGuardHome": Was(0, 0, 0o755),
    "AdGuardHome.yaml": Was(993, 990, 0o600),
    "data": Was(993, 990, 0o700),
    "data/querylog.json": Was(993, 990, 0o600),
    "data/filters": Was(993, 990, 0o700),
    "data/filters/1.txt": Was(993, 990, 0o600),
}
AS_ROOT = {**{rel: Was(0, 0, was.mode) for rel, was in AS_USER.items()}, "": Was(0, 0, 0o755)}


class Box:
    def __init__(self, tmp_path, monkeypatch):
        self.home, self.dropin = (
            tmp_path / "AdGuardHome",
            tmp_path / "AdGuardHome.service.d/30-tvgw-user.conf",
        )
        (self.home / "data" / "filters").mkdir(parents=True)
        for rel in ("AdGuardHome", "AdGuardHome.yaml", "data/querylog.json", "data/filters/1.txt", "LICENSE"):
            (self.home / rel).write_text("schema_version: 35\n", encoding="utf-8")
        for rel, was in AS_ROOT.items():
            (self.home / rel).chmod(was.mode)
        self.s = Settings(adguard_yaml=str(self.home / "AdGuardHome.yaml"), state_dir=str(tmp_path))
        self.owners: dict[str, tuple[int, int]] = {}  # root's, until changed
        self.ids: Ids | None = None
        self.loaded = ""  # the drop-in systemd last read
        self.user, self.stopped, self.down = ROOT_IDS, False, False  # down: stopped by systemctl
        self.ran: list[str] = []
        self.now, self.slept = 1_800_000_000.0, 0.0
        self.fails: dict[
            str, str
        ] = {}  # a command's first words -> what it says as it fails, as the user only
        self.answers = {
            "root": (True, True),
            aghuser.USER: (True, True),
        }  # (a must-allow resolves, a block holds)
        self.ready_after = 0.0  # seconds of waiting before it answers
        self.deferred = False
        self.up = 30 * 86400.0  # seconds since the computer started
        marker = tmp_path / ".adguard-installed-by-tvgw"
        marker.touch()
        monkeypatch.setattr(aghinstall, "MARKER", str(marker))
        monkeypatch.setattr(aghuser, "DROPIN", str(self.dropin))
        monkeypatch.setattr(aghuser, "_paths", self.paths(aghuser._paths))
        monkeypatch.setattr(aghuser.os, "chown", self.chown)

    # ---- whose files they are

    def paths(self, real):
        def paths(home):
            for fd, name, self.at, st in real(home):
                uid, gid = self.owners.get(self.at, ROOT_IDS)
                yield fd, name, self.at, SimpleNamespace(st_uid=uid, st_gid=gid, st_mode=st.st_mode)

        return paths

    def chown(self, name, uid, gid, *, dir_fd, follow_symlinks):
        assert not follow_symlinks
        # as it stops, it writes the last lookups to its log: one taken from it while it runs loses them
        assert not (self.at == "data/querylog.json" and uid == 0 and self.runs_as != "root" and not self.down)
        self.owners[self.at] = (uid, gid)

    def files(self) -> dict[str, Was]:
        modes = {rel: stat.S_IMODE((self.home / rel).stat().st_mode) for rel in AS_USER}
        return {rel: Was(*self.owners.get(rel, ROOT_IDS), mode) for rel, mode in modes.items()}

    # ---- the computer

    @property
    def runs_as(self) -> str:
        return "root" if self.user == ROOT_IDS else aghuser.USER

    def start(self) -> None:
        self.down = False
        named = f"User={aghuser.USER}\n" in self.loaded
        self.user, self.slept_at_start = (self.ids if named else ROOT_IDS), self.slept
        mine = self.owners.get("AdGuardHome.yaml", ROOT_IDS)
        self.stopped = named and ("start" in self.fails or mine != self.ids)

    def run(self, argv):
        said = self.show(argv[3]) if argv[:2] == ["systemctl", "show"] else ""
        if argv[:2] != ["systemctl", "show"]:
            self.ran.append(" ".join(argv[:2]))
            why = next((w for cmd, w in self.fails.items() if " ".join(argv).startswith(cmd)), "")
            if why and (argv[0] == "useradd" or f"User={aghuser.USER}" in self.loaded + self.placed()):
                return subprocess.CompletedProcess(argv, 1, "", f"{why}\nSee journalctl\n")
            if argv[0] == "useradd":
                assert argv[1:4] == ["--system", "--no-create-home", "--shell"] and argv[-1] == aghuser.USER
                self.ids = AGH
            elif argv[1] == "daemon-reload":
                self.loaded = self.placed()
            elif argv[1] == "stop":
                self.down = True
            elif argv[1] in ("restart", "start"):
                self.start()
        return subprocess.CompletedProcess(argv, 0, said, "")

    def placed(self) -> str:
        return self.dropin.read_text(encoding="utf-8") if self.dropin.exists() else ""

    def show(self, prop: str) -> str:
        sub = "auto-restart" if self.stopped else "running"
        return {"SubState": sub, "Result": "exit-code", "MainPID": "0" if self.stopped else "812"}[
            prop
        ] + "\n"

    def read(self, path: str) -> str:
        if path == "/proc/uptime":
            return f"{self.up} 0\n"
        assert path == "/proc/812/status"
        caps = 0x1FFFFFFFFFF if self.runs_as == "root" else 1 << 10
        return f"Name:\tAdGuardHome\nUid:\t{self.user.uid}\t0\t0\t0\nCapBnd:\t{caps:016x}\n"

    def answer(self, which: int) -> bool:
        ready = self.slept - getattr(self, "slept_at_start", -1e9) >= self.ready_after
        return not (self.stopped or self.down) and ready and self.answers[self.runs_as][which]

    def sleep(self, seconds: float) -> None:
        self.slept += seconds

    def guard(self) -> None:
        if self.deferred:
            raise adguardcfg.Deferred("deferred: upstream down")

    def host(self, **kw) -> aghuser.Host:
        fields = dict(
            resolves=lambda: self.answer(0),
            refuses=lambda: self.answer(1),
            guard=self.guard,
            adguard="1.0.1",
            run=self.run,
            read=self.read,
            ids=lambda: self.ids,
            clock=lambda: self.slept,
            sleep=self.sleep,
            now=lambda: self.now,
            version="0.9.1",
        )
        return aghuser.Host(**{**fields, **kw})

    def ensure(self, **kw) -> str:
        return aghuser.ensure(self.s, None, self.host(**kw))

    def record(self) -> Record:
        return aghuser.read_record(self.s.state_dir)

    def moved(self) -> "Box":
        """As a move that worked leaves it, with nothing counted."""
        self.ensure()
        self.ran.clear()
        return self


@pytest.fixture
def box(tmp_path, monkeypatch) -> Box:
    return Box(tmp_path, monkeypatch)


# ---- the move --------------------------------------------------------------------------------------------


def test_the_move_makes_the_user_gives_it_its_files_and_restarts_once(box):
    assert "restarted as tvgw-agh, and answers and refuses as before" in box.ensure()
    assert box.ran == ["useradd --system", "systemctl daemon-reload", "systemctl restart"]
    assert box.runs_as == aghuser.USER and box.answer(0) and box.answer(1)
    assert box.files() == AS_USER and box.placed() == aghuser.dropin_text(str(box.home))
    assert "LICENSE" not in box.owners  # no rule names it
    assert box.record() == Record() and not (Path(box.s.state_dir) / RECORD).exists()


def test_a_second_run_changes_nothing(box):
    box.moved()
    assert box.ensure() == f"{box.dropin} is in place" and box.ran == []


FAILURES = {
    "the user cannot be made": ("useradd", {}, "useradd --system failed: no room in /etc/passwd", False),
    "systemd does not take the drop-in": (
        "systemctl daemon-reload",
        {},
        "systemctl daemon-reload failed",
        False,
    ),
    "the restart fails": ("systemctl restart", {}, "systemctl restart failed: no room in /etc/passwd", True),
    "it stops as soon as it starts": ("start", {}, "it stopped as soon as it started (exit-code)", True),
    "it does not answer": ("", {"answers": (False, False)}, "it answered no lookup within 30 seconds", True),
    "it blocks nothing": (
        "",
        {"answers": (True, False)},
        "it refused no blocked name within 30 seconds",
        True,
    ),
    "it still runs as root": (
        "",
        {"status": (0, 1 << 10)},
        "it did not run as tvgw-agh within 30 seconds",
        True,
    ),
    "it keeps a capability of root's": (
        "",
        {"status": (993, 1 << 10 | 1)},
        "it did not run as tvgw-agh within 30 seconds",
        True,
    ),
}


@pytest.mark.parametrize(("fails", "does", "why", "restarts"), FAILURES.values(), ids=FAILURES)
def test_a_move_that_fails_at_any_step_leaves_adguard_home_answering_as_root(box, fails, does, why, restarts):
    """AdGuard Home is the TV's only resolver: whatever fails, the same run ends with the one from before."""
    box.fails = {fails: "no room in /etc/passwd"} if fails else {}
    box.answers[aghuser.USER] = does.get("answers", (True, True))
    status = "Uid:\t{}\t0\t0\t0\nCapBnd:\t{:016x}\n".format(*does.get("status", (0, 0)))
    with pytest.raises(MoveError, match="runs as root, as before: " + re.escape(why)) as e:
        box.ensure(**({"read": lambda path: status} if "status" in does else {}))
    assert "as root again" not in str(e.value)  # the way back worked, and proved itself
    assert box.runs_as == "root" and box.answer(0) and box.answer(1)
    assert not box.dropin.exists() and "User=" not in box.loaded and box.files() == AS_ROOT
    assert ("systemctl stop" in box.ran) is restarts  # not stopped for nothing
    got = box.record()
    assert why in got.why and (got.at, got.tried) == (box.now, (("0.9.1", "1.0.1"),))


def test_a_file_that_cannot_be_given_ends_the_move_before_the_restart(box, monkeypatch):
    real = box.chown

    def chown(name, uid, gid, **kw):
        if uid == AGH.uid and name == "data":
            raise PermissionError(1, "Operation not permitted")
        real(name, uid, gid, **kw)

    monkeypatch.setattr(aghuser.os, "chown", chown)
    with pytest.raises(MoveError, match="Operation not permitted"):
        box.ensure()
    assert box.files() == AS_ROOT and "systemctl restart" not in box.ran


def test_the_way_back_gives_each_file_the_owner_it_had(box):
    """An AdGuard Home set up by hand can leave its files to the account its archive named."""
    box.owners = {"": (1001, 1001), "AdGuardHome": (1001, 1001), "data/filters/1.txt": (1001, 50)}
    before, box.fails = box.files(), {"start": "no"}
    with pytest.raises(MoveError):
        box.ensure()
    assert box.files() == before


def test_a_way_back_that_fails_says_so_beside_the_reason(box):
    box.answers = {"root": (True, True), aghuser.USER: (False, False)}

    def run(argv):
        out = box.run(argv)
        if "systemctl start" in box.ran:
            box.answers["root"] = (False, False)
        return out

    with pytest.raises(
        MoveError, match="answered no lookup within 30 seconds; as root again: it answered no"
    ):
        box.ensure(run=run)


@pytest.mark.parametrize(("after", "holds"), [(29.5, True), (30.0, True), (30.5, False)])
def test_it_has_thirty_seconds_to_prove_itself(box, after, holds):
    box.ready_after = after
    with contextlib.nullcontext() if holds else pytest.raises(MoveError):
        box.ensure()
    assert (box.runs_as == aghuser.USER) is holds


def test_the_signals_that_would_end_it_half_way_wait_for_its_end(box, monkeypatch):
    held = []
    monkeypatch.setattr(
        aghuser.signal, "pthread_sigmask", lambda how, what: held.append((how, set(what))) or {9}
    )
    box.ensure()
    s = aghuser.signal
    assert held == [(s.SIG_BLOCK, {s.SIGTERM, s.SIGHUP, s.SIGINT}), (s.SIG_SETMASK, {9})]


# ---- when it is not made, and when it is made again ------------------------------------------------------


TRIED = (("0.9.0", "1.0.0"), ("0.9.1", "1.0.1"))


@pytest.mark.parametrize(
    ("version", "adguard", "tries"),
    [
        ("0.9.1", "1.0.1", False),
        ("0.9.0", "1.0.1", False),  # both have failed, if not together
        ("0.9.2", "1.0.1", True),
        ("0.9.1", "1.0.2", True),
    ],
)
def test_a_failed_move_is_tried_again_once_for_each_new_version_of_either(box, version, adguard, tries):
    aghuser.write_record(box.s.state_dir, Record(box.now, "it answered no lookup", TRIED))
    box.answers[aghuser.USER] = (False, False)
    with pytest.raises(MoveError) if tries else contextlib.nullcontext():
        said = box.ensure(version=version, adguard=adguard)
        assert (
            said == "AdGuardHome stays as root: this version's change failed before (it answered no lookup)"
        )
    assert box.record().tried == TRIED + (((version, adguard),) if tries else ())
    assert bool(box.ran) is tries


def test_a_move_that_works_at_last_forgets_the_failures(box):
    aghuser.write_record(box.s.state_dir, Record(1.0, "no", (("0.9.0", "1.0.1"),)))
    box.ensure()
    assert box.record() == Record() and box.runs_as == aghuser.USER


@pytest.mark.parametrize(
    "text", ["", "{", "[]", '{"at": 1, "why": "x"}', '{"at": 1, "why": "x", "tried": [1]}']
)
def test_a_record_that_cannot_be_read_holds_nothing_back(tmp_path, text):
    (tmp_path / RECORD).write_text(text, encoding="utf-8")
    assert aghuser.read_record(str(tmp_path)) == Record()


def test_the_record_is_read_back_as_written_and_forget_keeps_it(tmp_path):
    kept = Record(1_800_000_000.0, "why", TRIED, moving=True)
    aghuser.write_record(str(tmp_path), kept)
    assert aghuser.read_record(str(tmp_path)) == kept
    assert stat.S_IMODE((tmp_path / RECORD).stat().st_mode) == 0o640
    assert forget.classify(RECORD, forget.STATE_ENTRIES)[0] == forget.KEEP


def test_an_adguard_home_that_does_not_work_as_it_is_is_left_alone_and_not_held_against_the_move(box):
    """A new gateway whose rules are not applied yet blocks nothing, and that is no failure of the move."""
    box.answers["root"] = (True, False)
    said = box.ensure()
    assert "stays as root for now: it refused no blocked name" in said and "before any change" in said
    assert box.ran == [] and box.record() == Record() and box.files() == AS_ROOT


def test_nothing_is_changed_or_recorded_while_the_upstreams_are_down(box):
    box.deferred = True
    with pytest.raises(adguardcfg.Deferred):
        box.ensure()
    assert box.ran == [] and box.record() == Record() and box.files() == AS_ROOT


def test_an_adguard_home_that_is_not_tvgws_is_left_alone(box, monkeypatch):
    monkeypatch.setattr(aghinstall, "MARKER", str(box.home / "none"))
    assert "does not manage" in box.ensure() and box.ran == []


def test_one_change_of_adguard_home_at_a_time(box):
    with adguardcfg._locked(str(box.home), "busy"), pytest.raises(adguardcfg.Busy):
        box.ensure()
    assert box.ran == []


NEEDS = {
    "dhcp: {enabled: true}": "serves DHCP",
    "os: {user: dns}": "a user of their own",
    "os: {group: dns}": "a user of their own",
    "dns: {ipset: [a/b]}": "dns.ipset",
    "dns: {ipset_file: /etc/x}": "dns.ipset",
    "querylog: {dir_path: /srv/log}": r"outside .* \(querylog.dir_path\)",
    "statistics: {dir_path: ../log}": "statistics.dir_path",
    "tls: {certificate_path: /etc/x.pem}": "tls.certificate_path",
    "tls: {private_key_path: /etc/x.key}": "tls.private_key_path",
}


@pytest.mark.parametrize(("settings", "why"), NEEDS.items())
def test_an_adguard_home_whose_settings_need_root_keeps_it_without_a_restart(box, settings, why):
    """A query log written outside its directory would stop without a word: the proof cannot see that."""
    with open(box.s.adguard_yaml, "a", encoding="utf-8") as fh:
        fh.write(settings + "\n")
    with pytest.raises(MoveError, match=why):
        box.ensure()
    assert box.ran == [] and re.search(why, box.record().why)


def test_a_data_directory_that_is_a_link_keeps_root_and_ordinary_settings_do_not(box, tmp_path):
    home = str(box.home)
    ordinary = {"querylog": {"dir_path": "logs"}, "statistics": {"dir_path": ""}, "dhcp": {"enabled": False}}
    assert aghuser.needs_root({**ordinary, "dns": None}, home) == ""
    (tmp_path / "link").symlink_to(home)
    assert "is a link" in aghuser.needs_root({}, str(tmp_path / "link"))
    (box.home / "data").rename(tmp_path / "disk")
    (box.home / "data").symlink_to(tmp_path / "disk")
    assert "is a link" in aghuser.needs_root({}, home)


# ---- a drop-in that is there already ----------------------------------------------------------------------


def older(box) -> str:
    """A move of an earlier tvgw, whose drop-in had other lines."""
    box.moved()
    box.loaded = f"[Service]\nUser={aghuser.USER}\n# older\n"
    box.dropin.write_text(box.loaded, encoding="utf-8")
    return box.loaded


def test_a_new_versions_lines_are_proven_as_a_move_is(box):
    older(box)
    box.ensure()
    assert box.ran == ["systemctl daemon-reload", "systemctl restart"]
    assert box.placed() == aghuser.dropin_text(str(box.home))


def test_new_lines_it_does_not_work_under_are_taken_back_to_the_ones_before(box):
    was = older(box)
    works = lambda which: box.answer(which) and "# older" in box.loaded  # noqa: E731
    with pytest.raises(MoveError, match="runs as tvgw-agh, as before: it answered no lookup"):
        box.ensure(resolves=lambda: works(0))
    assert box.placed() == was and box.runs_as == aghuser.USER and box.files() == AS_USER and box.answer(0)


def test_when_the_lines_before_do_not_work_either_root_comes_back(box):
    older(box)
    fine = lambda: box.runs_as == "root" or box.ran == []  # noqa: E731
    with pytest.raises(MoveError, match="the drop-in before it: it answered no lookup"):
        box.ensure(resolves=fine)
    assert not box.dropin.exists() and box.runs_as == "root"
    assert {owner[:2] for owner in box.files().values()} == {(0, 0)}


@pytest.mark.parametrize("works", [True, False])
def test_a_move_cut_short_before_its_restart_is_made_again_or_undone_to_root(box, works):
    box.moved()
    box.user = ROOT_IDS  # the power went, or systemd was never asked
    box.answers[aghuser.USER] = (works, True)
    with contextlib.nullcontext() if works else pytest.raises(MoveError, match="runs as root, as before"):
        box.ensure()
    assert box.dropin.exists() is works and (box.runs_as == aghuser.USER) is works
    assert box.files()["AdGuardHome.yaml"][:2] == (AGH if works else ROOT_IDS)


# ---- a move that a power cut ends ---------------------------------------------------------------------------


class Cut(BaseException):
    """The power goes, or the run is killed: nothing after it happens, not even the way back."""


def cut(box, at: str) -> None:
    """A move that ends before the command `at`, or "the proof", and the computer started again after it."""

    def run(argv):
        if " ".join(argv).startswith(at):
            raise Cut
        return box.run(argv)

    def resolves():
        if at == "the proof" and box.runs_as == aghuser.USER:
            raise Cut
        return box.answer(0)

    with pytest.raises(Cut):
        box.ensure(run=run, resolves=resolves)
    box.loaded = box.placed()
    box.start()
    box.ran.clear()
    box.now += 60


CUTS = {  # where the power goes -> whether the first move was on its way back
    "useradd": False,
    "systemctl daemon-reload": False,
    "systemctl restart": False,
    "the proof": False,
    "systemctl stop": True,
    "systemctl start": True,
}


@pytest.fixture
def clock(box, monkeypatch) -> Box:
    """The check reads the Box's clock and its users."""
    monkeypatch.setattr(verify.time, "time", lambda: box.now)
    monkeypatch.setattr(aghuser, "user_ids", lambda: box.ids)
    return box


@pytest.mark.parametrize("works", [True, False])
@pytest.mark.parametrize(("at", "going_back"), CUTS.items(), ids=CUTS)
def test_a_move_cut_short_anywhere_fails_the_check_and_is_proven_or_undone_by_its_fix(
    clock, at, going_back, works
):
    """It was accepted unproven before: the drop-in was in place and the process ran as its user."""
    box = clock
    box.answers[aghuser.USER] = (not going_back, True)
    cut(box, at)
    box.up = 50  # the record is a minute old, and the computer started since
    found = check(box)
    assert not found.ok and "was cut short on 2027-01-1" in found.detail
    assert heal.steps(found, box.s) == (("tvgw", "adguard", "user"),)
    box.answers[aghuser.USER] = (works, True)
    again = "the change was cut short before its proof, and was made again"
    if works:
        assert box.ensure().endswith(f"; {again}")
        assert box.record() == Record() and box.files() == AS_USER
        assert check(box).detail == "runs as tvgw-agh, with one capability"
    else:
        with pytest.raises(TookBack, match=f"runs as root, as before: {again}: it answered no lookup"):
            box.ensure()
        assert box.record().tried == (("0.9.1", "1.0.1"),) and not box.record().moving
        assert box.files() == AS_ROOT and not box.dropin.exists()
        assert check(box).warn and "it answered no lookup within 30 seconds" in check(box).detail
    assert box.runs_as == (aghuser.USER if works else "root") and box.answer(0) and box.answer(1)


@pytest.mark.parametrize(
    ("began", "up", "cut_off"),
    [
        (0, 86400, False),  # an install is making it
        (179, 86400, False),
        (180, 86400, True),  # the run was killed, and the computer never stopped
        (60, 59, True),  # the computer started since
        (-5, 86400, True),  # the clock went back
    ],
)
def test_a_move_that_may_be_running_now_is_a_warning(clock, began, up, cut_off):
    aghuser.write_record(clock.s.state_dir, Record(clock.now - began, moving=True))
    clock.up = up
    assert check(clock).ok is not cut_off and check(clock).warn is not cut_off
    clock.moved()
    aghuser.write_record(clock.s.state_dir, Record(clock.now - began, moving=True))
    assert check(clock).ok is not cut_off


def test_a_cut_move_waits_for_the_upstreams_and_stays_on_record(clock):
    """Without them no proof can pass, and root would come back to a filter that works as its user."""
    cut(clock, "the proof")
    was, clock.deferred = clock.record(), True
    with pytest.raises(adguardcfg.Deferred):
        clock.ensure()
    assert clock.ran == [] and clock.record() == was and was.moving


def test_a_cut_move_is_ended_whatever_failed_before_and_whatever_it_finds(box):
    """Its versions both failed once, AdGuard Home does not start, its user is gone and cannot be made."""
    cut(box, "the proof")
    aghuser.write_record(box.s.state_dir, Record(1.0, "no", TRIED, moving=True))
    box.ids, box.fails, box.stopped = None, {"useradd": "no room"}, True
    with pytest.raises(TookBack, match="useradd --system failed: no room"):
        box.ensure()
    assert box.runs_as == "root" and box.answer(0) and box.files() == AS_ROOT and not box.record().moving


@pytest.mark.parametrize("unproven", [True, False])
def test_a_disk_that_takes_no_record_starts_no_move_and_still_ends_a_cut_one(box, monkeypatch, unproven):
    if unproven:
        cut(box, "the proof")
    box.answers[aghuser.USER] = (False, True)

    def full(*a):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(aghuser, "write_record", full)
    why = "answered no lookup" if unproven else r"under way could not be recorded \(No space"
    with pytest.raises(TookBack, match=f"{why}.*the reason could not be recorded"):
        box.ensure()
    assert box.runs_as == "root" and box.files() == AS_ROOT and bool(box.ran) is unproven


def test_new_lines_cut_short_are_proven_and_the_ones_before_are_kept_where_they_never_came(box):
    was = older(box)
    cut(box, "systemctl daemon-reload")  # the new lines are in place, and were never proven
    assert box.placed() != was
    box.ensure()
    was = older(box)
    aghuser.write_record(box.s.state_dir, Record(box.now, moving=True))  # cut before they were written
    with pytest.raises(TookBack, match="runs as tvgw-agh, as before"):
        box.ensure(resolves=lambda: box.answer(0) and "# older" in box.loaded)
    assert box.placed() == was and box.files() == AS_USER


def test_a_drop_in_left_on_an_adguard_home_that_is_not_tvgws_fails_nothing(clock, monkeypatch):
    """Its fix would do nothing, and be run every 10 minutes."""
    clock.moved()
    strange(clock)
    assert not check(clock).ok
    monkeypatch.setattr(aghinstall, "MARKER", str(clock.home / "none"))
    assert check(clock).ok and "no AdGuard Home that tvgw manages" in check(clock).detail


def test_files_that_are_not_its_users_are_given_back_and_nothing_restarts(box):
    """The gateway's own fix: root:root 0600, as an older tvgw or a hand leaves a file, is a filter that does
    not start again."""
    box.moved()
    box.owners |= {"AdGuardHome.yaml": ROOT_IDS, "data/filters/1.txt": ROOT_IDS}
    (box.home / "data").chmod(0o500)
    wrong = ["AdGuardHome.yaml", "data", "data/filters/1.txt"]
    assert sorted(aghuser.wrong(str(box.home), AGH)) == wrong
    assert box.ensure() == f"gave tvgw-agh its own files back: {', '.join(wrong)}"
    assert box.files() == AS_USER and box.ran == [] and aghuser.wrong(str(box.home), AGH) == []


# ---- who owns what -----------------------------------------------------------------------------------------


def test_the_directory_lets_every_other_account_do_what_it_did(box):
    box.home.chmod(0o700)
    box.ensure()
    assert box.files()[""] == Was(0, 990, 0o1770)


def test_a_mode_is_set_while_the_file_is_roots(box, monkeypatch):
    """The gateway's own fix holds CAP_CHOWN and no CAP_FOWNER, and a name that was swapped for a link is never
    followed: first root owns it, then it is looked at, then it gets its mode."""
    box.moved()
    (box.home / "AdGuardHome.yaml").chmod(0o644)
    owner_then, real = [], os.chmod
    monkeypatch.setattr(
        aghuser.os,
        "chmod",
        lambda *a, **k: owner_then.append(box.owners["AdGuardHome.yaml"]) or real(*a, **k),
    )
    aghuser.own(str(box.home), AGH)
    assert owner_then == [(0, 0)] and box.files() == AS_USER


def test_settings_that_are_a_link_are_refused_and_what_they_name_is_not_touched(box, tmp_path):
    target = tmp_path / "target"
    target.write_text("x", encoding="utf-8")
    target.chmod(0o644)
    (box.home / "AdGuardHome.yaml").unlink()
    (box.home / "AdGuardHome.yaml").symlink_to(target)
    with pytest.raises(OSError, match=r"AdGuardHome\.yaml is a link"):
        aghuser.own(str(box.home), AGH)
    assert stat.S_IMODE(target.stat().st_mode) == 0o644


def test_a_file_with_a_second_name_is_nobodys_to_give(tmp_path):
    home = tmp_path / "home"
    (home / "data").mkdir(parents=True)
    (tmp_path / "elsewhere").write_text("x", encoding="utf-8")
    os.link(tmp_path / "elsewhere", home / "data" / "planted")
    (home / "data" / "own").write_text("x", encoding="utf-8")
    (home / "other").mkdir()
    (home / "other" / "file").touch()
    assert [rel for _, _, rel, _ in aghuser._paths(str(home))] == ["", "data", "data/own"]


def test_the_drop_in_gives_one_capability_one_writable_place_and_never_the_binary():
    text = aghuser.dropin_text("/srv/agh")
    held = dict(line.split("=", 1) for line in text.splitlines() if "=" in line and line[0] != "#")
    assert held["User"] == held["Group"] == aghuser.USER
    assert held["AmbientCapabilities"] == held["CapabilityBoundingSet"] == "CAP_NET_BIND_SERVICE"
    assert held["ReadWritePaths"] == "/srv/agh" and held["ReadOnlyPaths"] == "/srv/agh/AdGuardHome /run"
    assert held["ExecStartPre"] == "-+/usr/bin/chown -h tvgw-agh:tvgw-agh /srv/agh/AdGuardHome.yaml"
    left_out = {"ProcSubset", "SystemCallArchitectures", "IPAddressDeny"}
    assert not left_out & set(held) and all(
        f"no {line}=" in text or f"No {line}=" in text for line in left_out
    )
    assert str(Path(DROPIN).parent) == str(Path(adguardcfg.SERVICE_DROPIN).parent)


# ---- tvgw's other writers ----------------------------------------------------------------------------------


@pytest.fixture
def given(tmp_path, monkeypatch) -> list:
    """The settings file of an AdGuard Home that runs as its user, and every owner a new file is given."""
    (tmp_path / "AdGuardHome.yaml").write_text("schema_version: 35\n", encoding="utf-8")
    (tmp_path / "AdGuardHome").write_text("old", encoding="utf-8")
    (tmp_path / "AdGuardHome").chmod(0o755)
    calls: list = []
    real = os.stat

    def stat_(path, *a, **kw):
        st = real(path, *a, **kw)
        mine = str(path) == str(tmp_path / "AdGuardHome.yaml")
        owner = AGH if mine else (0, 0)
        return SimpleNamespace(st_uid=owner[0], st_gid=owner[1], st_mode=st.st_mode) if kw == {} else st

    monkeypatch.setattr(adguardcfg, "os", SimpleNamespace(**{**vars(os), "stat": stat_}))
    monkeypatch.setattr(adguardcfg.os, "chown", lambda p, u, g: calls.append((Path(p).suffix, u, g)), False)
    return calls


def planned(tmp_path) -> adguardcfg.Desired:
    return adguardcfg.Desired((), ("||ads.example^",), ("https://192.0.2.1/dns-query",), (), "", "", "tv")


@pytest.mark.parametrize("comes_back", [True, False])
def test_every_apply_leaves_the_settings_to_the_user_it_found_them_with(tmp_path, given, comes_back):
    """tvgw adguard apply, the page's helper, the analyst, the watch, the pause and forget all write the
    settings through adguardcfg.apply. Written as root:root 0600, AdGuard Home could not start again."""
    order: list = []

    def control(verb, unit):
        order.append((verb, len(given)))

    with contextlib.nullcontext() if comes_back else pytest.raises(RuntimeError, match="was put back"):
        adguardcfg.apply(
            str(tmp_path / "AdGuardHome.yaml"),
            planned(tmp_path),
            control=control,
            ready=lambda: comes_back,
            check=lambda p: (True, ""),
            guard=lambda: None,
        )
    assert order[0] == (
        "stop",
        2,
    )  # given before AdGuard Home stops, and again after its check may have rewritten it
    assert given == [(".yaml", *AGH)] * (2 if comes_back else 3)  # the copy put back too


def test_an_upgrade_that_is_put_back_leaves_the_settings_to_their_user_and_the_binary_to_root(
    tmp_path, given
):
    new = tmp_path / "new" / "AdGuardHome"
    new.parent.mkdir()
    new.write_text("new", encoding="utf-8")
    new.chmod(0o755)
    with pytest.raises(RuntimeError, match="were put back"):
        adguardcfg.upgrade(
            str(tmp_path / "AdGuardHome.yaml"),
            str(new),
            control=lambda *a: None,
            ready=lambda: False,
            check=lambda *a: (True, ""),
            guard=lambda: None,
            version=lambda p: (1, 0, 1),
        )
    assert given == [(".yaml", *AGH)] and (tmp_path / "AdGuardHome").read_text(encoding="utf-8") == "old"


def test_an_upgrades_copy_of_the_binary_is_never_written_through_a_name_already_there(tmp_path, given):
    """AdGuard Home's user may make names in the directory, and root would have followed one."""
    (tmp_path / "victim").write_text("x", encoding="utf-8")
    name = f"AdGuardHome.bak-{'20270101000000Z'}-{os.getpid()}"
    (tmp_path / name).symlink_to(tmp_path / "victim")
    exe = str(tmp_path / "AdGuardHome")
    assert adguardcfg._backup(exe, 1798761600.0) == f"{tmp_path / name}.1"
    assert (tmp_path / "victim").read_text(encoding="utf-8") == "x"


def test_the_lock_follows_no_link(tmp_path):
    (tmp_path / ".tvgw-adguard.lock").symlink_to(tmp_path / "made")
    with pytest.raises(OSError), adguardcfg._locked(str(tmp_path), "busy"):
        pass
    assert not (tmp_path / "made").exists()


@pytest.mark.parametrize("there", [True, False])
def test_a_new_adguard_home_is_given_to_the_user_an_old_drop_in_names(box, there):
    """`tvgw adguard install` after the directory was deleted: the unit still names the user, and the wizard
    wrote the settings as root."""
    if there:
        box.dropin.parent.mkdir()
        box.dropin.write_text("[Service]\n", encoding="utf-8")
    mended = aghuser.mend(str(box.home), box.run, lambda: box.ids)
    assert box.files() == (AS_USER if there else AS_ROOT) and bool(mended) is there
    assert box.ran == (["useradd --system"] if there else [])
    source = (ROOT / "src/tvgw/aghinstall.py").read_text(encoding="utf-8")
    assert source.index("aghuser.mend(home)") < source.index('run(["systemctl", "start", SERVICE])')


# ---- the command, the check, the fix, the installer and the removal ---------------------------------------


@pytest.mark.parametrize(
    ("raises", "code"),
    [
        (None, 0),
        (adguardcfg.Deferred("deferred: upstream down"), 3),
        (TookBack("no"), 5),
        (MoveError("no"), 1),
        (OSError("no"), 1),
    ],
)
def test_the_command_says_what_was_done_and_its_exit_code_tells_a_wait_from_a_failure(
    box, monkeypatch, capsys, raises, code
):
    def ensure(s, prof):
        if raises:
            raise raises
        return "done"

    monkeypatch.setattr(aghuser, "ensure", ensure)
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    try:
        got = cli._adguard_user(box.s, None)
    except SystemExit as e:
        got = 1
        assert "tvgw adguard: no" in str(e)
    assert got == code and ("tvgw adguard: done" in capsys.readouterr().out) is (raises is None)
    assert aghuser.TOOK_BACK not in (0, 1, cli.DEFERRED_EXIT)


def test_the_command_is_roots(box, monkeypatch):
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    with pytest.raises(SystemExit, match="run it as root"):
        cli._adguard_user(box.s, None)


def check(box) -> verify.Check:
    read = lambda path: box.placed() if path == str(box.dropin) else box.read(path)  # noqa: E731
    return verify.adguard_user_check(box.s, None, lambda argv: box.show(argv[3]), read)


def strange(box):
    box.owners |= {rel: ROOT_IDS for rel in AS_USER}


STATES = {
    "as its user": (lambda b: None, "ok", "runs as tvgw-agh, with one capability"),
    "stopped": (lambda b: setattr(b, "stopped", True), "ok", "runs as tvgw-agh"),
    "started before the drop-in": (
        lambda b: setattr(b, "user", ROOT_IDS),
        "warn",
        "was not started as tvgw-agh",
    ),
    "one file is root's": (
        lambda b: b.owners.update({"AdGuardHome.yaml": ROOT_IDS}),
        "fail",
        "may not start again: not tvgw-agh's to use: AdGuardHome.yaml",
    ),
    "every file is root's": (strange, "fail", "AdGuardHome.yaml, data and 3 more"),
    "the user is gone": (lambda b: setattr(b, "ids", None), "fail", "its user tvgw-agh is gone"),
    "no move yet": (lambda b: b.dropin.unlink(), "warn", "the next install gives it a user of its own"),
}


@pytest.mark.parametrize(("change", "level", "says"), STATES.values(), ids=STATES)
def test_the_check_fails_only_on_what_would_keep_adguard_home_from_its_next_start(
    box, monkeypatch, change, level, says
):
    monkeypatch.setattr(aghuser, "user_ids", lambda: box.ids)
    change(box.moved())
    c = check(box)
    assert ("fail" if not c.ok else "warn" if c.warn else "ok") == level and says in c.detail
    assert heal.steps(c, box.s) == ((("tvgw", "adguard", "user"),) if level == "fail" else ())


def test_the_check_says_when_and_why_a_move_failed_and_who_tries_again(box):
    box.answers[aghuser.USER] = (False, True)
    with pytest.raises(MoveError):
        box.ensure()
    c = check(box)
    assert (
        c.ok
        and c.warn
        and "failed on 2027-01-1" in c.detail
        and "it answered no lookup within 30" in c.detail
    )
    assert c.detail.endswith("the gateway tries again with its next version")


def test_the_check_passes_where_there_is_no_adguard_home_of_tvgws(box, monkeypatch):
    monkeypatch.setattr(aghinstall, "MARKER", str(box.home / "none"))
    c = check(box)
    assert c.ok and not c.warn and "no AdGuard Home that tvgw manages" in c.detail


def test_files_the_reader_may_not_look_at_are_a_warning(box, monkeypatch):
    monkeypatch.setattr(aghuser, "user_ids", lambda: AGH)
    box.moved()

    def refuse(home, ids):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(aghuser, "wrong", refuse)
    assert check(box).warn and "could not be looked at (Permission denied)" in check(box).detail


def test_the_installer_moves_it_after_the_apply_and_goes_on_whatever_comes_of_it():
    """After the apply, since a new gateway's AdGuard Home blocks no name before it."""
    apply_, user = (INSTALL.index(f"tvgw adguard {verb} || agh_rc=$?") for verb in ("apply", "user"))
    tail = INSTALL[user : INSTALL.index("\tesac\n", user)]
    assert (
        apply_ < user and "3) echo" in tail and "*) echo" in tail and "die" not in tail and "exit" not in tail
    )


@pytest.mark.parametrize("arg", ["remove", "purge"])
def test_removing_the_package_leaves_adguard_home_its_user_and_its_drop_in(tmp_path, arg):
    """Each needs the other, and AdGuard Home goes on answering without tvgw."""
    dropin = tmp_path / DROPIN.lstrip("/")
    dropin.parent.mkdir(parents=True)
    dropin.write_text(aghuser.dropin_text("/opt/AdGuardHome"), encoding="utf-8")
    assert postrm(tmp_path, arg, None).returncode == 0
    assert dropin.exists()
    assert not re.search(r"userdel|deluser", (ROOT / "packaging/scripts/postrm").read_text(encoding="utf-8"))


def test_the_record_names_no_one_but_the_versions(box):
    box.answers[aghuser.USER] = (False, True)
    with pytest.raises(MoveError):
        box.ensure()
    doc = json.loads((Path(box.s.state_dir) / RECORD).read_text(encoding="utf-8"))
    assert set(doc) == {"at", "why", "tried", "moving"}
    assert doc["tried"] == [["0.9.1", "1.0.1"]] and doc["moving"] is False
