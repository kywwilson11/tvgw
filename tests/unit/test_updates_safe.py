"""(updates) Design decision 109: a restart only on proof, a new tvgw judged or put back whatever ends its
check, and a store that goes back with the package. The first tests hold what a gateway with
UPDATE_INSTALL=off, the reference gateway among them, does once this is deployed: nothing new, and the
same words as before."""

import contextlib
import itertools
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
import test_verify
from conftest import NOW, ROOT
from test_updates import (
    KERNEL,
    REPO,
    FakeHttp,
    all_mode,
    api,
    apt_installs,
    fake_env,
    release_json,
    sound_night,
    space,
    tvgw_http,
)
from test_updates_owner import day_with, good_dump, level

from tvgw import backup, db, forget, plain, setup, updates, verify
from tvgw.config import Settings

S = Settings()
DAY = 86400.0
TWO_SECURITY = (
    "Inst libssl3t64 [3.5.1-1] (3.5.1-1+deb13u1 Debian-Security:13/stable-security [arm64])\n"
    "Inst openssl [3.5.1-1] (3.5.1-1+deb13u1 Debian-Security:13/stable-security [arm64])\n"
    "2 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
)


# ---- with UPDATE_INSTALL=off, as on the reference gateway: nothing new runs, and verify reads as before ----
def untouchable(tmp_path, **kw) -> updates.Env:
    """A gateway on which a command, the install lock, dpkg's lock, a copy, a write or a restart fails the
    test: the night's run may only ask GitHub (UPDATE_CHECK=weekly) and keep the answer."""

    def touched(*args, **kwargs):
        pytest.fail(f"touched with {args}")

    env = fake_env(
        tmp_path, run=touched, verify=touched, reboot=touched, dpkg_lock_free=touched, statvfs=touched, **kw
    )
    env.lock = env.write = env.remove = env.spool = touched
    return env


@pytest.mark.parametrize("check", ["off", "weekly"])
def test_with_installs_off_the_nightly_run_runs_nothing_new_and_never_restarts(tmp_path, check):
    http = FakeHttp({api(REPO): release_json(REPO, "v0.4.0")})
    env = untouchable(tmp_path, http=http, files={updates.REBOOT_FLAG: ""})  # a restart is even waiting
    s = replace(S, update_check=check, state_dir=str(tmp_path), db_path=str(tmp_path / "state.db"))
    assert updates.scheduled(s, env) == 0
    assert updates.after_reboot(s, env) is None  # tvgw-update-boot, on any boot of this gateway
    assert http.asked == ([api(REPO)] * (check == "weekly")) and not (tmp_path / "backup").exists()


def test_with_installs_off_verify_reads_the_updates_as_before_whatever_the_record_holds():
    """The installer's line on the reference gateway, word for word, from apt's simulation alone: a held
    restart in the record, and the flag still there, change nothing while the installs are off. (Defect 6:
    the line now says since when the oldest has waited.)"""
    asked = []
    runs = [
        {"t": NOW - DAY, "result": "nothing", "reboot": state, "reboot_why": "x"}
        for state in ("held", "failed")
    ]
    times = {updates.LISTS: NOW - 180, updates.REBOOT_FLAG: NOW - DAY, updates.NEEDRESTART_DIR: NOW}
    check, _ = verify.updates_check(
        S,
        lambda argv: asked.append(argv) or TWO_SECURITY,
        times.get,
        {updates.META_RUNS: json.dumps(runs)},
        NOW,
        lambda path: pytest.fail(f"read {path}"),  # needrestart's file is not looked at
    )
    assert check.line() == (
        "OK   updates: 2 security updates waiting, the oldest since Monday 26 October; package lists 3 minutes old"
    )
    assert asked == [list(updates.APT_SIM)]


# ---- L4-5: a restart only on proof ------------------------------------------------------------------------
def test_a_failed_system_step_and_a_failed_check_hold_the_restart_back_and_say_why(tmp_path):
    """L4-5 (pass 5's B1): unattended-upgrade stopped with status 1 after changing two packages, verify then
    failed, and the gateway restarted all the same: the run read /run/reboot-required and the TV's quiet,
    nothing else, so a half-configured kernel could be booted with nobody there."""
    env = sound_night(
        tmp_path,
        answers={updates.UNATTENDED: (1, "dpkg: error processing package libc6 (--configure)")},
        verify=judged([], ["ruleset", "resolver_must_allow"]),
        reboot=lambda: pytest.fail("restarted"),
    )
    run = updates.install(replace(S, update_install="security", state_dir=str(tmp_path)), env, "night")
    assert run["verify"] == "failed: ruleset, resolver_must_allow"
    assert (run["reboot"], run["reboot_why"]) == ("held", "the system's updates did not finish (failed)")
    assert updates.REBOOT_MARKER not in " ".join(env.files) and updates.load_runs(env.conn) == [run]
    assert updates.run_sentence(run, "").endswith(
        "a restart is still needed to finish them, held back because the system's updates did not finish"
        " (failed)."
    )


PRECONDITIONS = ("system", "verify", "tvgw", "audit", "lock", "kernel", "quiet")
IMAGE = f"/boot/vmlinuz-{KERNEL}"


def weigh(run=None, audit=(0, ""), lock=True, kernels=f"installed\tlinux-image-{KERNEL}\n",
          files=(IMAGE,), free=1 << 30, quiet=True):  # fmt: skip
    """may_reboot over a night whose system step installed and whose checks held, unless told otherwise."""
    run = {"system": {"outcome": "installed"}, "verify": "held", **(run or {})}
    answers = {tuple(updates.DPKG_AUDIT): audit, tuple(updates.KERNELS): (0, kernels)}
    env = SimpleNamespace(
        run=lambda argv, timeout=60, env=None: answers[tuple(argv)],
        dpkg_lock_free=lambda: lock,
        exists=set(files).__contains__,
        statvfs=lambda path: space(free),
        quiet=lambda: quiet,
    )
    return updates.may_reboot(run, env)


def weigh_row(holds: dict[str, bool]) -> tuple[bool, str]:
    """One row of the seven: each precondition that does not hold, broken its own way."""
    run = {
        "system": {"outcome": "installed" if holds["system"] else "failed"},
        "verify": "held" if holds["verify"] else "failed: ruleset",
        **({} if holds["tvgw"] else {"tvgw": {"outcome": "rolled_back"}}),
    }
    return weigh(
        run,
        audit=(0, "") if holds["audit"] else (1, ""),
        lock=holds["lock"],
        files=(IMAGE,) if holds["kernel"] else (),
        quiet=holds["quiet"],
    )


def test_of_the_128_rows_of_the_seven_preconditions_only_the_one_where_all_hold_restarts():
    rows = list(itertools.product((True, False), repeat=len(PRECONDITIONS)))
    allowed = [bits for bits in rows if weigh_row(dict(zip(PRECONDITIONS, bits, strict=True)))[0]]
    assert allowed == [(True,) * len(PRECONDITIONS)]


@pytest.mark.parametrize(
    "falls, why",
    [
        ("system", "the system's updates did not finish (failed)"),
        ("verify", "the gateway's checks failed after the updates (ruleset)"),
        ("tvgw", "tvgw's own update was put back"),
        ("audit", "dpkg says packages are left half-installed"),
        ("lock", "another program is installing packages"),
        ("kernel", f"the newest kernel, {KERNEL}, has no image in /boot"),
        ("quiet", updates.NOT_QUIET),
    ],
)
def test_a_precondition_that_falls_alone_holds_the_restart_and_names_itself(falls, why):
    assert weigh_row({name: name != falls for name in PRECONDITIONS}) == (False, why)


@pytest.mark.parametrize(
    "kw, why",
    [
        ({"run": {"system": {"outcome": "nothing"}, "verify": None}}, ""),  # nothing to install: no check
        ({"run": {"system": {"outcome": "skipped"}}}, "the system's updates did not finish (skipped)"),
        ({"run": {"system": None}}, "the system's updates did not finish (not run)"),
        ({"run": {"tvgw": {"outcome": "failed"}}}, "tvgw's own update failed"),
        ({"run": {"tvgw": {"outcome": "skipped"}}}, ""),
        ({"audit": (0, "The following packages are only half configured")}, "dpkg says packages are left"),
        ({"kernels": ""}, "no installed kernel was found"),
        ({"kernels": "installed\tlinux-image-rpi-2712\n"}, "no installed kernel was found"),  # a meta package
        ({"files": (f"/boot/vmlinux-{KERNEL}",)}, ""),  # where the architecture's image is uncompressed
        # the newest by its numbers, 6.12.62 over 6.12.9; a removed kernel's left-over files count for none
        (
            {"kernels": f"installed\tlinux-image-{KERNEL}\ninstalled\tlinux-image-6.12.9+rpt-rpi-2712\n"
                        "config-files\tlinux-image-6.13.1+rpt-rpi-2712\n",  # by name, as dpkg-query lists them
             "files": ("/boot/vmlinuz-6.12.9+rpt-rpi-2712",)},
            f"the newest kernel, {KERNEL}, has no image in /boot",
        ),
        ({"files": (IMAGE, "/boot/firmware"), "free": (1 << 20) - 4096}, "/boot/firmware is full"),
        ({"files": (IMAGE, "/boot"), "free": (1 << 20) - 4096}, "/boot is full"),
        ({"files": (IMAGE, "/boot", "/boot/firmware"), "free": 1 << 20}, ""),  # BOOT_FREE_MIN is enough
    ],
)  # fmt: skip
def test_what_each_precondition_takes_as_proof(kw, why):
    ok, said = weigh(**kw)
    assert ok == (why == "") and said.startswith(why)


def test_a_restart_that_does_not_start_takes_its_marker_back_and_is_said(tmp_path):
    """systemctl reboot exiting non-zero left the marker, so whatever boot came next checked a restart that
    never happened, and the record said the gateway had restarted."""
    env = sound_night(tmp_path, reboot=lambda: 1)
    run = updates.install(replace(S, update_install="security", state_dir=str(tmp_path)), env, "night")
    assert (run["reboot"], run["reboot_why"]) == ("failed", "systemctl reboot stopped with status 1")
    assert str(tmp_path / updates.REBOOT_MARKER) not in env.files
    assert updates.load_runs(env.conn) == [run]  # the run stored before the restart, replaced, not repeated
    assert "the restart to finish them did not start (systemctl reboot stopped with status 1)" in (
        updates.run_sentence(run)
    )


@pytest.mark.parametrize(
    "nights, said",
    [
        (["held", "waiting"], "a restart to finish an update was held back because dpkg says packages"),
        (["failed", "waiting"], "a restart to finish an update did not start (dpkg says packages"),
        (["held", "done"], None),  # a later night restarted it, and a new update asks again
        (["done", "waiting"], None),
    ],
)
def test_with_installs_on_a_restart_held_back_or_not_started_warns_at_once_while_one_is_needed(nights, said):
    """Said at once, as a warning (never a failure that holds a deploy), until a restart comes; a later
    night that only waited does not hide it."""
    s = replace(S, update_install="all")
    why = "dpkg says packages are left half-installed"
    runs = [{"t": NOW - DAY + 3600 * n, "reboot": state, "reboot_why": why} for n, state in enumerate(nights)]
    found, detail = level(s, runs=runs, reboot_t=NOW - DAY, dump=good_dump("all"))
    assert found == (verify.WARN if said else verify.OK) and (said or "") in detail
    assert level(s, runs=runs, reboot_t=None, dump=good_dump("all"))[0] == verify.OK  # restarted by hand
    old = [{"t": NOW - 9 * DAY, "reboot": "held", "reboot_why": why}]  # weighed past the recent runs' 8 days
    assert level(s, runs=old, reboot_t=NOW - DAY, dump=good_dump("all"))[0] == verify.OK


def test_verify_never_runs_dpkg_with_installs_on_either():
    asked = []
    s = replace(S, update_install="all")
    verify.updates_check(s, lambda argv: asked.append(argv) or TWO_SECURITY, {}.get, {}, NOW)
    assert asked == [list(updates.APT_SIM), ["apt-config", "dump"]]


# ---- what a run stands on: dpkg's database whole, and the install lock never waited on --------------------
@pytest.mark.parametrize(
    "audits, configured, dpkg, result",
    [
        ([(0, "")], 0, None, "nothing"),
        ([(1, ""), (0, "")], 1, "repaired", "nothing"),  # dpkg's status alone says it, or its words alone
        ([(0, "tvgw (half-configured)"), (0, "tvgw (half-configured)")], 1, None, "failed"),
    ],
)
def test_a_package_database_left_half_done_is_finished_once_or_nothing_is_installed(
    tmp_path, audits, configured, dpkg, result
):
    said = iter(audits)
    audit = {"dpkg": lambda argv: next(said) if argv == updates.DPKG_AUDIT else (0, "")}
    env = fake_env(tmp_path, answers=audit, files={updates.REBOOT_FLAG: ""})
    run = updates.install(replace(S, update_install="all", state_dir=str(tmp_path)), env, "night")
    found = (env.calls.count(updates.DPKG_CONFIGURE), run.get("dpkg"), run["result"])
    assert found == (configured, dpkg, result) and next(said, None) is None  # asked again after a repair only
    assert updates.load_runs(env.conn) == [run]
    assert ("system" in run) == ("reboot" in run) == (result == "nothing")
    if result == "failed":  # no step, no request, no restart weighed
        assert env.calls == [updates.DPKG_AUDIT, updates.DPKG_CONFIGURE, updates.DPKG_AUDIT]
        assert not env.http.asked and updates.run_sentence(run, "") == (
            "The run stopped: packages were left half-installed and dpkg --configure -a did not finish them,"
            " so nothing was installed."
        )


# install.sh as tvgw's postinst runs it, `[ -n "$TVGW_INSTALL_LOCKED" ] || exec 8>/run/tvgw/install.lock;
# flock -w 600 8 || die`, with the wait cut to none: a lock of its own on the file, in a process of its own
POSTINST = (
    "import fcntl, os, sys\n"
    "if os.environ.get('TVGW_INSTALL_LOCKED'): sys.exit(0)\n"
    "fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT)\n"
    "try:\n    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\nexcept BlockingIOError:\n"
    "    print('tvgw: another install is running'); sys.exit(1)\n"
)


def test_the_nights_repair_finishes_a_half_configured_tvgw_whose_postinst_takes_the_install_lock(tmp_path):
    """Review B1: dpkg --configure -a ran under the run's own install lock. When the package left
    half-configured was tvgw's, its postinst ran install.sh, which met that lock and gave up, so the repair
    could never finish it: every night failed and installed nothing until the owner came."""
    lock = str(tmp_path / "install.lock")
    postinst: list[int] = []

    def dpkg(argv):
        if argv == updates.DPKG_CONFIGURE:
            done = subprocess.run([sys.executable, "-c", POSTINST, lock], capture_output=True, text=True)
            postinst.append(done.returncode)
            return done.returncode, done.stdout
        return 0, "" if postinst == [0] else " tvgw                 Simple TV gateway (half-configured)"

    env = fake_env(tmp_path, answers={"dpkg": dpkg})
    env.lock = lambda: setup.install_lock(lock, wait=0, say=pytest.fail)
    run = updates.install(replace(S, update_install="security", state_dir=str(tmp_path)), env, "night")
    assert postinst == [0] and (run["dpkg"], run["result"]) == ("repaired", "nothing") and "system" in run


def test_dpkg_is_asked_in_its_own_words_and_its_repair_keeps_changed_files_and_asks_nothing():
    assert updates.DPKG_AUDIT == ["dpkg", "--audit"] and updates.DPKG_LOCK == "/var/lib/dpkg/lock-frontend"
    assert " ".join(updates.KERNELS) == "dpkg-query -W -f ${db:Status-Status}\t${Package}\n linux-image-*"
    assert updates.DPKG_CONFIGURE == ["dpkg", "--force-confold", "--configure", "-a"]
    assert updates.NONINTERACTIVE["DEBIAN_FRONTEND"] == "noninteractive"


def test_an_install_lock_another_install_holds_is_a_waited_night_at_once(tmp_path, monkeypatch):
    """B3's half: the lock was waited on for 10 minutes, then the unit failed and the night said "failed"."""
    monkeypatch.setattr(setup.time, "sleep", pytest.fail)
    lock = str(tmp_path / "run" / "install.lock")
    env = fake_env(tmp_path)
    env.lock = lambda: setup.install_lock(lock, wait=0, say=pytest.fail)
    with setup.install_lock(lock):
        assert updates.scheduled(replace(S, update_install="all"), env) == 0
    (run,) = updates.load_runs(env.conn)
    assert (run["result"], run["why"], env.calls) == (
        "waited",
        "another install was running",
        [updates.DPKG_AUDIT],
    )
    assert updates.run_sentence(run, "") == "The gateway waited: another install was running."


@pytest.mark.parametrize("wait, said", [(0, "another install is running"), (0.05, "(waited 10 minutes)")])
def test_a_held_install_lock_is_install_busy_at_once_without_a_wait_and_still_a_setup_error(
    tmp_path, monkeypatch, wait, said
):
    monkeypatch.setattr(setup.time, "sleep", (lambda s: None) if wait else pytest.fail)
    lock = str(tmp_path / "install.lock")
    with (
        setup.install_lock(lock),
        pytest.raises(setup.InstallBusy) as busy,
        setup.install_lock(lock, wait=wait, say=lambda line: None),
    ):
        pass
    assert str(busy.value).endswith(said) and isinstance(
        busy.value, setup.SetupError
    )  # setup stops as before


# apt's way of holding DPKG_LOCK, in a process of its own: an fcntl lock, held until stdin closes
HOLD = (
    "import fcntl, sys; f = open(sys.argv[1], 'r+'); fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB);"
    " print('held', flush=True); sys.stdin.read()"
)


def test_dpkgs_lock_is_free_only_when_no_other_process_holds_it_and_the_probe_lets_it_go(tmp_path):
    path = tmp_path / "lock-frontend"
    assert updates.lock_free(str(path))  # no apt or dpkg has run since it was removed
    path.write_bytes(b"")
    with subprocess.Popen(
        [sys.executable, "-c", HOLD, str(path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    ) as apt:
        assert apt.stdout.readline() == "held\n" and not updates.lock_free(str(path))
        apt.stdin.close()
    assert updates.lock_free(str(path))
    after = subprocess.run([sys.executable, "-c", HOLD, str(path)], input="", capture_output=True, text=True)
    assert after.stdout == "held\n"  # apt can take it once the probe has looked
    path.chmod(0o400)
    assert os.geteuid() == 0 or not updates.lock_free(str(path))  # one it cannot open is not shown free


# ---- L4-6: whatever ends the check after the swap, the kept package goes back ------------------------------
def judged(*verdicts):
    """verify's answers in turn: a list of failing checks, or an exception it raises."""
    left = iter(verdicts)

    def answer():
        got = next(left)
        if not isinstance(got, list):
            raise got
        return got

    return answer


def package(tmp_path, **kw) -> updates.Env:
    """A gateway installed from 0.3.2's package, offered 0.4.0."""
    return fake_env(tmp_path, http=tvgw_http(), installed=lambda: ("package", "0.3.2-1"), **kw)


@pytest.mark.parametrize(
    "raised", [ImportError("cannot import name 'SETTLING'"), sqlite3.OperationalError("locked")]
)
def test_anything_the_check_after_the_swap_raises_puts_the_kept_package_back_and_says_why(tmp_path, raised):
    """L4-6 (pass 5's H1): verify raised after the new package was installed, the step became "failed" in
    _guarded, and the lines that put the kept package back never ran: a release that never had its check
    stayed on the gateway."""
    env = package(tmp_path, verify=judged([], raised, []))
    run = updates.install(all_mode(tmp_path), env, "night")
    new, back = apt_installs(env)
    assert "--allow-downgrades" not in new and "--allow-downgrades" in back
    assert (run["tvgw"]["outcome"], run["tvgw"]["why"]) == (
        "rolled_back",
        f"the check after the install stopped: {type(raised).__name__}: {raised}; 0.3.2 was put back",
    )


@pytest.mark.parametrize("stop", [KeyboardInterrupt, SystemExit])
@pytest.mark.parametrize("back, outcome", [(0, "rolled_back"), (100, "failed")])
def test_an_interrupt_while_the_new_tvgw_is_judged_puts_it_back_stores_why_and_still_stops(
    tmp_path, stop, back, outcome
):
    apt = {"apt-get install -y": lambda argv: (back if "--allow-downgrades" in argv else 0, "")}
    env = package(tmp_path, verify=judged([], stop), answers=apt, files={updates.REBOOT_FLAG: ""})
    with pytest.raises(stop):
        updates.install(all_mode(tmp_path), env, "night")
    (run,) = updates.load_runs(
        env.conn
    )  # stored before the interrupt went on; verify was asked once after the install
    assert run["tvgw"]["outcome"] == outcome and run["tvgw"]["why"].startswith(
        f"the check after the install stopped: {stop.__name__}: ; "
    )
    assert len(apt_installs(env)) == 2 and "reboot" not in run  # no restart is weighed after a stop


WIRING = r"""
import inspect, json, os, subprocess, sys
from tvgw import updates
from tvgw.config import Settings

asked = []
def run(argv, **kw):  # the process boundary, and only it
    asked.append(argv)
    out = '{"checks": [{"name": "ruleset", "ok": false}]}' if "verify" in argv else "installed\t0.3.2-1\n"
    return subprocess.CompletedProcess(argv, 1 if argv[0] == "systemctl" else 0, out, "")
subprocess.run = run
state = sys.argv[1]
env = updates.live_env(Settings(state_dir=state, db_path=state + "/tvgw.db"), None, "/etc/tvgw/tvgw.conf")
class Swapped:  # tvgw's package on disk is now another version's: the old process may read none of it
    def find_spec(self, name, path=None, target=None):
        if name.startswith("tvgw"):
            raise ImportError(name + " read after the swap")
sys.meta_path.insert(0, Swapped())
updates.DPKG_LOCK = state + "/lock-frontend"
os.mkdir(updates.DPKG_LOCK)  # a lock that cannot be opened cannot be shown free
got = {"verify": env.verify(), "reboot": env.reboot(), "installed": env.installed(),
       "free": env.dpkg_lock_free(), "lock_wait": inspect.getgeneratorlocals(env.lock().gen)["wait"],
       "statvfs": env.statvfs is os.statvfs}
env.write(state + "/" + updates.REBOOT_MARKER, "{}")
env.store(lambda conn: updates.remember(conn, {"t": 1.0}))
env.spool(["update", "reboot", "system", "1"])
print(json.dumps({"got": got, "asked": asked}))
"""


def test_live_env_is_wired_to_the_process_boundary_and_reads_no_module_after_the_swap(tmp_path):
    """The real Env, in a process of its own with only subprocess.run faked: each member that runs a
    command runs the expected one, a restart's status comes back as a number, the install lock is taken
    without waiting, and once it is built nothing of tvgw is imported, as the new package on disk could
    not be (settled_failures imported tvgw.verify after the swap)."""
    out = subprocess.run(
        [sys.executable, "-c", WIRING, str(tmp_path)],
        capture_output=True, text=True, timeout=60, env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
    )  # fmt: skip
    assert out.returncode == 0, out.stderr
    found = json.loads(out.stdout)
    assert found["got"] == {
        "verify": ["ruleset"], "reboot": 1, "installed": ["package", "0.3.2-1"],
        "free": False, "lock_wait": 0, "statvfs": True,
    }  # fmt: skip
    assert found["asked"] == [
        [updates.TVGW_BIN, "--conf", "/etc/tvgw/tvgw.conf", "verify", "--json"],
        ["systemctl", "reboot"],
        ["dpkg-query", "-W", "-f", "${db:Status-Status}\t${Version}\n", "tvgw"],
    ]
    assert (tmp_path / updates.REBOOT_MARKER).read_text() == "{}"


# ---- L4-7: the store goes back with the package ----------------------------------------------------------
JOURNAL = bytes(512)  # a rollback journal SQLite reads as empty, as a writer stopped between writes leaves it
ASIDE = "tvgw.db.from-0.4.0-20261026T150000Z"  # NOW in UTC


def migrated(path: str) -> None:
    """What 0.4.0's first writer does to the store: its schema past what 0.3.2 knows (a new store when
    there was none), marked 0.4.0's; stopped mid-write, it leaves its journal."""
    with contextlib.closing(sqlite3.connect(path)) as new:
        new.execute("CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT)")
        new.execute("INSERT OR REPLACE INTO meta VALUES ('schema', ?)", (str(db.SCHEMA_VERSION + 1),))
        new.execute("INSERT OR REPLACE INTO meta VALUES ('written_by', '0.4.0')")
        new.commit()
    Path(path + "-journal").write_bytes(JOURNAL)


def unreadable(path: str) -> None:
    Path(path).write_bytes(b"x" * 4096)  # no SQLite store at all


def gateway(tmp_path, swap=None, store: bool = True, **kw) -> tuple[Settings, updates.Env]:
    """0.3.2's package and, with `store`, a store it wrote; the new package's install does `swap` to the
    store. verify passes before the install, fails the new package twice and passes the kept one."""
    s = all_mode(tmp_path)
    os.makedirs(s.state_dir)
    if store:
        with contextlib.closing(db.connect(s.db_path)) as conn:
            db.set_meta(conn, "written_by", "0.3.2")
            conn.commit()

    def apt(argv):
        if swap and "--allow-downgrades" not in argv:
            swap(s.db_path)
        return 0, ""

    answers = {"apt-get install -y": apt, **kw.pop("answers", {})}
    return s, package(
        tmp_path / "env",
        verify=kw.pop("verify", judged([], ["ruleset"], ["ruleset"], [])),
        answers=answers,
        **kw,
    )


def written_by(path) -> str:
    """Who wrote the store, as this tvgw's writer reads it: `too new` for one a newer tvgw migrated."""
    try:
        with contextlib.closing(db.connect(str(path))) as conn:
            return db.get_meta(conn, "written_by")
    except db.StoreTooNew:
        return "too new"


def asides(s: Settings) -> list[str]:
    return sorted(p.name for p in Path(s.state_dir).iterdir() if p.name.startswith("tvgw.db.from-"))


def copies(s: Settings) -> list[str]:
    folder = backup.directory(s.state_dir)
    return os.listdir(folder) if os.path.isdir(folder) else []


def test_a_rollback_across_a_schema_bump_puts_the_store_back_and_keeps_the_migrated_one_beside_it(tmp_path):
    """L4-7: the kept package went back and the store did not; 0.3.2 then refused to write a store 0.4.0
    had migrated (db.StoreTooNew), and the record stopped until the owner came."""
    s, env = gateway(tmp_path, migrated)
    os.chmod(s.db_path, 0o600)  # the owner's own mode, which the copy (made 640) takes on
    run = updates.install(s, env, "night")
    assert written_by(s.db_path) == "0.3.2" and os.stat(s.db_path).st_mode & 0o777 == 0o600
    # 0.4.0's store, whole, with its journal, which SQLite would have played into the copy
    assert asides(s) == [ASIDE, f"{ASIDE}-journal"] and not os.path.exists(s.db_path + "-journal")
    assert written_by(Path(s.state_dir) / ASIDE) == "too new" and copies(s) == []  # the copy is the store
    assert (run["tvgw"]["outcome"], run["tvgw"]["why"]) == (
        "rolled_back",
        f"verify failed: ruleset; 0.3.2 was put back with the store from before (0.4.0's is kept as {ASIDE})",
    )
    timers, services = ([f"{unit}.{kind}" for unit in updates.STORE_WRITERS] for kind in ("timer", "service"))
    writers = [c for c in env.calls if c[0] == "systemctl"]
    assert writers == [["systemctl", "stop", *timers, *services], ["systemctl", "start", *timers]]
    assert env.calls.index(writers[0]) > env.calls.index(apt_installs(env)[1])  # once 0.3.2 is back


def test_a_store_the_new_tvgw_made_where_there_was_none_is_set_aside_for_the_writers_to_start_anew(tmp_path):
    s, env = gateway(tmp_path, migrated, store=False)
    run = updates.install(s, env, "night")
    assert run["tvgw"]["outcome"] == "rolled_back" and asides(s) == [ASIDE, f"{ASIDE}-journal"]
    assert not os.path.exists(s.db_path) and copies(s) == []


def test_a_rollback_with_no_schema_change_does_not_touch_the_store(tmp_path):
    s, env = gateway(tmp_path, verify=judged([], ["ruleset"], ["ruleset"], ["services"]))
    before = (os.stat(s.db_path).st_ino, Path(s.db_path).read_bytes())
    run = updates.install(s, env, "night")
    assert (
        run["tvgw"]["why"] == "verify failed: ruleset; 0.3.2 was put back; after it, verify fails: services"
    )
    assert (os.stat(s.db_path).st_ino, Path(s.db_path).read_bytes()) == before
    assert not [c for c in env.calls if c[0] == "systemctl"] and asides(s) == copies(s) == []  # the copy goes


@pytest.mark.parametrize(
    "stop, start, store, said",
    [
        (1, 0, "too new", "; the store 0.4.0 had changed stays, since its writers did not stop (status 1)"),
        (0, 5, "0.3.2", f" with the store from before (0.4.0's is kept as {ASIDE});"
                        " the store's writers did not start again (status 5)"),
    ],
)  # fmt: skip
def test_writers_that_do_not_stop_or_do_not_start_again_make_a_failed_step_never_a_silent_one(
    tmp_path, stop, start, store, said
):
    statuses = {"systemctl": lambda argv: (stop if argv[1] == "stop" else start, "")}
    s, env = gateway(tmp_path, migrated, answers=statuses)
    run = updates.install(s, env, "night")
    assert (run["tvgw"]["outcome"], run["tvgw"]["why"]) == (
        "failed",
        f"verify failed: ruleset; 0.3.2 was put back{said}",
    )
    assert [c[1] for c in env.calls if c[0] == "systemctl"] == ["stop", "start"]  # started again either way
    assert written_by(s.db_path) == store and bool(asides(s)) == (store == "0.3.2")


@pytest.mark.parametrize("fails", ["chown", "journal"])
def test_a_copy_that_cannot_take_the_stores_place_leaves_the_migrated_store_where_it_was(
    tmp_path, monkeypatch, fails
):
    """Review S2: the store's rename came before the try, so a journal that could not follow it left no
    store at the store's path, and the writers started again would have made an empty one."""
    s, env = gateway(tmp_path, migrated)
    rename = os.rename

    def refused(*args):
        if fails == "chown" or str(args[0]).endswith("-journal"):
            raise PermissionError(1, "Operation not permitted")
        return rename(*args)

    monkeypatch.setattr(updates.os, "chown" if fails == "chown" else "rename", refused)
    run = updates.install(s, env, "night")
    assert run["tvgw"]["outcome"] == "failed" and "could not take its place" in run["tvgw"]["why"]
    assert not asides(s) and Path(s.db_path + "-journal").read_bytes() == JOURNAL  # back with it
    assert written_by(s.db_path) == "too new"  # never missing: no writer starts an empty store in its place
    assert copies(s) == ["pre-update-0.3.2.db"]  # the way back stays


@pytest.mark.parametrize(
    "swap, apt, why",
    [
        (migrated, (100, ""), "apt stopped with status 100; putting 0.3.2 back also failed"),
        (unreadable, None, "verify failed: ruleset; 0.3.2 was put back; the store could not be read to tell"),
    ],
)
def test_a_package_or_a_store_that_does_not_go_back_leaves_the_stores_copy_for_the_owner(
    tmp_path, swap, apt, why
):
    s, env = gateway(tmp_path, swap, answers={"apt-get install -y": lambda argv: apt} if apt else {})
    run = updates.install(s, env, "night")
    assert run["tvgw"]["outcome"] == "failed" and run["tvgw"]["why"].startswith(why)
    assert copies(s) == ["pre-update-0.3.2.db"]


def no_room(s, monkeypatch) -> dict:
    return {"statvfs": lambda path: space(backup.HEADROOM)}


def copy_fails_its_check(s, monkeypatch) -> dict:
    monkeypatch.setattr(backup, "_quick_check", lambda path: ["*** in database main ***"])
    return {}


def store_unreadable(s, monkeypatch) -> dict:
    unreadable(s.db_path)
    return {}


def backup_is_a_file(s, monkeypatch) -> dict:
    Path(backup.directory(s.state_dir)).write_bytes(b"")
    return {}


@pytest.mark.parametrize(
    "fault, why",
    [
        (no_room, "512 MiB free; a copy needs the store's size plus 512 MiB"),
        (copy_fails_its_check, "quick_check on the copy: *** in database main ***"),
        (store_unreadable, "file is not a database"),
        (backup_is_a_file, "File exists"),
    ],
)
def test_a_store_that_cannot_be_copied_installs_no_tvgw_and_the_system_still_is(
    tmp_path, monkeypatch, fault, why
):
    s = all_mode(tmp_path)
    os.makedirs(s.state_dir)
    db.connect(s.db_path).close()
    env = package(tmp_path / "env", files={updates.UNATTENDED: ""}, **fault(s, monkeypatch))
    run = updates.install(s, env, "night")
    assert (run["tvgw"]["outcome"], apt_installs(env)) == ("skipped", [])
    assert (
        run["tvgw"]["why"].startswith("not installed: the store could not be copied first (")
        and why in run["tvgw"]["why"]
    )
    assert [updates.UNATTENDED, "-v"] in env.calls


def test_a_successful_update_removes_the_copy_and_every_store_an_earlier_attempt_left(tmp_path):
    """Review S1: a copy an earlier attempt left, when its way back failed, is named for the version that
    ran then, and no later success removed it."""
    s, env = gateway(tmp_path, migrated, verify=judged([], []))
    os.makedirs(backup.directory(s.state_dir))
    earlier = ("tvgw.db.from-0.3.9-20261020T090000Z", "tvgw.db.from-0.3.9-20261020T090000Z-journal")
    for name in (*earlier, "backup/pre-update-0.3.1.db"):
        (Path(s.state_dir) / name).write_bytes(b"an earlier attempt's")
    run = updates.install(s, env, "night")
    assert run["tvgw"]["outcome"] == "installed" and asides(s) == copies(s) == []


def test_the_stores_copy_needs_its_size_and_the_nightly_margin_free_and_leaves_the_daily_copies(tmp_path):
    store, folder = tmp_path / "tvgw.db", tmp_path / "backup"
    db.connect(str(store)).close()
    folder.mkdir()
    daily, dest = folder / "tvgw-20261025T084000Z.db", folder / "pre-update-0.3.2.db"
    daily.write_bytes(b"a daily copy")
    (folder / f".{dest.name}.tmp").write_bytes(b"a copy cut short")  # VACUUM INTO will not write over it
    need = store.stat().st_size + backup.HEADROOM
    with pytest.raises(backup.NoSpace):
        backup.copy_to(str(store), str(dest), lambda path: space(need - 4096))
    assert backup.copy_to(str(store), str(dest), lambda path: space(need)) == dest.stat().st_size
    assert sorted(os.listdir(folder)) == [dest.name, daily.name] and dest.stat().st_mode & 0o777 == 0o640
    with contextlib.closing(sqlite3.connect(dest)) as conn:
        assert db.stored_version(conn) == str(db.SCHEMA_VERSION)


def test_a_copy_that_fails_its_check_is_refused_and_leaves_nothing(tmp_path, monkeypatch):
    store = tmp_path / "tvgw.db"
    db.connect(str(store)).close()
    monkeypatch.setattr(backup, "_quick_check", lambda path: ["*** in database main ***"])
    with pytest.raises(backup.CheckFailed):
        backup.copy_to(
            str(store), str(tmp_path / "backup" / "pre-update-0.3.2.db"), lambda path: space(1 << 40)
        )
    assert os.listdir(tmp_path / "backup") == []


def test_tvgw_forget_deletes_the_store_set_aside_and_the_copy_from_before_an_update(request):
    """Review S1: each holds the whole record, outside the daily copies' rotation, so forget takes both."""
    s = request.getfixturevalue("gateway")  # conftest's tree, every path forget reads in it
    db.connect(s.db_path).close()
    for leftover in (ASIDE, f"{ASIDE}-journal"):
        shutil.copy(s.db_path, Path(s.state_dir) / leftover)
    copy = os.path.join(backup.directory(s.state_dir), "pre-update-0.3.2.db")
    backup.copy_to(s.db_path, copy, lambda path: space(1 << 40))
    forget.run(s, live=lambda folder: set(), lock=False)
    assert asides(s) == [] and not os.path.exists(copy) and len(copies(s)) == 1  # one fresh daily copy


def test_the_stores_writers_are_the_jobs_the_installer_starts_and_the_restore_procedure_stops():
    def words(path: str, start: str) -> list[str]:
        text = (ROOT / path).read_text(encoding="utf-8")
        return next(line for line in text.splitlines() if line.startswith(start)).split()

    enabled = words("deploy/install.sh", "systemctl enable --now tvgw-flowlog")
    stopped = words("docs/use/maintenance.md", "sudo systemctl stop tvgw-analyze.timer")[3:]
    timers = [f"{unit}.timer" for unit in updates.STORE_WRITERS]
    assert set(timers) <= set(enabled) and sorted(timers) == sorted(stopped)


# ---- what waits is said truthfully (the evaluation's defect 6) ---------------------------------------------
SUMMARY = "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"  # apt's last line: a reading
DEBIAN_SECURITY = "Inst libssl3t64 [3.5.1-1] (3.5.1-1+deb13u1 Debian-Security:13/stable-security [arm64])\n"
MAKERS_KERNEL = f"Inst linux-image-{KERNEL} [1] (1:6.12.62-1+rpt1 Raspberry Pi Foundation:stable [arm64])\n"
MAKERS_BROWSER = "Inst chromium [140.0-1] (141.0-1~deb13u1 Raspberry Pi Foundation:stable [arm64])\n"


@pytest.mark.parametrize(
    "lines, security",
    [
        ((DEBIAN_SECURITY, MAKERS_KERNEL, MAKERS_BROWSER), ["libssl3t64", f"linux-image-{KERNEL}"]),
        ((MAKERS_BROWSER,), []),
    ],
)
def test_of_the_makers_archive_only_a_kernel_or_its_firmware_counts_as_security(lines, security):
    """Defect 6: every package of Raspberry Pi's archive counted as security, so a browser, a media player
    and the desktop waiting beside a kernel and the Wi-Fi firmware were all called security updates."""
    every, sec = updates.parse_apt_sim("".join(lines) + SUMMARY)
    assert (len(every), sec) == (len(lines), security)


@pytest.mark.parametrize("name", ["linux-image-rpi-2712", "firmware-brcm80211", "raspi-firmware",
                                  "rpi-eeprom", "bluez-firmware"])  # fmt: skip
def test_each_kernel_or_firmware_of_the_maker_is_security_and_from_another_archive_is_not(name):
    sim = "".join(
        f"Inst {name} [1] (2 {r} [arm64])\n" for r in ("Raspberry Pi Foundation:stable", "Debian:13.2/stable")
    )
    assert updates.parse_apt_sim(sim + SUMMARY) == ([name, name], [name])


def reading(prev: dict | None, t: float, *lines: str) -> dict:
    return updates.read_system(lambda argv: "".join(lines) + SUMMARY, t, prev, {}.get, lambda pattern: [])


def test_since_is_the_day_the_oldest_security_update_still_waiting_was_first_seen():
    """Defect 6: `since` was the day the first security update was seen, kept while any waited, so updates
    that came two weeks later read as waiting since that first day."""
    libc6 = DEBIAN_SECURITY.replace("libssl3t64", "libc6")
    first = reading(None, NOW, DEBIAN_SECURITY)
    tenth = reading(first, NOW + 9 * DAY, DEBIAN_SECURITY, libc6, MAKERS_BROWSER)  # the browser is undated
    eleventh = reading(tenth, NOW + 10 * DAY, libc6)  # libssl3t64 was installed
    none = reading(eleventh, NOW + 11 * DAY)
    assert [r["since"] for r in (first, tenth, eleventh, none)] == [NOW, NOW, NOW + 9 * DAY, None]
    assert tenth["seen"] == {"libssl3t64": NOW, "libc6": NOW + 9 * DAY} and none["seen"] == {}


@pytest.mark.parametrize("since", [NOW - 9 * DAY, None])
def test_a_reading_from_before_the_map_dates_what_waits_by_its_own_since(since):
    old = {"t": NOW - DAY, "waiting": 1, "security": int(since is not None), "lists_t": None, "since": since}
    now = reading(old, NOW, DEBIAN_SECURITY, MAKERS_KERNEL)
    later = reading(now, NOW + DAY, MAKERS_KERNEL, DEBIAN_SECURITY.replace("libssl3t64", "libc6"))
    then = since or NOW  # what the old reading cannot date keeps its day; with none, this reading's
    assert (now["since"], later["seen"]) == (then, {f"linux-image-{KERNEL}": then, "libc6": NOW + DAY})


@pytest.mark.parametrize(
    "since, said, words",
    [
        (
            NOW - 15 * DAY,
            lambda r: plain.plain_brief(
                day_with({"security": 2, "security_since": r["since"]}, "2026-10-25")
            )[4],
            "the gateway's system has security updates waiting, the oldest since Sunday 11 October.",
        ),
        (
            NOW - 15 * DAY,
            lambda r: updates.report(S, NOW, None, r, [], None, "0.5.0", None, None).lines[2],
            "System: 3 updates waiting, 2 of them for security, the oldest since Sunday 11 October;",
        ),
        (
            NOW - 15 * DAY,
            lambda r: level(reading=r)[1],
            "2 security updates waiting, the oldest for 15.0 days",
        ),
        (
            NOW - 9 * DAY,
            lambda r: level(reading=r)[1],
            "2 security updates waiting, the oldest since Saturday 17 October;",
        ),
        (
            None,
            lambda r: level(reading=r)[1],
            "2 security updates waiting; package lists",
        ),  # a reading undated
    ],
)
def test_the_brief_tvgw_updates_and_verify_say_since_when_the_oldest_has_waited(since, said, words):
    """Defect 6: each said the security updates were waiting since a day that only the oldest had."""
    assert words in said({"t": NOW, "waiting": 3, "security": 2, "lists_t": NOW - 180, "since": since})


# ---- needrestart leaves the night's run alone -----------------------------------------------------------
NEEDRESTART_LINES = [
    "$nrconf{override_rc}{qr(^tvgw-update\\.service$)} = 0;",
    "$nrconf{override_rc}{qr(^tvgw-update-boot\\.service$)} = 0;",
]


@pytest.mark.parametrize(
    "mode, there, written",
    [("security", True, True), ("all", True, True), ("security", False, False), ("off", True, False)],
)
def test_the_installer_tells_needrestart_to_leave_tvgws_update_units_alone_where_it_is_installed(
    mode, there, written
):
    """needrestart runs as dpkg's hook inside the night's run and, with NEEDRESTART_MODE=a, restarts every
    unit that holds a replaced library: after an update of the C library, OpenSSL or Python, that was
    tvgw-update.service itself, killed between two dpkg runs with its record and its restart unwritten."""
    files = {updates.NEEDRESTART_CONF: "an earlier install's"} if mode == "off" else {}
    lines = updates.configure(
        replace(S, update_install=mode),
        files.__setitem__,
        lambda path: files.pop(path, None),
        lambda path: there and path == updates.NEEDRESTART_DIR,
    )
    assert files.get(updates.NEEDRESTART_CONF) == (updates.NEEDRESTART_TEXT if written else None)
    assert any(updates.NEEDRESTART_CONF in line for line in lines) == written


def test_needrestarts_file_only_keeps_it_from_restarting_tvgws_two_update_units():
    lines = [ln for ln in updates.NEEDRESTART_TEXT.splitlines() if not ln.startswith("#")]
    assert lines == NEEDRESTART_LINES and updates.NONINTERACTIVE["NEEDRESTART_MODE"] == "a"
    assert updates.NEEDRESTART_CONF == "/etc/needrestart/conf.d/50-tvgw.conf"  # where needrestart reads it
    units = ("tvgw-update.service", "tvgw-update-boot.service", "tvgw-analyze.service", "AdGuardHome.service")
    patterns = [line.split("qr(")[1].split(")}")[0] for line in lines]  # Perl's regex, read as Python's
    assert [[u for u in units if re.search(p, u)] for p in patterns] == [[u] for u in units[:2]]


@pytest.mark.parametrize(
    "mode, there, text, said",
    [
        ("security", True, "\n".join(NEEDRESTART_LINES), None),
        ("security", False, "", None),  # no needrestart: nothing to keep away
        ("all", True, "", "is missing"),
        ("security", True, NEEDRESTART_LINES[0], "is not tvgw's"),
        ("off", True, "", None),
    ],
)
def test_with_installs_on_verify_warns_when_needrestart_could_restart_the_nights_run(mode, there, text, said):
    times = {updates.LISTS: NOW, updates.UNATTENDED: NOW, **({updates.NEEDRESTART_DIR: NOW} if there else {})}
    dump = good_dump(mode) if mode != "off" else ""
    check, _ = verify.updates_check(
        replace(S, update_install=mode),
        lambda argv: dump if argv == ["apt-config", "dump"] else SUMMARY,
        times.get,
        {},
        NOW,
        {updates.NEEDRESTART_CONF: text}.get,
    )
    words = (
        f"needrestart could restart the night's update run as it installs: {updates.NEEDRESTART_CONF} {said}"
    )
    assert (check.warn, check.detail) == (True, words) if said else not check.warn


def test_a_whole_verify_run_reads_needrestarts_file_through_its_own_reader(lg):
    seams = test_verify.gateway(
        overrides={("apt-config", "dump"): good_dump("security")},
        files={updates.NEEDRESTART_CONF: NEEDRESTART_LINES[0]},
        mtimes={updates.NEEDRESTART_DIR: NOW, updates.UNATTENDED: NOW},
    )
    s = replace(test_verify.S, update_install="security")
    checks = verify.check(s, lg, **seams, resolve=test_verify.resolver()).checks
    (c,) = [c for c in checks if c.name == "updates"]
    assert c.warn and c.detail.endswith(f"{updates.NEEDRESTART_CONF} is not tvgw's")
