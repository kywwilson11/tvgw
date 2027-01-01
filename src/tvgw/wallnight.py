"""(ports) The night run that puts a port wall on auto up (design decision 160).

`tvgw-walls.timer` starts `tvgw ports --decide` once a night inside DEPLOY_WINDOW. With no wall on auto it
does nothing. Otherwise it takes the install lock, reads both walls as `tvgw ports` does, and writes what
`ports.decide` makes of the readings to `walls.decided`. A wall that is ready goes up only while the TV is
quiet, as an update asks (quiet.decide); a night that is not quiet leaves it for the next.

One wall goes up at a time, so a test that fails after the apply names one change: the file is written with
the wall in it, tvgw-apply builds it (with APPLY_CONFIRM=revert it tests the TV's path before and after, and
undoes itself when the test fails), and the record of that apply must show the wall in force. Anything else
puts the file back without the wall, and applies once more, since tvgw-apply holds an undone apply back until
what it is made of changes, and `tvgw verify` would go on asking a person to look at it.

Every way this module touches the gateway is a field of Env, so the tests run nothing.
"""

from __future__ import annotations

import contextlib
import sqlite3
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass

from tvgw import config, db, doctor, ledger, ports, setup, since, updates, verify
from tvgw.config import Settings
from tvgw.profile import Profile

APPLY_LIMIT = (
    300  # seconds an apply may take: its own waits, for the probe and for its lock, are under two minutes
)
UNDONE = 3  # tvgw-apply's exit status for an apply it undid
CLOSED = {
    "strict": "the gateway closed the ports the TV never used",
    "clock": "the gateway closed the clock port, which the TV never used",
}


@dataclass
class Env:
    """What the night run needs of the gateway; live_env() is the real one."""

    read: Callable[[float], tuple[list[ports.Readiness], bool]]  # both walls, and decide()'s clock_held
    applied: Callable[[], dict[str, str]]  # settings.applied, as it is now
    quiet: Callable[[], bool]
    lock: Callable[[], contextlib.AbstractContextManager]  # the installer's; raises when it is held
    apply: Callable[[], int | None]  # tvgw-apply's exit status, None for one that never ended
    spool: Callable[[list[str]], None]  # a line for the change ledger
    log: Callable[[list[since.Event]], None]  # lines for `tvgw status`
    say: Callable[[str], None] = print
    clock: Callable[[], float] = time.time


def night(s: Settings, env: Env) -> int:
    """One night. 1 only when something failed, which `tvgw verify`'s `jobs` then says; a wall left open by
    the TV in use, by a held lock or by its own test is no failure."""
    if not ports.on_auto(s):
        env.say("tvgw ports: no port wall is on auto, so there is nothing to decide")
        return 0
    with contextlib.ExitStack() as held:
        try:
            held.enter_context(env.lock())
        except (setup.SetupError, OSError) as e:
            env.say(f"tvgw ports: {e}; nothing was changed tonight")
            return 0
        return _decide(s, env)


def _decide(s: Settings, env: Env) -> int:
    """Under the lock: the file as the readings decide it, then each wall that is to go up."""
    now = env.clock()
    try:
        readings, clock_held = env.read(now)
    except sqlite3.Error as e:
        env.say(f"tvgw ports: the record could not be read ({e}); nothing was changed")
        return 1
    was = ports.read_decided(s.state_dir)
    auto = [r for r in readings if r.wall in ports.on_auto(s)]
    decided = ports.decide(auto, was, now, clock_held)
    rising = [r.wall for r in auto if _up(r.wall, decided) and r.in_force != ports.UP[r.wall]]
    # until a wall is up the file says of it what it said before, unless that was "up" too, and not so
    standing = {wall: d for wall, d in decided.items() if wall not in rising}
    standing |= {wall: was[wall] for wall in rising if wall in was and not _up(wall, was)}
    if standing != was:
        ports.write_decided(s.state_dir, standing)
    if not rising:
        return 0
    if not env.quiet():
        env.say(f"tvgw ports: {updates.NOT_QUIET}; nothing was closed tonight")
        return 0
    failed = [wall for wall in rising if not _put_up(s, env, standing, wall, decided[wall])]
    return 1 if failed else 0


def _up(wall: str, decided: dict[str, ports.Decided]) -> bool:
    return wall in decided and decided[wall].value == ports.UP[wall]


def _put_up(s: Settings, env: Env, standing: dict[str, ports.Decided], wall: str, d: ports.Decided) -> bool:
    """One wall put up, and into `standing`; or the file and the firewall as they were. False only when an
    apply failed: one the gateway undid did what it should."""
    code, up = None, False
    try:
        ports.write_decided(s.state_dir, {**standing, wall: d})
        code = env.apply()
        up = code == 0 and ports.in_force_of(s, env.applied())[wall] == ports.UP[wall]
    finally:
        if not up:
            ports.write_decided(s.state_dir, standing)
    if up:
        standing[wall] = d
        env.say(f"tvgw ports: {CLOSED[wall]}")
        _note(env, wall)
        return True
    again = env.apply()
    why = {0: "the apply left it open", UNDONE: "the gateway's own test failed after it"}.get(
        code, "the apply failed"
    )
    env.say(
        f"tvgw ports: {ports.NAMES[wall][0]} could not be closed: {why}. The firewall is as it was before"
    )
    return code in (0, UNDONE) and again == 0


def _note(env: Env, wall: str) -> None:
    """The wall's line in the change ledger and in `tvgw status`'s log. One that cannot be written is said:
    the wall is up all the same."""
    now = env.clock()
    for write in (
        lambda: env.spool(["ports", "up", wall]),
        lambda: env.log([since.Event(now, since.WALL, wall, CLOSED[wall])]),
    ):
        try:
            write()
        except OSError as e:
            env.say(f"tvgw ports: the change could not be noted: {e}")


def live_env(s: Settings, profile: Profile) -> Env:
    def applied() -> dict[str, str]:
        try:
            return config.parse_conf(verify.read_file(verify.SETTINGS_APPLIED))
        except ValueError:
            return {}

    def read(now: float) -> tuple[list[ports.Readiness], bool]:
        with contextlib.closing(db.connect(s.db_path, readonly=True)) as conn:
            return ports.report(conn, now, profile, s, applied()), ports.ntp_seen_kept(conn, now) > 0

    def apply() -> int | None:
        try:  # its own lines go to the journal
            return subprocess.run([doctor.TVGW_APPLY], timeout=APPLY_LIMIT).returncode
        except (OSError, subprocess.TimeoutExpired):
            return None

    return Env(
        read=read,
        applied=applied,
        quiet=lambda: updates._quiet(s),
        lock=lambda: setup.install_lock(wait=0),
        apply=apply,
        spool=lambda fields: ledger.append_spool(ledger.spool_path(s), fields),
        log=since.add,
    )
