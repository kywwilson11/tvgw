"""(ports) The night run that puts a port wall on auto up (design decision 160), the apply that opens one
again (design decision 161), and the home-side wall's own night (design decision 162).

`tvgw-walls.timer` starts `tvgw ports --decide` once a night inside DEPLOY_WINDOW. With no wall on auto it
does nothing. Otherwise it takes the install lock, reads both walls as `tvgw ports` does, and writes what
`ports.decide` makes of the readings to `walls.decided`. A wall that is ready goes up only while the TV is
quiet, as an update asks (quiet.decide); a night that is not quiet leaves it for the next.

One wall goes up at a time, so a test that fails after the apply names one change: the file is written with
the wall in it, tvgw-apply builds it (with APPLY_CONFIRM=revert it tests the TV's path before and after, and
undoes itself when the test fails), and the record of that apply must show the wall in force. Anything else
puts the file back without the wall, and applies once more, since tvgw-apply holds an undone apply back until
what it is made of changes, and `tvgw verify` would go on asking a person to look at it. After
ports.UNDONE_NIGHTS such nights it stops trying.

(design decision 161) Nothing goes up that could not come down again: not on a TV whose state the gateway does
not read, nor where an apply is not tested and undone, nor on a night when the gateway's test had not passed
before the apply, which is known from what tvgw-apply keeps to go back to (probe.sh: only after a pass).

A wall comes down by the watch's word (watch.py) or a person's (`tvgw ports --open`): the file says so first,
and the apply follows at once, whatever the TV is doing, without the install lock and with a hold of an
earlier undone apply set aside. The watch's unit cannot load firewall rules, so it leaves ports.REQUEST, which
`tvgw-walls.path` watches: this unit's run then does that and nothing else. A run that finds a wall still
standing that the file says is open, because that apply failed, opens it too.

With HOME_WALL=auto the same night, under the same lock, then goes on to the home-side wall (homeauto.night),
which no apply builds and which changes nothing of the TV's, so it does not wait for a quiet TV.

Every way this module touches the gateway is a field of Env, so the tests run nothing.
"""

from __future__ import annotations

import contextlib
import os
import sqlite3
import subprocess
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from tvgw import (
    config,
    db,
    doctor,
    homeauto,
    homewall,
    ledger,
    ports,
    probe,
    setup,
    since,
    updates,
    verify,
)
from tvgw.config import Settings
from tvgw.profile import Profile

APPLY_LIMIT = (
    300  # seconds an apply may take: its own waits, for the probe and for its lock, are under two minutes
)
UNDONE = 3  # tvgw-apply's exit status for an apply it undid
# seconds: tvgw-apply tests before it applies only when a test passed this lately (revert.sh)
PASSED_LATELY = 900
KEPT = "/var/lib/tvgw/last-good/attempt"  # what tvgw-apply writes once its test before the apply passed
CLOSED = {
    "strict": "the gateway closed the ports the TV never used",
    "clock": "the gateway closed the clock port, which the TV never used",
    ports.HOME: "the gateway closed itself to your home network, but for what was used from it",
}
GAVE_UP = {
    "strict": "the gateway tried three nights to close ports the TV never used, and its own test failed each"
    " time: it leaves them open",
    "clock": "the gateway tried three nights to close the clock port, which the TV never used, and its own"
    " test failed each time: it leaves it open",
}
BY = {ports.TAKEN_DOWN: "watch", ports.BY_HAND: "owner"}  # who opened a wall, for the change ledger


@dataclass
class Env:
    """What the night run needs of the gateway; live_env() is the real one."""

    # both walls, decide()'s clock_held, and whether the gateway reads which app is in front on the TV
    read: Callable[[float], tuple[list[ports.Readiness], bool, bool]]
    applied: Callable[[], dict[str, str]]  # settings.applied, as it is now
    quiet: Callable[[], bool]
    lock: Callable[[], contextlib.AbstractContextManager]  # the installer's; raises when it is held
    apply: Callable[[], int | None]  # tvgw-apply's exit status, None for one that never ended
    reopen: Callable[[], int | None]  # the same at once, and though an undone apply is held back
    passed: Callable[[], bool]  # the gateway's own test passed lately, so that an apply asks it again first
    tested: Callable[[float], bool]  # an apply since then did, and the test passed
    requested: Callable[[], list[str]]  # the walls ports.REQUEST names, which is gone then; [] without one
    spool: Callable[[list[str]], None]  # a line for the change ledger
    log: Callable[[list[since.Event]], None]  # lines for `tvgw status`
    # homeauto.night: its exit code, and whether the home-side wall went up
    home: Callable[[], tuple[int, bool]] = lambda: (0, False)
    say: Callable[[str], None] = print
    clock: Callable[[], float] = time.time


def run(s: Settings, env: Env) -> int:
    """tvgw-walls.service's run: what the watch asked for when it asked, else the night's decision, and then
    what it asked meanwhile, since the path unit does not see a request made while this runs."""
    asked = env.requested()
    code = 0 if asked else night(s, env)
    while asked or (asked := env.requested()):
        code = max(code, _open(s, env, asked))
        asked = []
    return code


def night(s: Settings, env: Env) -> int:
    """One night. 1 only when something failed, which `tvgw verify`'s `jobs` then says; a wall left open by
    the TV in use, by a held lock or by its own test is no failure."""
    if not ports.on_auto(s):
        # a wall set back to auto later starts from no decision, and counts again (design decision 161)
        found = ports.read_decided(s.state_dir)
        if kept := _home_line(s, found):
            if kept != found:
                ports.write_decided(s.state_dir, kept)
        else:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(os.path.join(s.state_dir, ports.DECIDED))
        env.say("tvgw ports: no port wall is on auto, so there is nothing to decide")
        if s.home_wall != homewall.AUTO:
            return 0
    with contextlib.ExitStack() as held:
        try:
            held.enter_context(env.lock())
        except (setup.SetupError, OSError) as e:
            env.say(f"tvgw ports: {e}; nothing was changed tonight")
            return 0
        code = _decide(s, env) if ports.on_auto(s) else 0
        return max(code, _home(env)) if s.home_wall == homewall.AUTO else code


def _home_line(s: Settings, found: dict[str, ports.Decided]) -> dict[str, ports.Decided]:
    """The home-side wall's line of the file, which the port walls' night leaves as it is, while that wall is
    on auto."""
    return {w: d for w, d in found.items() if w == ports.HOME and s.home_wall == homewall.AUTO}


def _home(env: Env) -> int:
    """The home-side wall's night, and its line in the change ledger and in `tvgw status` when it went up."""
    code, up = env.home()
    if up:
        said = CLOSED[ports.HOME]
        _note(
            env, said, ["ports", "up", ports.HOME], [since.Event(env.clock(), since.WALL, ports.HOME, said)]
        )
    return code


def _decide(s: Settings, env: Env) -> int:
    """Under the lock: the file as the readings decide it, then each wall that is to go up."""
    now = env.clock()
    try:
        readings, clock_held, watched = env.read(now)
    except sqlite3.Error as e:
        env.say(f"tvgw ports: the record could not be read ({e}); nothing was changed")
        return 1
    found = ports.read_decided(s.state_dir)
    was = {wall: d for wall, d in found.items() if d.why != ports.UNTESTED or d.nights}
    auto = [r for r in readings if r.wall in ports.on_auto(s)]
    decided = ports.decide(auto, was, now, clock_held, watched)
    rising = [r.wall for r in auto if _up(r.wall, decided) and r.in_force != ports.UP[r.wall]]
    # until a wall is up the file says of it what it said before, unless that was "up" too, and not so
    standing = {wall: d for wall, d in decided.items() if wall not in rising}
    standing |= {wall: was[wall] for wall in rising if wall in was and not _up(wall, was)}
    standing |= _home_line(s, found)
    if standing != found:
        ports.write_decided(s.state_dir, standing)
    # a wall the file says is open and the firewall still builds: the apply that was to open it failed
    stuck = [r.wall for r in auto if r.wall in standing and not _up(r.wall, standing) and _stands(r)]
    code = _open(s, env, stuck) if stuck else 0
    if not rising:
        return code
    if not ports.can_test(s):
        env.say("tvgw ports: a change to the firewall cannot be tested and undone here; nothing was closed")
        return code
    if not env.quiet():
        env.say(f"tvgw ports: {updates.NOT_QUIET}; nothing was closed tonight")
        return code
    failed = [wall for wall in rising if not _put_up(s, env, wall, decided[wall])]
    return 1 if failed else code


def _up(wall: str, decided: dict[str, ports.Decided]) -> bool:
    return wall in decided and decided[wall].value == ports.UP[wall]


def _stands(r: ports.Readiness) -> bool:
    return r.in_force == ports.UP[r.wall]


def _put_up(s: Settings, env: Env, wall: str, d: ports.Decided) -> bool:
    """One wall put up, and into the file; or the file and the firewall as they were, with what the night
    showed. False only when an apply failed: one the gateway undid did what it should."""
    before = ports.read_decided(s.state_dir).get(wall)
    nights = before.nights if before else 0
    untested = ports.Decided(ports.DOWN[wall], d.since, ports.UNTESTED, nights)
    if not env.passed():
        ports.put_decided(s.state_dir, wall, untested)
        env.say("tvgw ports: the gateway's own test did not pass lately; nothing was closed tonight")
        return True
    code, up, tested, began = None, False, False, env.clock()
    try:
        ports.put_decided(s.state_dir, wall, d)
        code = env.apply()
        tested = env.tested(began)
        up = code == 0 and tested and ports.in_force_of(s, env.applied())[wall] == ports.UP[wall]
    finally:
        if not up:
            ports.put_decided(s.state_dir, wall, before)
    if up:
        _note(
            env,
            CLOSED[wall],
            ["ports", "up", wall],
            [since.Event(env.clock(), since.WALL, wall, CLOSED[wall])],
        )
        return True
    why = "the apply failed"
    if code == UNDONE:
        why, nights = "the gateway's own test failed after it", nights + 1
        gave_up = nights >= ports.UNDONE_NIGHTS
        left = ports.Decided(ports.DOWN[wall], d.since, ports.UNDONE, nights)
        if gave_up:
            left = ports.Decided(ports.DOWN[wall], d.since, ports.TEST_FAILED)
            _note(env, GAVE_UP[wall], None, [since.Event(env.clock(), since.WALL, wall, GAVE_UP[wall])])
        ports.put_decided(s.state_dir, wall, left)
    elif code == 0 and not tested:
        why = "the gateway's own test did not pass before it"
        ports.put_decided(s.state_dir, wall, untested)
    elif code == 0:
        why = "the apply left it open"
    again = env.apply()
    env.say(
        f"tvgw ports: {ports.NAMES[wall][0]} could not be closed: {why}. The firewall is as it was before"
    )
    return code in (0, UNDONE) and again == 0


def _open(s: Settings, env: Env, walls: Iterable[str]) -> int:
    """The firewall built without the walls the file says are open. 1 when one still stands."""
    mine = ports.on_auto(s).intersection(walls)
    wanted = {
        w: d for w, d in ports.read_decided(s.state_dir).items() if w in mine and d.value != ports.UP[w]
    }
    if any(ports.in_force_of(s, env.applied())[w] == ports.UP[w] for w in wanted):
        env.reopen()  # its status says less than what is in force after it
    built = ports.in_force_of(s, env.applied())
    for wall, d in wanted.items():
        if built[wall] == ports.UP[wall]:
            env.say(
                f"tvgw ports: {ports.NAMES[wall][0]} could not be opened again; the next night tries again"
            )
        else:
            spool = ["ports", "down", wall, BY[d.why]] if d.why in BY else None
            _note(env, f"{ports.NAMES[wall][0]} {'are' if wall == 'strict' else 'is'} open again", spool, [])
    return int(any(built[wall] == ports.UP[wall] for wall in wanted))


def open_by_hand(s: Settings, env: Env) -> int:
    """(design decision 161) `tvgw ports --open`: each wall the gateway put up by itself, opened now and left
    open for ports.HELD_OFF_DAYS. One the settings file asks for is the owner's to change there."""
    built = ports.in_force_of(s, env.applied())
    mine = {w for w in ports.on_auto(s) if built[w] == ports.UP[w]} | set(ports.closed_by_itself(s))
    if not mine:
        env.say("tvgw ports: the gateway has closed no port by itself, so there is nothing to open")
    for wall in sorted(mine):
        ports.put_decided(s.state_dir, wall, ports.taken_down(wall, env.clock(), ports.BY_HAND))
    return _open(s, env, mine)


def _note(env: Env, said: str, spooled: list[str] | None, logged: list[since.Event]) -> None:
    """What happened to a wall, said, and as its lines in the change ledger and in `tvgw status`'s log. One
    that cannot be written is said: the wall is as it is all the same."""
    env.say(f"tvgw ports: {said}")
    try:
        if spooled:
            env.spool(spooled)
    except OSError as e:
        env.say(f"tvgw ports: the change could not be noted: {e}")
    try:
        if logged:
            env.log(logged)
    except OSError as e:
        env.say(f"tvgw ports: the change could not be noted: {e}")


def live_env(s: Settings, profile: Profile) -> Env:
    def applied() -> dict[str, str]:
        try:
            return config.parse_conf(verify.read_file(verify.SETTINGS_APPLIED))
        except ValueError:
            return {}

    def read(now: float) -> tuple[list[ports.Readiness], bool, bool]:
        with contextlib.closing(db.connect(s.db_path, readonly=True)) as conn:
            readings = ports.report(conn, now, profile, s, applied())
            return readings, ports.ntp_seen_kept(conn, now) > 0, ports.watched(conn, now)

    def apply(*more: str) -> int | None:
        try:  # its own lines go to the journal
            return subprocess.run([doctor.TVGW_APPLY, *more], timeout=APPLY_LIMIT).returncode
        except (OSError, subprocess.TimeoutExpired):
            return None

    def rested() -> int | None:
        # the test keeps this far from the one before it, and tvgw-apply does not wait that long for the one
        # it makes first: two walls in one night, or a 10-minute check just over, would leave the apply
        # untested
        time.sleep(probe.spacing())
        return apply()

    def passed() -> bool:
        at, verdict = [*verify.read_file(probe.LAST).split(), "", ""][:2]
        return verdict == probe.PASS and at.isdigit() and time.time() - int(at) <= PASSED_LATELY

    def tested(since: float) -> bool:
        kept = verify.file_mtime(KEPT)
        return kept is not None and kept >= since

    def requested() -> list[str]:
        path = verify.beside(ports.REQUEST)
        walls = verify.read_file(path).split()
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
        return walls

    def home() -> tuple[int, bool]:
        def days_up(begin: float) -> int:
            with contextlib.closing(db.connect(s.db_path, readonly=True)) as conn:
                return homeauto.days_up(conn, begin)

        wall = homewall.Home(spool=ledger.spool_path(s))
        return homeauto.night(s, wall, updates.window_open(s, time.time()), days_up)

    return Env(
        read=read,
        applied=applied,
        quiet=lambda: updates._quiet(s),
        lock=lambda: setup.install_lock(wait=0),
        apply=rested,
        reopen=lambda: apply("--retry"),
        passed=passed,
        tested=tested,
        requested=requested,
        spool=lambda fields: ledger.append_spool(ledger.spool_path(s), fields),
        log=since.add,
        home=home,
    )
