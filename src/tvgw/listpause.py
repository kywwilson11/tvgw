"""(pause) `tvgw pause`: the shared tracker lists off for a few minutes, back on their own, then the names
they were stopping (design decision 79).

When an app breaks behind a Pi-hole or an AdGuard Home, its owner switches blocking off for five minutes
to learn whether the filter is the cause at all. `tvgw refused` names the likely cause from the refusals
of the last minutes, but it cannot say whether the app works without the lists. A pause can, and this one
lifts as little as possible: the profile's tracker lists (`Profile.tracking_filters()`: HaGeZi Pro and a
vendor's native list) go off for at most `MAX_MINUTES`; the profile's own blocks, the owner's and the
machine's rules, the must-allow exceptions, the URL filter's rewrites, the withheld record types, the list
of encrypted-DNS servers (`role = "bypass"`), every firewall wall and the TV's isolation stay as they are.

The pause is a row in the store's `meta` (`META_KEY`: start, planned end, minutes, the lists, and once it is
over when and how it ended, and the names its report found). AdGuard changes only through the plan:
`adguardcfg.desired()` reads the row (`paused_urls()`) and renders the lists `enabled: false` while it is in
force and on after its end, so any apply after the end, a reboot's included, takes the pause away. It ends on
its own two independent ways: a transient systemd timer (`systemd-run --on-active`, unit `UNIT`) runs `tvgw
pause --end --timer` at the end, and sets itself again when the clock was set back meanwhile; and the hourly
check (`tvgw pause --fallback`, tvgw-pause-fallback.timer) ends a pause it finds past its end (`fallback()`).
A start that cannot set the timer pauses nothing. Every restart goes through AdGuard's restart guard: with
the upstreams down a start pauses nothing and exits 3, and an end is tried again. Each start and end is an
`owner_pause` line in the change ledger.

At the end it reads AdGuard's query log for the pause's window as `tvgw refused` reads it, asks AdGuard's
check_host, with the lists back, about the names the TV resolved (at most `ASKED`), keeps the ones a
paused list blocks again, and ranks them as `tvgw refused` ranks its refusals (`refused.judge()`), with the
fix for the first: the `tvgw allow` the owner runs himself, never one made for him.
"""

from __future__ import annotations

import contextlib
import dataclasses
import json
import math
import os
import shutil
import signal
import sqlite3
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from tvgw import db
from tvgw.config import Settings
from tvgw.profile import BYPASS, HARMLESS_QTYPES, Profile, rule_target

META_KEY = "pause"  # the row in the store's meta table
DEFAULT_MINUTES = 10
MAX_MINUTES = 60  # a pause is a test, not a way to live without the lists
REACHED = 20  # names of the end's report kept in the row, the likeliest first (`end_report()`)
ASKED = 200  # distinct names the end asks AdGuard about, the likeliest first (`candidates()`)
UNIT = "tvgw-pause-end"  # the transient timer and service systemd-run makes for one pause
# the second name is for a timer set by the first one's own service: systemd takes no unit whose name one
# that runs has
UNITS = (UNIT, f"{UNIT}-again")
TVGW = "/usr/local/bin/tvgw"  # where the units find tvgw when PATH does not
LOCK_WAIT = 30.0  # seconds a start, and the owner's --end, wait for the hourly check or another rules change
# seconds the timer's end waits for the rules lock before it ends the pause without it: protection does not
# wait longer
END_WAIT = 900.0
# seconds the hourly check's end waits: it runs every hour, so a short wait loses little
FALLBACK_WAIT = 120.0
RETRY_EVERY = 300.0  # seconds between the timer's tries while AdGuard holds its restart back
RETRY_FOR = 7200.0  # how long the timer keeps trying; the hourly check tries every hour after that
EARLY_TIMER = 60.0  # a timer that fires longer than this before the end ends nothing: it is set again
# exit statuses: done, refused or failed with nothing changed, AdGuard held its restart back (the
# upstreams are down, cli.DEFERRED_EXIT); (report) could not read the log or ask AdGuard
OK, REFUSED, DEFERRED = 0, 1, 3
NOTHING, NAMED, UNREAD = 0, 1, 2
# how a pause ended: its timer, the owner's --end, or the hourly check (ledger.PAUSE_ENDS)
TIMER, EARLY, FALLBACK = "timer", "early", "fallback"
ENDED_BY = {
    TIMER: "by its timer",
    EARLY: "by sudo tvgw pause --end",
    FALLBACK: "by the hourly check, after its timer did not end it",
}
NOT_THE_CAUSE = (
    "The TV reached nothing the shared lists block during the pause, so they were not the cause:"
    " run sudo tvgw refused right after the app fails."
)


@dataclass(frozen=True)
class Pause:
    """One pause: when it began, when it ends, the lists it switched off as (name, url), and once it is
    over when and how it ended, and the names its report found: reached during the pause, blocked again
    now by a list it paused."""

    start: float
    end: float
    minutes: int
    lists: tuple[tuple[str, str], ...]
    ended: float | None = None
    how: str | None = None
    reached: tuple[str, ...] = ()

    @property
    def urls(self) -> tuple[str, ...]:
        return tuple(url for _, url in self.lists)

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(name for name, _ in self.lists)

    def in_force(self, now: float) -> bool:
        """Planned and not yet over: between its start and its end, and not ended early."""
        return self.ended is None and self.start <= now < self.end

    def overdue(self, now: float) -> bool:
        """Not yet recorded as over and not in force: its lists may still be off. It is past its end, or `now`
        is before its start: the clock was set back, and cannot say when the end comes."""
        return self.ended is None and not self.in_force(now)

    def as_json(self) -> str:
        return json.dumps(
            {
                "start": self.start,
                "end": self.end,
                "minutes": self.minutes,
                "lists": [list(x) for x in self.lists],
                "ended": self.ended,
                "how": self.how,
                **({"reached": list(self.reached)} if self.reached else {}),
            },
            sort_keys=True,
        )

    @classmethod
    def from_json(cls, raw: str | None) -> Pause | None:
        """The row, or None for no row or one this version cannot read whole."""
        try:
            d = json.loads(raw or "null")
            if not isinstance(d, dict):
                return None
            lists = tuple((str(n), str(u)) for n, u in d["lists"])
            ended = None if d.get("ended") is None else float(d["ended"])
            how = d.get("how")
            reached = tuple(str(name) for name in d.get("reached") or ())
            p = cls(float(d["start"]), float(d["end"]), int(d["minutes"]), lists, ended, how, reached)
        except (ValueError, TypeError, KeyError):
            return None
        stamps = [p.start, p.end, *([p.ended] if p.ended is not None else [])]
        if not all(math.isfinite(t) for t in stamps) or p.end < p.start:
            return None
        return p


@dataclass
class Outcome:
    """What a step did: the exit status, the lines it prints, the pause it left, where there is one, and
    the names a report ranked."""

    code: int
    lines: list[str] = field(default_factory=list)
    pause: Pause | None = None
    names: tuple[str, ...] = ()


# ---- the row -------------------------------------------------------------------------------------------
def read(db_path: str, timeout: float = 10.0) -> Pause | None:
    """The row, from a read-only connection; None with no store, no row or a row it cannot read. Every
    other failure to read (a store it may not open, one locked past `timeout`) raises sqlite3.Error."""
    if not os.path.exists(db_path):
        return None
    conn = db.connect(db_path, readonly=True, timeout=timeout)
    try:
        return Pause.from_json(db.get_meta(conn, META_KEY))
    except sqlite3.OperationalError as e:
        if "no such table" in str(e):  # a store no writer has given its schema yet
            return None
        raise
    finally:
        conn.close()


def _row(conn: sqlite3.Connection) -> Pause | None:
    return Pause.from_json(db.get_meta(conn, META_KEY))


def _put(conn: sqlite3.Connection, p: Pause | None) -> None:
    """The row as `p`, or no row; committed at once, so no write lock is held across an apply."""
    if p is None:
        conn.execute("DELETE FROM meta WHERE key = ?", (META_KEY,))
    else:
        db.set_meta(conn, META_KEY, p.as_json())
    conn.commit()


def _recorded(conn: sqlite3.Connection, p: Pause) -> bool:
    """`_put` for an end, which a store that takes no write must not stop: whether the store took the row.
    Whoever may read the store can hold every write off for as long as it reads (the rollback journal,
    db.py). What a refused write began is rolled back, or its lock would keep every reader out too."""
    try:
        _put(conn, p)
    except sqlite3.Error:
        with contextlib.suppress(sqlite3.Error):
            conn.rollback()
        return False
    return True


def paused_urls(prof: Profile, s: Settings, now: float | None = None) -> tuple[str, ...]:
    """The URLs of the profile's tracker lists a pause in force switches off, for `adguardcfg.desired()`;
    none when no pause is in force. A row that cannot be read is no pause: the lists stay on, the safe
    side, and `tvgw verify` then says a list is not in force."""
    try:
        p = read(s.db_path)
    except sqlite3.Error:
        return ()
    if p is None or not p.in_force(time.time() if now is None else now):
        return ()
    tracking = {url for _, url in prof.tracking_filters()}
    return tuple(u for u in p.urls if u in tracking)


# ---- what a pause lifts --------------------------------------------------------------------------------
def own_blocks(prof: Profile) -> bool:
    """Whether the profile's own rules block any name: on the general profile they do not, so its only
    name blocks are the shared lists, and a pause lifts every one of them."""
    return any(rule_target(r)[0] in ("block", "regex") for r in prof.custom_rules)


def _join(items: list[str] | tuple[str, ...]) -> str:
    items = list(items)
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def describe(prof: Profile, s: Settings, minutes: int, now: float) -> list[str]:
    """What a pause of `minutes` lifts and what it keeps, in plain words, for the question before it."""
    from tvgw.refused import _times, clock

    off = [name for name, _ in prof.tracking_filters()]
    bypass = [name for name, url in prof.adguard_filters if prof.filter_role(url) == BYPASS]
    keep = ["the blocks of this TV's profile"] if own_blocks(prof) else []
    keep += [
        "your own rules, and the ones the gateway added on its own",
        "the names the TV must always reach",
    ]
    if prof.url_filter is not None:
        keep.append("the filter on the TV maker's file service")
    if prof.adguard_strip_qtypes:
        keep.append(f"the {_join(prof.adguard_strip_qtypes)} records the gateway withholds from the TV")
    if bypass:
        keep.append(f"the shared list of encrypted lookup services: {_join(bypass)}")
    walls = ["the TV's own encrypted lookups"]
    walls += ["QUIC"] if s.block_quic == "yes" else []
    walls += ["LG's ad ports"] if s.adtech_port_wall == "yes" and prof.name == "lg-webos" else []
    keep.append(f"every firewall wall: {_join(walls)} stay refused")
    keep.append("the TV's separation from your home network")
    out = [
        f"For {_times(minutes, 'minute')}, the gateway stops using these shared blocklists for the TV:"
        f" {_join(off)}.",
        "These stay in force:",
        *(f"  {line}" for line in keep),
    ]
    if own_blocks(prof):
        out.append("While the lists are off, the TV can reach the trackers that only they block.")
    else:
        out.append(
            "This TV's profile blocks no names of its own, so while the lists are off the TV can reach"
            " every tracker they know, its maker's included."
        )
    out.append(
        f"At {clock(now + minutes * 60, now)} the lists come back on their own, and the gateway then names"
        " what they would have stopped."
    )
    return out


# ---- the timer -----------------------------------------------------------------------------------------
def _systemctl(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["systemctl", *args], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30
    )


def end_argv(conf: str | None = None, db_path: str | None = None) -> list[str]:
    """The command the timer runs: this tvgw, with the settings file and store it was started with."""
    exe = shutil.which("tvgw") or TVGW
    return [
        exe,
        *(["--conf", conf] if conf else []),
        *(["--db", db_path] if db_path else []),
        "pause",
        "--end",
        "--timer",
    ]


def arm(seconds: int, argv: list[str]) -> str | None:
    """A transient timer that runs `argv` once, `seconds` from now: None when systemd took it, else why
    not. A timer left from an earlier pause is stopped and cleared first; the pair is collected once it has
    run, failed or not, and lives in /run, so a reboot forgets it (the next apply and the hourly check end
    the pause then). The first of UNITS that systemd takes is used."""
    disarm()
    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
        _systemctl("reset-failed", *(f"{unit}.{kind}" for unit in UNITS for kind in ("timer", "service")))
    why = ""
    for unit in UNITS:
        cmd = [
            "systemd-run",
            f"--unit={unit}",
            "--description=tvgw: bring back the shared blocklists a pause switched off",
            f"--on-active={int(seconds)}",
            "--timer-property=AccuracySec=1s",
            "--collect",
            "--setenv=PYTHONUTF8=1",
            *argv,
        ]
        try:
            r = subprocess.run(
                cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30
            )
        except (OSError, subprocess.TimeoutExpired) as e:
            return str(e)
        if r.returncode == 0:
            return None
        why = why or (r.stderr or r.stdout).strip()[-300:] or f"exit {r.returncode}"
    return why


def disarm() -> None:
    """Stop the pause's timer; one that is not there is not an error."""
    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
        _systemctl("stop", *(f"{unit}.timer" for unit in UNITS))


def armed() -> bool | None:
    """Whether the pause's timer is waiting: True, False, or None when systemd could not be asked."""
    try:
        r = _systemctl("show", "-P", "ActiveState", *(f"{unit}.timer" for unit in UNITS))
    except (OSError, subprocess.TimeoutExpired):
        return None
    states = r.stdout.split()
    return None if r.returncode != 0 or not states else "active" in states


# ---- the lock and the apply ----------------------------------------------------------------------------
def _locked(
    s: Settings,
    verb: str,
    wait: float,
    sleep: Callable[[float], None],
    body: Callable[[], Outcome],
    proceed: bool,
) -> Outcome:
    """`body` under the rules lock (`localrules.exclusive`), as `tvgw allow` takes it, waiting up to
    `wait` seconds for the hourly check or another rules change. Past the wait a start is refused; an end,
    which puts protection back, goes ahead without the lock and says so (`proceed`)."""
    from tvgw import localrules

    deadline = time.monotonic() + wait
    while True:
        with localrules.exclusive(s.state_dir) as free:
            if free:
                return body()
        if time.monotonic() >= deadline:
            break
        sleep(1.0)
    if not proceed:
        return Outcome(
            REFUSED,
            [
                f"tvgw pause{verb}: the gateway's hourly check is changing rules right now;"
                " nothing changed; run it again in a few minutes"
            ],
        )
    done = body()
    note = (
        f"tvgw pause{verb}: the hourly check was still at work, so the lists came back without waiting for it"
    )
    ended = done.code == OK and done.pause is not None  # else no list came back: none was off, or not yet
    return dataclasses.replace(done, lines=[note, *done.lines]) if ended else done


def _apply(apply_fn: Callable[[tuple[str, ...]], object], paused: tuple[str, ...], sleep) -> None:
    """One apply, tried again while another apply holds AdGuard's own lock (adguardcfg.retry_busy)."""
    from tvgw import adguardcfg

    adguardcfg.retry_busy(lambda: apply_fn(paused), sleep)


def _default_apply(s: Settings, prof: Profile) -> Callable[[tuple[str, ...]], object]:
    """The apply every rule change goes through (lint, guard, readiness), declaring (admit) the lists a
    pause switches, off at its start and on at its end: the profile's tracker lists, all of them."""
    from tvgw import policy

    declared = policy.Declared(policy.PAUSE, lists=tuple(url for _, url in prof.tracking_filters()))

    def apply(paused: tuple[str, ...]) -> object:
        from tvgw import adguardcfg

        return adguardcfg.adguardcfg_apply(s, prof, paused=paused, declared=declared)

    return apply


def _spool(s: Settings, fields: list[str], t: float) -> None:
    from tvgw import ledger

    with contextlib.suppress(OSError):  # (ledger) one spool line; a failed write never undoes the change
        ledger.append_spool(ledger.spool_path(s), ["owner", "pause", *fields], t)


def _late(p: Pause, now: float) -> str:
    """How a pause that is not over missed its end, after "the pause"."""
    from tvgw.refused import clock

    if now < p.start:
        return "began before the gateway's clock was set back"
    return f"should have ended at {clock(p.end, now)}"


# ---- starting -------------------------------------------------------------------------------------------
def refusal(prof: Profile, p: Pause | None, now: float) -> Outcome | None:
    """Why a pause cannot start now, or None: the profile has no tracker list to switch off, a pause is
    in force (with its end), or one is past its end and not yet over."""
    from tvgw.refused import clock

    if not prof.tracking_filters():
        return Outcome(
            REFUSED, ["tvgw pause: this TV's profile subscribes to no shared tracker list; nothing to pause"]
        )
    if p is not None and p.in_force(now):
        return Outcome(
            REFUSED,
            [
                f"tvgw pause: the shared blocklists are already paused until {clock(p.end, now)}; nothing"
                " changed. sudo tvgw pause --end brings them back now."
            ],
        )
    if p is not None and p.overdue(now):
        return Outcome(
            REFUSED,
            [
                f"tvgw pause: the pause that {_late(p, now)} is still in force; nothing changed. Run sudo"
                " tvgw pause --end first."
            ],
        )
    return None


def _lists_off(s: Settings, urls: tuple[str, ...]) -> bool | None:
    """Whether AdGuard's live YAML has any of `urls` switched off; None when it cannot be read, since a
    file nobody can read is not known to hold a paused list."""
    from tvgw import adguardcfg

    try:
        filters = adguardcfg.load_yaml(s.adguard_yaml).get("filters") or []
        return any(
            isinstance(f, dict) and f.get("url") in urls and f.get("enabled") is False for f in filters
        )
    except Exception:
        return None


def start(
    s: Settings,
    prof: Profile,
    minutes: int,
    argv: list[str] | None = None,
    apply_fn: Callable[[tuple[str, ...]], object] | None = None,
    arm_fn: Callable[[int, list[str]], str | None] | None = None,
    disarm_fn: Callable[[], None] | None = None,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
    wait: float = LOCK_WAIT,
) -> Outcome:
    """`sudo tvgw pause [MINUTES]` once the owner said yes: under the rules lock, set the timer that
    ends it, write the row, apply. A refused or deferred apply puts the row back and stops the timer, so
    nothing is paused; a timer that cannot be set pauses nothing at all. Ctrl-C, a hang-up and a stop are
    held off from the row's write until the apply is over and the row says what AdGuard holds, so they
    arrive after a start that has either paused or put everything back. A kill or a power cut cannot be
    held: it leaves the row and the timer, and the pause ends on time. A refusal after which the lists
    are off all the same (the apply's own rollback failed) keeps the timer and the row as a pause past
    its end, and says so."""
    from tvgw import adguardcfg
    from tvgw.refused import clock as hhmm

    if not 1 <= minutes <= MAX_MINUTES:
        raise ValueError(f"a pause is 1 to {MAX_MINUTES} minutes")
    apply_fn = apply_fn or _default_apply(s, prof)
    arm_fn, disarm_fn = arm_fn or arm, disarm_fn or disarm  # looked up now, so a test can stand in for them

    def body() -> Outcome:
        conn = db.connect(s.db_path)
        try:
            before = _row(conn)
            now = clock()
            refused = refusal(prof, before, now)
            if refused is not None:
                return refused
            p = Pause(now, now + minutes * 60, minutes, prof.tracking_filters())
            why = arm_fn(minutes * 60, argv or end_argv())
            if why is not None:
                return Outcome(
                    REFUSED,
                    [
                        "tvgw pause: the gateway could not set the timer that ends a pause, so it paused"
                        f" nothing ({why})"
                    ],
                )
            # the same three signals the apply holds, from before the row exists to after it is settled
            held = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGHUP, signal.SIGINT})
            try:
                _put(conn, p)
                try:
                    _apply(apply_fn, p.urls, sleep)
                except adguardcfg.Deferred as e:
                    _put(conn, before)
                    disarm_fn()
                    return Outcome(DEFERRED, [f"tvgw pause: {e}; nothing was paused"])
                except Exception as e:  # whatever the apply could not do: nothing is paused, and that is said
                    if _lists_off(s, p.urls):  # its rollback failed too: a pause past its end, timer kept
                        _put(conn, dataclasses.replace(p, end=p.start))
                        return Outcome(
                            REFUSED,
                            [
                                f"tvgw pause: AdGuard Home did not take the change cleanly ({e}); the shared"
                                " blocklists are off, and the timer or sudo tvgw pause --end brings them back"
                            ],
                        )
                    _put(conn, before)
                    disarm_fn()
                    return Outcome(
                        REFUSED,
                        [f"tvgw pause: AdGuard Home did not take the change ({e}); nothing was paused"],
                    )
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, held)
        finally:
            conn.close()
        _spool(s, ["start", str(minutes), f"{p.end:.0f}"], p.start)
        until = hhmm(p.end, p.start)
        return Outcome(
            OK,
            [
                f"tvgw pause: the shared blocklists are off until {until} ({_join(p.names)}). Try the app"
                " now.",
                f"tvgw pause: they come back on their own at {until}; sudo tvgw pause --end brings them back"
                " sooner. Then the gateway names what they would have stopped (sudo tvgw pause --report).",
            ],
            p,
        )

    return _locked(s, "", wait, sleep, body, proceed=False)


# ---- ending ---------------------------------------------------------------------------------------------
def _minutes(p: Pause, ended: float) -> int:
    """How long it lasted; as planned when the clock was set back past its start, which leaves no other
    measure."""
    return p.minutes if ended < p.start else max(1, round((ended - p.start) / 60))


def _lasted(p: Pause, ended: float, now: float) -> str:
    from tvgw.refused import _times, clock

    if ended < p.start:
        return f"planned for {_times(p.minutes, 'minute')}, and the gateway's clock was set back during it"
    return f"{_times(_minutes(p, ended), 'minute')}, from {clock(p.start, now)} to {clock(ended, now)}"


def end(
    s: Settings,
    prof: Profile,
    how: str,
    argv: list[str] | None = None,
    apply_fn: Callable[[tuple[str, ...]], object] | None = None,
    arm_fn: Callable[[int, list[str]], str | None] | None = None,
    disarm_fn: Callable[[], None] | None = None,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
    wait: float = LOCK_WAIT,
) -> Outcome:
    """Bring the lists back, in two writes around the apply: under the rules lock (or past `wait`
    without it), move the row's end to now, apply with no list paused, and only then record the pause as
    ended. Between the two the row is a pause past its end (`Pause.overdue`): every other apply already
    renders the lists on, and an end cut short there, by an interrupt, a kill or a reboot, is finished by
    the timer's next try, or the hourly check (`fallback`) or `--end` when the timer's own end was killed.
    A refused or deferred apply puts the row back as it was, in force, to be tried again. With no pause in
    force there is nothing to do. A timer that finds the pause's end still to come, the clock set back since
    its start, is spent, so it sets the next one (`argv`, its command) for what is left; one it cannot set is
    a failed try, and `end_by_timer` tries again.

    A store that takes no write does not keep the lists off: they are applied on all the same, the outcome is
    a failed try that says so, and the timer, which is left set, or the hourly check writes the row when one
    can. So does a store that cannot even be read. A stale row costs this much: after an early `--end` it
    still says the pause is in force, so another apply before the planned end may switch the lists off again
    until that end, and never past it."""
    from tvgw import adguardcfg
    from tvgw.refused import clock as hhmm

    apply_fn = apply_fn or _default_apply(s, prof)
    arm_fn, disarm_fn = arm_fn or arm, disarm_fn or disarm
    verb = " --end"

    def unread(why: sqlite3.Error) -> Outcome:
        try:
            _apply(apply_fn, (), sleep)
        except Exception as e:
            return Outcome(
                REFUSED,
                [
                    f"tvgw pause{verb}: cannot read the gateway's record ({why}), and AdGuard Home did not"
                    f" take the change ({e}); the shared blocklists may still be off"
                ],
            )
        return Outcome(
            REFUSED,
            [
                f"tvgw pause{verb}: the shared blocklists are on, but the gateway's record could not be read"
                f" ({why}), so it may still say a pause is in force"
            ],
        )

    def body() -> Outcome:
        try:
            conn = db.connect(s.db_path)
        except sqlite3.Error as e:
            return unread(e)
        try:
            try:
                p = _row(conn)
            except sqlite3.Error as e:
                return unread(e)
            now = clock()
            # nothing ended here: no pause in the outcome, so no report follows
            if p is None or p.ended is not None:
                return Outcome(OK, [f"tvgw pause{verb}: no pause is in force; nothing changed"])
            if how == TIMER and p.start <= now < p.end - EARLY_TIMER:
                not_now = f"tvgw pause{verb}: this pause ends at {hhmm(p.end, now)}, not now; nothing changed"
                why = arm_fn(math.ceil(p.end - now), argv or end_argv())
                if why is None:
                    return Outcome(OK, [f"{not_now}, and its timer is set again for then"])
                return Outcome(REFUSED, [f"{not_now}, and its timer could not be set again ({why})"], p)
            # past its end from here on, and not yet over: recorded as ended only once the lists are back
            _recorded(conn, dataclasses.replace(p, end=max(p.start, min(p.end, now))))
            try:
                _apply(apply_fn, (), sleep)
            except adguardcfg.Deferred as e:
                _recorded(conn, p)
                return Outcome(
                    DEFERRED, [f"tvgw pause{verb}: {e}; the shared blocklists stay off for now"], p
                )
            except Exception as e:  # said and tried again, never a traceback that ends the timer's tries
                _recorded(conn, p)
                return Outcome(
                    REFUSED,
                    [
                        f"tvgw pause{verb}: AdGuard Home did not take the change ({e}); the shared blocklists"
                        " stay off for now"
                    ],
                    p,
                )
            done = dataclasses.replace(p, ended=clock(), how=how)  # the lists are back from here on
            if not _recorded(conn, done):  # no ledger line and no timer stopped: the try that records it does
                return Outcome(
                    REFUSED,
                    [
                        f"tvgw pause{verb}: the shared blocklists are back on, but the gateway could not"
                        " record the pause's end: its record took no change. The pause's timer or the hourly"
                        " check records it; until then sudo tvgw pause --status may say it is not over."
                    ],
                    p,
                )
        finally:
            conn.close()
        if how != TIMER:  # the timer that fired needs no stopping
            disarm_fn()
        _spool(s, ["end", str(_minutes(done, done.ended)), how], done.ended)
        return Outcome(
            OK,
            [
                f"tvgw pause{verb}: the shared blocklists are back on: paused"
                f" {_lasted(done, done.ended, done.ended)}, ended {ENDED_BY[how]}"
            ],
            done,
        )

    return _locked(s, verb, wait, sleep, body, proceed=True)


def end_by_timer(
    s: Settings,
    prof: Profile,
    say: Callable[[str], None],
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
    **kw,
) -> Outcome:
    """The timer's end: `end()` with TIMER, waiting END_WAIT for the lock, tried again every RETRY_EVERY
    seconds for RETRY_FOR while AdGuard holds its restart back or does not take the change, or the store
    takes no row, though the lists are back by then, or a pause whose end the clock now puts later gets no
    new timer. Each failed try is said as it happens (the unit's journal)."""
    deadline = clock() + RETRY_FOR
    wait = kw.pop("wait", END_WAIT)
    while True:
        done = end(s, prof, TIMER, clock=clock, sleep=sleep, wait=wait, **kw)
        if done.code == OK or clock() + RETRY_EVERY > deadline:
            return done
        for line in done.lines:
            say(line)
        say(f"tvgw pause --end: trying again in {RETRY_EVERY / 60:.0f} minutes")
        sleep(RETRY_EVERY)


def fallback(s: Settings, prof: Profile, clock: Callable[[], float] = time.time, **kw) -> Outcome | None:
    """The second way back, run by the hourly check: end a pause past its end that nothing has ended (its
    timer lost to a reboot, failed, or still waiting on an upstream outage). None when there is none,
    which is every run but those."""
    try:
        p = read(s.db_path)
    except sqlite3.Error:
        return None  # the end's own read would fail the same way; the timer and the next hour remain
    if p is None or not p.overdue(clock()):
        return None
    kw.setdefault("wait", FALLBACK_WAIT)
    return end(s, prof, FALLBACK, clock=clock, **kw)


# ---- status ---------------------------------------------------------------------------------------------
def status(
    s: Settings, prof: Profile, now: float | None = None, timer: Callable[[], bool | None] | None = None
) -> Outcome:
    """`tvgw pause --status`: whether a pause is in force and until when, the last one otherwise. Needs
    read access to the store only (adm); with no pause in force, whether the lists are on is AdGuard's own
    YAML's to say, which root alone reads, and without it the line says so. Exit 1 for a pause past its end
    whose lists may still be off, a list that is off with no pause, or a store it cannot read."""
    from tvgw.refused import _times, clock

    now = time.time() if now is None else now
    try:
        p = read(s.db_path)
    except sqlite3.Error as e:
        return Outcome(REFUSED, [f"tvgw pause: cannot read the gateway's record ({e}); run it with sudo"])
    if p is not None and p.in_force(now):
        left = max(1, math.ceil((p.end - now) / 60))
        lines = [
            f"The shared blocklists are paused until {clock(p.end, now)}, {_times(left, 'minute')} from now:"
            f" {_join(p.names)}.",
            "They come back on their own then; sudo tvgw pause --end brings them back now.",
        ]
        state = (timer or armed)()
        if state is True:
            lines.append("The timer that ends the pause is set.")
        elif state is False:
            lines.append("The timer that ends the pause is not set: the hourly check ends it after its end.")
        return Outcome(OK, lines, p)
    if p is not None and p.overdue(now):
        return Outcome(
            REFUSED,
            [
                f"The pause of the shared blocklists {_late(p, now)}, and it is not over yet: sudo tvgw pause"
                " --end ends it now; otherwise the hourly check does."
            ],
            p,
        )
    off = _lists_off(s, tuple(url for _, url in prof.tracking_filters()))
    lines = [
        {
            False: "No pause is in force: the shared blocklists are on.",
            True: "No pause is in force, but a shared blocklist is off: sudo tvgw adguard apply switches it"
            " on.",
            None: "No pause is in force. Whether the shared blocklists are on could not be read from AdGuard"
            " Home: run it with sudo.",
        }[off]
    ]
    if p is not None and p.ended is not None:
        lines.append(
            f"The last pause: {_lasted(p, p.ended, now)}, ended {ENDED_BY.get(p.how or '', 'early')}. sudo"
            " tvgw pause --report names what the lists would have stopped."
        )
    return Outcome(REFUSED if off else OK, lines, p)


def diff_note(prof: Profile, s: Settings, now: float | None = None) -> str | None:
    """(adguard) The line `tvgw adguard diff` prints about a pause: one in force, which the plan renders,
    so its lists are no drift; or one past its end and not over, whose lists show as drift."""
    from tvgw.refused import clock

    now = time.time() if now is None else now
    try:
        p = read(s.db_path)
    except sqlite3.Error:
        return None
    if p is not None and p.in_force(now):
        return (
            f"A pause is in force until {clock(p.end, now)}: the shared blocklists {_join(p.names)} are off"
            " until then, as planned (sudo tvgw pause --status)."
        )
    if p is not None and p.overdue(now):
        return (
            f"The pause of the shared blocklists {_late(p, now)} and is not over: sudo tvgw pause --end ends"
            " it now."
        )
    return None


# ---- the answer at the end ------------------------------------------------------------------------------
def candidates(window: list, before: list, limit: int = ASKED) -> tuple[list[str], int]:
    """(the names to ask AdGuard about, how many more were left out) from the TV's lookups during the
    pause: public names answered with no rule at all, the way a name only a list blocks is answered while
    the list is off (an exception's or a rewrite's answer carries its rule). Names the log does not show
    answered before the pause come first, then the most looked up, then the earliest, then by name."""
    from tvgw.names import is_public_name

    looked: dict[str, list[float]] = {}
    for r in window:
        if r.blocked or r.rule is not None or r.reason != "NotFilteredNotFound":
            continue
        if r.qtype.upper() in HARMLESS_QTYPES or not is_public_name(r.qname):
            continue
        looked.setdefault(r.qname, []).append(r.t)
    answered = {b.qname for b in before if not b.blocked and b.rule is None}
    order = sorted(looked, key=lambda n: (n in answered, -len(looked[n]), min(looked[n]), n))
    return order[:limit], max(0, len(order) - limit)


def report(
    s: Settings,
    prof: Profile,
    p: Pause,
    now: float | None = None,
    ask: Callable[[str, bool], str] | None = None,
    check: Callable[..., dict] | None = None,
    page: Callable[..., dict] | None = None,
    admin: str | None = None,
) -> Outcome:
    """The names the TV resolved during `p` that a list it paused blocks again now, ranked as `tvgw
    refused` ranks its refusals, with the fix for the first; or that there were none. `ask` prompts for
    AdGuard's password when tvgw keeps none; `check` stands in for `aghinstall.check_host()`, `page` for
    `aghinstall.querylog()`, `admin` for the credentials file. Nothing is written."""
    import yaml

    from tvgw import adguardcfg, aghinstall, refused

    now = time.time() if now is None else now
    until = p.ended if p.ended is not None else now
    if until < p.start:  # no time in the query log says what belongs to the pause
        return Outcome(
            UNREAD,
            [
                "tvgw pause: the gateway's clock was set back during the pause, so the names the TV looked up"
                " in it cannot be told from the others"
            ],
            p,
        )
    try:
        cfg = adguardcfg.load_yaml(s.adguard_yaml)
    except (OSError, yaml.YAMLError) as e:
        return Outcome(UNREAD, [f"tvgw pause: cannot read {s.adguard_yaml}: {e}"], p)
    try:
        groups = adguardcfg.rule_groups(prof, s)
    except OSError as e:
        return Outcome(UNREAD, [f"tvgw pause: cannot read the rules tvgw plans: {e}"], p)
    conn, newest, _oldest, _why = refused._store(s.db_path)
    try:
        return _report(s, prof, p, now, until, cfg, groups, conn, newest, ask, check, page, admin)
    except aghinstall.AskError as e:  # check_host stopped answering part way: no half a ranking
        return Outcome(
            UNREAD,
            [
                f"tvgw pause: AdGuard Home stopped answering about the names ({e}); run sudo tvgw pause"
                " --report in a minute"
            ],
            p,
        )
    finally:
        if conn is not None:
            conn.close()


def _report(s, prof, p, now, until, cfg, groups, conn, newest, ask, check, page, admin) -> Outcome:
    from tvgw import adguard, aghinstall, namecheck, refused
    from tvgw.refused import _times, clock

    span = f"from {clock(p.start, now)} to {clock(until, now)}"
    notes: list[str] = []
    path = aghinstall.querylog_path(cfg, s)
    # back to the store's newest lookup, so "before" has no gap, as `tvgw refused` reads it
    read_from = min(p.start, newest) if newest is not None else 0.0
    records: list = []
    try:
        records, reached = adguard.records_since(path, read_from, s.tv_ip)
        if not reached and not (records and records[0].t <= p.start):
            notes.append(
                "The query log could not be read back to the start of the pause: its oldest part is missing."
            )
    except OSError as e:
        notes.append(f"AdGuard Home's query log file could not be read ({e.strerror or e}).")
    try:
        user, password = aghinstall.credentials(cfg, admin=admin or aghinstall.ADMIN_FILE, ask=ask)
    except aghinstall.AskError as e:
        window = [r for r in records if p.start <= r.t < until]
        names, _ = candidates(window, [])
        if not names:
            return _words(p, now, until, window, [], notes)
        return Outcome(
            UNREAD,
            [
                f"tvgw pause: the TV looked up {_times(len(names), 'name')} during the pause, {span}, but"
                f" AdGuard Home could not be asked which of them the lists block ({e}).",
                "To see them, run this at a terminal, which asks for AdGuard Home's password and keeps it"
                " nowhere: sudo tvgw pause --report",
            ],
            p,
        )
    base = aghinstall.page_base(cfg)
    api: list = []
    # the file holds the window; the page adds only what AdGuard has not written yet, so it may fail
    with contextlib.suppress(aghinstall.AskError):

        def ask_page(older: str) -> dict:
            return (page or aghinstall.querylog)(
                base, user, password, client=s.tv_ip, older_than=older, limit=refused.API_LIMIT
            )

        api, _ = refused.api_records(ask_page, p.start, s.tv_ip)
    merged = {refused._key(r): r for r in records if r.t >= p.start}
    merged.update({refused._key(r): r for r in api})
    window = sorted((r for r in merged.values() if r.t < until), key=lambda r: r.t)
    before = [r for r in records if r.t < p.start]
    names, left_out = candidates(window, before)
    lists = namecheck.list_names(cfg, prof)
    paused_ids = {
        f.get("id")
        for f in cfg.get("filters") or []
        if isinstance(f, dict) and f.get("url") in set(p.urls) and isinstance(f.get("id"), int)
    }
    blocks: dict[str, tuple[str | None, int | None]] = {}
    one = check or aghinstall.check_host
    for name in names:
        answer = one(base, name, s.tv_ip, user, password)  # an AskError ends the report (report())
        rule, fid = namecheck.first_rule(answer)
        if str(answer.get("reason") or "") in namecheck.BLOCK_REASONS and fid in paused_ids:
            blocks[name] = (rule, fid)
    if left_out:
        notes.append(
            f"{left_out:,} more name{'s' if left_out != 1 else ''} the TV looked up during the pause"
            f" {'was' if left_out == 1 else 'were'} not asked about: at most {ASKED} are."
        )
    synth = [
        dataclasses.replace(
            r, blocked=True, reason="FilteredBlockList", rule=blocks[r.qname][0], filter_id=blocks[r.qname][1]
        )
        for r in window
        if r.qname in blocks and not r.blocked and r.rule is None and r.qtype.upper() not in HARMLESS_QTYPES
    ]
    try:
        ranked, _hidden, _masked = refused.judge(synth, before, prof, s, groups, lists, conn, p.start)
    except sqlite3.Error:
        ranked, _hidden, _masked = refused.judge(synth, before, prof, s, groups, lists, None, p.start)
    return _words(p, now, until, window, ranked, notes, lists)


def _words(p, now, until, window, ranked, notes, lists=None) -> Outcome:
    """The report's lines from the ranked names."""
    from tvgw.refused import _times, clock

    span = f"from {clock(p.start, now)} to {clock(until, now)}"
    out: list[str] = []
    if not ranked:
        if not window:
            out.append(
                f"The TV looked up nothing during the pause, {span}: it may have been off, so the pause"
                " cannot say whether the shared lists were the cause."
            )
        else:
            out.append(NOT_THE_CAUSE)
        out += [f"Note: {n}" for n in notes]
        return Outcome(NOTHING, out, p)
    many = len(ranked) != 1
    out.append(
        f"During the pause, {span}, the TV reached {len(ranked):,} name{'s' if many else ''} the shared"
        f" blocklists block again now{', the likeliest cause first' if many else ''}:"
    )
    for n in ranked:
        where = (lists or {}).get(n.filter_id, "a shared list")
        tracker = ", a known tracker" if n.tracking else ""
        company = f" Company: {n.company}." if n.company else ""
        out.append(f"  {n.name}, looked up {_times(n.lookups)}: {where}{tracker}. Kind: {n.kind}.{company}")
    top = ranked[0]
    where = (lists or {}).get(top.filter_id, "a shared list")
    out.append(f"If the app worked during the pause, the likely cause is {top.name} ({where}): {top.fix}")
    if top.tracking:
        out.append(
            "  It is a known tracker, and an app rarely stops for want of one: check before you allow it."
        )
    out.append(
        "If the app failed during the pause too, the shared lists were not the cause: run sudo tvgw refused"
        " right after it fails."
    )
    out += [f"Note: {n}" for n in notes]
    return Outcome(NAMED, out, p, tuple(n.name for n in ranked))


def end_report(s: Settings, prof: Profile, p: Pause, **kw) -> Outcome:
    """The report of a pause that has just ended, with its first REACHED names kept in the pause's row: the
    page on the home network offers to allow those (act.offers). Nothing is kept when another pause has begun
    meanwhile, and a store that cannot take them costs the report nothing."""
    done = report(s, prof, p, **kw)
    if done.names:
        with contextlib.suppress(sqlite3.Error), contextlib.closing(db.connect(s.db_path)) as conn:
            conn.execute("BEGIN IMMEDIATE")  # no start may write its row between the read and the write
            if _row(conn) == p:
                _put(conn, dataclasses.replace(p, reached=done.names[:REACHED]))
    return done


def forget_reached(conn: sqlite3.Connection) -> None:
    """`tvgw forget`: the names the TV reached leave the pause's row, which otherwise stays, since a pause in
    force ends by it. The caller commits."""
    p = _row(conn)
    if p is not None and p.reached:
        db.set_meta(conn, META_KEY, dataclasses.replace(p, reached=()).as_json())


def last_report(s: Settings, prof: Profile, now: float | None = None, **kw) -> Outcome:
    """`tvgw pause --report`: the report of the last pause that is over, computed again from the query log
    and AdGuard's answers now; a pause in force has none yet."""
    from tvgw.refused import clock

    now = time.time() if now is None else now
    try:
        p = read(s.db_path)
    except sqlite3.Error as e:
        return Outcome(UNREAD, [f"tvgw pause: cannot read the gateway's record ({e})"])
    if p is None:
        return Outcome(NOTHING, ["tvgw pause: there has been no pause yet; nothing to report"])
    if p.ended is None:
        when = f"until {clock(p.end, now)}" if p.in_force(now) else "past its end"
        return Outcome(NOTHING, [f"tvgw pause: a pause is in force {when}; its report comes when it ends"], p)
    return report(s, prof, p, now, **kw)
