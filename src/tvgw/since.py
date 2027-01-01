"""(decision 130) What changed on the gateway between two looks, for `tvgw status`.

The recorded 10-minute run (`tvgw verify --record`, through keep()) appends to LOG one line for each change
it sees against the run before it, never one for what stayed the same: `<epoch> <kind> <subject> <words>`,
tab-separated.
The kinds: a check that failed (`check-failed`) or holds again after failing (`check-held`), a new boot id
(`boot`), a new tvgw version (`version`), an update run that installed, put back, failed or restarted
(`update`), the router note `tvgw status` reads appearing or clearing (`uplink`), and the change ledger's rows
of a kind that is not routine (`ledger`: one line per kind with its count, never a row's subject or detail).
Two more come through add(): (decision 156) a fix the gateway tried by itself, from `tvgw heal` (`heal`), and
(decision 160) a port wall it put up, or gave up putting up, from `tvgw ports --decide` (`wall`).
What the run before saw is read from the log's own lines, the notes file and the store verify already
writes: no store table, no new state file. Over ROTATE_AT lines the log is rewritten whole with its newest
KEEP_LINES.

The log is about the gateway, never about the TV. What follows the TV being on or off, the checks in
TV_CHECKS and the change ledger's `tv_` kinds, is counted per finished day and written once under that
day's local midnight, never with a time of day. No line holds a host name, an app or an address: a subject
is a check name, a kind, a boot id, a version or an epoch, and the words are fixed sentences with counts
and versions.

`tvgw status` (status_lines) reads the log and says what changed since the account running it last looked:
the time of LOOKED/<login>, which it touches when it runs on a terminal.
"""

from __future__ import annotations

import json
import os
import pwd
import re
import sqlite3
import sys
from datetime import datetime
from typing import NamedTuple

from tvgw import __version__, db, durable, ledger, updates, verify
from tvgw.config import Settings

LOG = "/var/lib/tvgw/status-events.log"  # root:adm 640, made by install.sh
LOOKED = "/var/lib/tvgw/looked"  # root:adm 2770, made by install.sh: one empty file per login, its time
ROTATE_AT, KEEP_LINES = 2000, 1500
CHECK_FAILED, CHECK_HELD, BOOT, VERSION, UPDATE, UPLINK, LEDGER, HEAL, WALL = (
    "check-failed", "check-held", "boot", "version", "update", "uplink", "ledger", "heal", "wall",
)  # fmt: skip
KINDS = frozenset({CHECK_FAILED, CHECK_HELD, BOOT, VERSION, UPDATE, UPLINK, LEDGER, HEAL, WALL})
# the checks whose result follows the TV being on or off: tv_paths is read from the hourly reading, taken only
# while the TV is on (status.ACT_CHECKS); tv_port_neighbours from who answers on the TV's port; tv_side_others
# from the lookups another device or address on the TV's cable made
TV_CHECKS = frozenset({"tv_paths", "tv_port_neighbours", "tv_side_others"})
TV_KIND = "tv_"  # the change ledger's kinds of the TV's own port (tv_link_up, tv_link_down, tv_flap)
SHOWN = 12  # lines under the heading, the newest; the earlier ones are counted
FIRST_T, LAST_T = 1577836800, 4102444800  # 2020-01-01 and 2100-01-01: a time outside is not one a run wrote
WEEK = 7 * 86400  # what an account that never looked is shown
DAY_SLACK = 2 * 3600  # a finished day's TV line is written after the first ingest past midnight
RECENT_UPDATES = 2 * 86400  # update runs older than this when first seen are history, not news
STORE_TIMEOUT = 2.0  # seconds: a store a writer holds is read at the next run
BOOT_ID = "/proc/sys/kernel/random/boot_id"
_SUBJECT = re.compile(r"[A-Za-z0-9_.+-]{1,64}")
_BOOT = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_VERSION = re.compile(r"v?\d{1,4}\.\d{1,4}(\.\d{1,4})?([.+-]?[a-z][0-9a-z.]{0,15})?")  # never four numbers
_LOGIN = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}")
UPLINK_WORDS = {
    "uplink_router": "your router stopped answering the gateway",
    "uplink_no_address": "your router gave the gateway no address",
    "none": "your router answers the gateway again",
}
# change-ledger kinds left out: what happens as a matter of course, and what the log's own kinds already say
ROUTINE = frozenset(
    {
        "apply", "apply_confirm", "dispatcher_event", "dhcp_change", "adguard_restart", "check_level",
        "check_recheck", "update_verified",
        "reboot", "code_deploy", "update_installed", "update_rolled_back", "update_reboot", "uplink_dead",
        "uplink_back", "heal", "wall_up",
    }
)  # fmt: skip


# (decision 158) the log's own kind for the `machine_rule_reverted` rows of the watch: what a person took out
# is the other ones, and no app failed there
BY_WATCH = "machine_rule_failed"
# (decision 159) and its kind for an allow that did not help: one no longer needed is among the other ones
NO_HELP = "machine_allow_failed"
# (decision 161) and its kinds for a port wall opened again, before the wall's name: by the watch, or by hand
WALL_FAILED, WALL_OPENED = "wall_failed_", "wall_opened_"


def _times(one: str) -> tuple[str, str]:
    return one, one + " {n} times"


# each kind's words for one row and for {n}; a kind not here is said by its ledger label
LEDGER_WORDS: dict[str, tuple[str, str]] = {
    "list_refresh": ("1 change to the blocklists", "{n} changes to the blocklists"),
    "list_removed": ("a blocklist was removed", "{n} blocklists were removed"),
    "machine_rule_add": ("the gateway added a block of its own", "the gateway added {n} blocks of its own"),
    "machine_rule_reverted": (
        "a block of the gateway's own was taken out",
        "{n} blocks of the gateway's own were taken out",
    ),
    BY_WATCH: (
        "the gateway took back a block of its own after an app failed to start",
        "the gateway took back {n} blocks of its own after an app failed to start",
    ),
    "machine_allow_add": (
        "the gateway allowed a name a shared list refused, after an app failed to start",
        "the gateway allowed {n} names a shared list refused, after an app failed to start",
    ),
    "machine_allow_kept": (
        "the app started after that, so the gateway's allow stays",
        "apps started after that, so {n} of the gateway's allows stay",
    ),
    "machine_allow_reverted": (
        "an allow of the gateway's own was taken out",
        "{n} allows of the gateway's own were taken out",
    ),
    NO_HELP: (
        "the gateway took back an allow that did not help",
        "the gateway took back {n} allows that did not help",
    ),
    "machine_rule_passed": (
        "a rule the gateway added passed its trial",
        "{n} rules the gateway added passed their trial",
    ),
    WALL_FAILED + "strict": _times("the gateway opened the unusual ports again after an app failed to start"),
    WALL_FAILED + "clock": _times("the gateway opened the clock port again after an app failed to start"),
    WALL_OPENED + "strict": _times("the unusual ports were opened again by hand"),
    WALL_OPENED + "clock": _times("the clock port was opened again by hand"),
    # (design decision 163) the home-side wall: its `tvgw home off` is the ledger's own `home_wall` kind
    WALL_FAILED + "home": _times("the gateway took the wall on its home side down"),
    "owner_rule_change": ("1 change to your own rules", "{n} changes to your own rules"),
    "owner_pause": _times("the shared lists were paused"),
    "apply_would_revert": (
        "a firewall change failed the test after it and was left in place",
        "{n} firewall changes failed the test after them and were left in place",
    ),
    "apply_restored": ("a firewall change was undone", "{n} firewall changes were undone"),
    "apply_held": ("a firewall change was held back", "{n} firewall changes were held back"),
    "resolver_change": _times("the resolver was changed"),
    "admit": ("1 report of the admission check", "{n} reports of the admission check"),
    "uplink_rejoin": _times("the gateway rejoined its Wi-Fi"),
    "wan_flap": _times("the gateway's link to your router dropped and came back"),
    "wan_link_down": _times("the gateway's link to your router went down"),
    "wan_link_up": _times("the gateway's link to your router came up"),
    "wan_addr_change": _times("the gateway's address on your network changed"),
    "wan_gw_change": _times("the gateway found a different router"),
    "vpn_flap": _times("the VPN's link dropped and came back"),
    "vpn_gone": _times("the VPN's interface went away"),
    "vpn_back": _times("the VPN's interface came back"),
    "vpn_up": _times("the VPN came up"),
    "vpn_down": _times("the VPN went down"),
    "pia_down": _times("the VPN was not connected for a while"),
    "ct_drop": _times("the gateway's connection table dropped connections"),
    "ct_pressure": _times("the gateway's connection table was nearly full"),
    "tv_flap": _times("the TV's link dropped and came back"),
    "tv_link_up": _times("the TV's port came up"),
    "tv_link_down": _times("the TV's port went down"),
}


class Event(NamedTuple):
    """One line of the log."""

    t: float
    kind: str
    subject: str
    words: str


class Period(NamedTuple):
    """`tvgw status --since`: how far back, and the words for it."""

    seconds: float
    words: str


def line_of(e: Event) -> str:
    return f"{e.t:.0f}\t{e.kind}\t{e.subject}\t{e.words}\n"


def parse(line: str) -> Event | None:
    """A line of the log, None when it is not one this version writes."""
    parts = line.rstrip("\n").split("\t")
    if len(parts) != 4 or parts[1] not in KINDS or not _SUBJECT.fullmatch(parts[2]) or not parts[3]:
        return None
    try:
        t = float(int(parts[0]))
    except ValueError:
        return None
    if not FIRST_T <= t < LAST_T:  # a date cannot be made of it
        return None
    return Event(t, parts[1], parts[2], parts[3])


def read(path: str | None = None) -> list[Event] | None:
    """The log's lines in the order written; None when it is not there or cannot be read."""
    try:
        with open(path or LOG, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return None
    return [e for e in map(parse, text.splitlines()) if e is not None]


def ledger_words(kind: str, n: int) -> str:
    one, many = LEDGER_WORDS.get(kind) or _times(ledger.KINDS.get(kind, ("", 0, kind.replace("_", " ")))[2])
    return one if n == 1 else many.format(n=n)


def count_of(words: str) -> int:
    """The count a ledger line's words hold: their number, 1 when they hold none."""
    m = re.search(r"\d+", words)
    return int(m.group()) if m else 1


def _midnight(t: float) -> float:
    return datetime.fromtimestamp(t).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()


def is_tv(e: Event) -> bool:
    """A line of the TV's: a count for a whole day under its midnight."""
    if e.kind == LEDGER:
        return e.subject.startswith(TV_KIND)
    return e.kind in (CHECK_FAILED, CHECK_HELD) and e.subject in TV_CHECKS


# ---- the recorded run's side: what changed since the run before --------------------------------------------


def keep(s: Settings, r: verify.Result) -> None:
    """Append what changed since the run before to LOG, created 640 when missing. Raises OSError when it
    cannot be read or written; verify.main says so in one line and the run goes on as it would have."""
    raw = _raw()
    before = [e for e in map(parse, raw) if e is not None]
    new = [*_checks(r, before), *_boot(r, before), *_version(r, before), *_uplink(r, before)]
    new += _from_store(s.db_path, r, before)
    if new:
        write(LOG, raw, [line_of(e) for e in new])


def add(events: list[Event]) -> None:
    """Append lines of another writer's than the recorded run (`tvgw heal`, `tvgw ports --decide`). Raises
    OSError."""
    write(LOG, _raw(), [line_of(e) for e in events])


def _raw() -> list[str]:
    try:
        with open(LOG, encoding="utf-8", errors="replace") as fh:
            return fh.read().splitlines(keepends=True)
    except FileNotFoundError:
        return []


def write(path: str, raw: list[str], lines: list[str]) -> None:
    """Append `lines`; past ROTATE_AT lines, the newest KEEP_LINES replace the file whole (durable)."""
    if len(raw) + len(lines) > ROTATE_AT:
        kept = [x if x.endswith("\n") else x + "\n" for x in raw] + lines
        try:
            st = os.stat(path)
            owner = (st.st_uid, st.st_gid) if os.geteuid() == 0 else None
        except FileNotFoundError:
            owner = None
        durable.replace(path, "".join(kept[-KEEP_LINES:]), mode=0o640, owner=owner)
        return
    lead = "\n" if raw and not raw[-1].endswith("\n") else ""  # a torn last line stays a line of its own
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(lead + "".join(lines))


def _last(before: list[Event], kind: str) -> str | None:
    return next((e.subject for e in reversed(before) if e.kind == kind), None)


def _checks(r: verify.Result, before: list[Event]) -> list[Event]:
    """A check that fails now and did not at its last line, or holds now and failed at its last line."""
    failing = {e.subject: e.kind == CHECK_FAILED for e in before if e.kind in (CHECK_FAILED, CHECK_HELD)}
    out = []
    for c in r.checks:
        if c.name in TV_CHECKS or not _SUBJECT.fullmatch(c.name):
            continue
        was = failing.get(c.name, False)
        if not c.ok and not was:
            out.append(Event(r.t, CHECK_FAILED, c.name, f'the check "{c.name}" failed'))
        elif c.ok and was:
            out.append(Event(r.t, CHECK_HELD, c.name, f'the check "{c.name}" held again'))
    return out


def _boot(r: verify.Result, before: list[Event]) -> list[Event]:
    """A boot id the last boot line does not hold, at the time the gateway started."""
    boot = verify.read_file(BOOT_ID).strip()
    if not _BOOT.fullmatch(boot) or boot == _last(before, BOOT):
        return []
    try:
        up = float(verify.read_file("/proc/uptime").split()[0])
    except (IndexError, ValueError):
        up = 0.0
    return [Event(float(int(r.t - up)), BOOT, boot, "the gateway restarted")]


def _version(r: verify.Result, before: list[Event]) -> list[Event]:
    if not _VERSION.fullmatch(__version__) or __version__ == _last(before, VERSION):
        return []
    return [Event(r.t, VERSION, __version__, f"tvgw {__version__} was installed")]


def _uplink(r: verify.Result, before: list[Event]) -> list[Event]:
    """The router note `tvgw status` reads, from the notes this run left: one that appears, at its own time,
    or clears."""
    from tvgw import status

    notes = status.read_notes(verify.beside(verify.NOTES), r.t)
    key = next((k for k in status.NOTES if k in notes), None)
    now = key or "none"
    if now == (_last(before, UPLINK) or "none"):
        return []
    return [Event(float(int(notes[key])) if key else r.t, UPLINK, now, UPLINK_WORDS[now])]


def _from_store(db_path: str, r: verify.Result, before: list[Event]) -> list[Event]:
    """The update runs, the change ledger and the TV's finished day. A store that cannot be read now is
    read at the next run (the run has said so when it could not record)."""
    try:
        conn = db.connect(db_path, readonly=True, timeout=STORE_TIMEOUT)
    except sqlite3.Error:
        return []
    try:
        return [*_updates(conn, r, before), *_ledger(conn, r), *_tv_day(conn, r, before)]
    except sqlite3.Error:
        return []
    finally:
        conn.close()


def _version_or(v, name: str) -> str:
    return f"{name} {v}" if isinstance(v, str) and _VERSION.fullmatch(v) else f"a new version of {name}"


def update_words(run: dict) -> str | None:
    """An update run in fixed words, None for one that only waited, found nothing or checked after a
    restart: never a run's own `why`, which may quote a command's output."""
    g = run.get("guard") if isinstance(run.get("guard"), dict) else None
    if run.get("trigger") == "reboot":
        if g is None or g.get("answered"):
            return None
        lead = "after a drill of the update guard" if g.get("drill") else "after an update"
        if run.get("result") == updates.FAILED:
            return f"{lead} the gateway could not reach your router, and could not put back what came before"
        return (
            f"{lead} the gateway could not reach your router, so it put back what came before and restarted"
        )
    out = []
    sysd, agh, tv = (
        run.get(k) if isinstance(run.get(k), dict) else {} for k in ("system", "adguard", "tvgw")
    )
    if sysd.get("outcome") == updates.INSTALLED:
        n = sysd.get("count") if isinstance(sysd.get("count"), int) else 0
        out.append("1 system update was installed" if n == 1 else f"{n} system updates were installed")
    for name, d in (("AdGuard Home", agh), ("tvgw", tv)):
        if d.get("outcome") == updates.INSTALLED:
            out.append(f"{_version_or(d.get('after'), name)} was installed")
        elif d.get("outcome") == updates.ROLLED_BACK:
            out.append(f"{_version_or(d.get('after'), name)} failed the gateway's checks and was put back")
        elif d.get("outcome") == updates.FAILED:
            out.append(f"installing {_version_or(d.get('after'), name)} failed")
    if sysd.get("outcome") == updates.FAILED:
        out.append("the system's updates stopped")
    if not out and run.get("result") == updates.FAILED:
        out.append("an update run stopped")
    if run.get("reboot") == "done":
        out.append(
            "the gateway restarted to finish them" if out else "the gateway restarted to finish an update"
        )
    return "; ".join(out) or None


def _updates(conn: sqlite3.Connection, r: verify.Result, before: list[Event]) -> list[Event]:
    """Each run in `update_runs` no update line names yet, unless it was history when first seen."""
    seen = {e.subject for e in before if e.kind == UPDATE}
    out = []
    for run in updates.load_runs(conn):
        t = run.get("t")
        if isinstance(t, bool) or not isinstance(t, (int, float)) or not r.t - RECENT_UPDATES < t <= r.t:
            continue
        words = update_words(run)
        if words and str(int(t)) not in seen:
            seen.add(str(int(t)))
            out.append(Event(float(int(t)), UPDATE, str(int(t)), words))
    return out


def _ledger(conn: sqlite3.Connection, r: verify.Result) -> list[Event]:
    """The rows the ingests that finished since the run before added, by kind: those of the hours between
    the last ingest that had finished then and the last that has now (a PIA outage by its end, when its
    row is written; a pause by its start)."""
    p = conn.execute("SELECT MAX(t) FROM verify WHERE t < ?", (r.t,)).fetchone()[0]
    if p is None:
        return []
    last = "SELECT MAX(t) FROM ingest_runs WHERE t + seconds <= ?"
    b, now = conn.execute(last, (p,)).fetchone()[0], conn.execute(last, (r.t,)).fetchone()[0]
    if b is None or now is None or now <= b:
        return []
    at = "COALESCE(CASE WHEN kind = 'pia_down' THEN t_end END, t)"
    by_watch = json.dumps(ledger.BY_WATCH)
    rows = conn.execute(
        "SELECT CASE WHEN kind = 'wall_down' THEN CASE WHEN detail IS ? THEN ? ELSE ? END || subject"
        " WHEN detail IS NOT ? THEN kind WHEN kind = 'machine_rule_reverted' THEN ?"
        " WHEN kind = 'machine_allow_reverted' THEN ? ELSE kind END AS what,"
        f" COUNT(*) FROM changes WHERE t > ? AND {at} > ? AND {at} <= ?"
        " AND NOT (kind = 'owner_pause' AND subject = 'end') GROUP BY what ORDER BY what",
        (by_watch, WALL_FAILED, WALL_OPENED, by_watch, BY_WATCH, NO_HELP, b - WEEK, b, now),
    ).fetchall()
    return [
        Event(r.t, LEDGER, kind, ledger_words(kind, n))
        for kind, n in rows
        if kind not in ROUTINE and not kind.startswith(TV_KIND) and _SUBJECT.fullmatch(kind)
    ]


def _tv_failed(failures: str | None) -> set[str]:
    """The TV_CHECKS a recorded run's `failures` (verify.record) name."""
    try:
        lines = json.loads(failures or "[]")
    except ValueError:
        return set()
    names = {ln.split()[1].rstrip(":") for ln in lines if isinstance(ln, str) and ln.startswith("FAIL ")}
    return names & TV_CHECKS


def tv_check_words(name: str, failed: int, held: int, ends_failing: bool) -> str | None:
    if failed:
        said = f'the check "{name}" failed' + (f" {failed} times" if failed > 1 else "")
        return said + ("" if ends_failing else "; it held again" + (" each time" if failed > 1 else ""))
    return f'the check "{name}" held again' if held else None


def _tv_day(conn: sqlite3.Connection, r: verify.Result, before: list[Event]) -> list[Event]:
    """Yesterday's TV lines, once: written by the first run after the first ingest past midnight, each under
    yesterday's midnight with its counts, never a time of day. The checks from the recorded runs, the
    port's ups and downs from the change ledger."""
    today = _midnight(r.t)
    day = _midnight(today - 1)
    if (
        conn.execute("SELECT 1 FROM ingest_runs WHERE t >= ? AND t + seconds <= ?", (today, r.t)).fetchone()
        is None
    ):
        return []
    done = {(e.kind == LEDGER, e.subject) for e in before if e.t == day and is_tv(e)}
    entering = conn.execute(
        "SELECT failures FROM verify WHERE t < ? ORDER BY t DESC LIMIT 1", (day,)
    ).fetchone()
    state = _tv_failed(entering[0]) if entering else set()
    counts = {name: [0, 0] for name in TV_CHECKS}
    for (failures,) in conn.execute(
        "SELECT failures FROM verify WHERE t >= ? AND t < ? ORDER BY t", (day, today)
    ):
        now = _tv_failed(failures)
        for name in TV_CHECKS:
            counts[name][0] += name in now and name not in state
            counts[name][1] += name in state and name not in now
        state = now
    out = []
    for name in sorted(TV_CHECKS):
        words = tv_check_words(name, *counts[name], name in state)
        if words and (False, name) not in done:
            out.append(Event(day, CHECK_FAILED if counts[name][0] else CHECK_HELD, name, words))
    rows = conn.execute(
        "SELECT kind, COUNT(*) FROM changes WHERE t >= ? AND t < ? AND kind LIKE 'tv\\_%' ESCAPE '\\'"
        " GROUP BY kind ORDER BY kind",
        (day, today),
    ).fetchall()
    out += [
        Event(day, LEDGER, kind, ledger_words(kind, n))
        for kind, n in rows
        if (True, kind) not in done and _SUBJECT.fullmatch(kind)
    ]
    return out


# ---- `tvgw status`'s side: what changed since you last looked ----------------------------------------------


def period(text: str) -> Period:
    """`36h`, `3d` or `2w` (1 to 9999 of them); ValueError for anything else."""
    m = re.fullmatch(r"([1-9]\d{0,3})([hdw])", text)
    if m is None:
        raise ValueError(text)
    n, (seconds, unit) = (
        int(m.group(1)),
        {"h": (3600, "hour"), "d": (86400, "day"), "w": (WEEK, "week")}[m.group(2)],
    )
    return Period(n * seconds, unit if n == 1 else f"{n} {unit}s")


def login() -> str | None:
    """The account a look is kept for: SUDO_USER when set, else the user's name; None for what is not one."""
    name = os.environ.get("SUDO_USER")
    if not name:
        try:
            name = pwd.getpwuid(os.getuid()).pw_name
        except KeyError:
            return None
    return name if _LOGIN.fullmatch(name) else None


def _looked_at(path: str) -> float | None:
    try:
        return os.stat(path).st_mtime
    except OSError:
        return None


def _touch(path: str) -> None:
    """The look's time is now: the file's time, made 660 when missing. Never follows a link; a folder this
    account may not write is left as it is, without a word."""
    try:
        try:
            if os.utime in os.supports_follow_symlinks:
                os.utime(path, follow_symlinks=False)
            else:
                os.utime(path)
        except FileNotFoundError:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o660)
            try:
                os.fchmod(fd, 0o660)  # the umask's bits back: an account of `adm` touches root's file
            finally:
                os.close(fd)
    except OSError:
        pass


def day_words(t: float, now: float) -> str:
    """A weekday within the last 7 days, else the weekday with its date."""
    d = datetime.fromtimestamp(t).date()
    return (
        updates.WEEKDAYS[d.weekday()]
        if 0 <= (datetime.fromtimestamp(now).date() - d).days < 7
        else updates.day(t)
    )


def when(t: float, now: float) -> str:
    return f"{day_words(t, now)} {datetime.fromtimestamp(t):%H:%M}"


def _later(t: float, first: float, now: float) -> str:
    """The time of a second event: the hour alone on the first one's day."""
    same = datetime.fromtimestamp(t).date() == datetime.fromtimestamp(first).date()
    return f"{datetime.fromtimestamp(t):%H:%M}" if same else when(t, now)


def _check_items(name: str, events: list[Event], now: float) -> list[tuple[float, str]]:
    """A check's lines: each failure with the time it held again, one line in all past two failures."""
    episodes: list[list[float | None]] = []  # [failed, held again]
    for e in events:
        if e.kind == CHECK_FAILED:
            episodes.append([e.t, None])
        elif episodes and episodes[-1][0] is not None and episodes[-1][1] is None:
            episodes[-1][1] = e.t
        else:  # held again with its failure before the period
            episodes.append([None, e.t])
    out: list[tuple[float, str]] = [(h, f'the check "{name}" held again') for f, h in episodes if f is None]
    failures = [(f, h) for f, h in episodes if f is not None]
    if len(failures) > 2:
        (first, _), (last, held) = failures[0], failures[-1]
        said = f'the check "{name}" failed {len(failures)} times, the last at {_later(last, first, now)}'
        return [*out, (first, said + ("; it held again each time" if held is not None else ""))]
    for f, h in failures:
        out.append(
            (f, f'the check "{name}" failed' + (f"; it held again at {_later(h, f, now)}" if h else ""))
        )
    return out


def items(events: list[Event], start: float, now: float) -> list[str]:
    """The lines of what changed in (start, now], in time order. A TV line counts a whole day: it is shown
    when its day had not ended, and been written, by `start`."""
    timed: list[tuple[float, int, str]] = []
    checks: dict[str, list[Event]] = {}
    days: dict[tuple[float, str], int] = {}
    tv: dict[float, list[str]] = {}
    for e in events:
        if e.t > now:
            continue
        if is_tv(e):
            if (
                _midnight(e.t + 86400 + 3600) + DAY_SLACK > start
            ):  # the next midnight, whatever the clocks did
                tv.setdefault(_midnight(e.t), []).append(e.words)
        elif e.t <= start:
            continue
        elif e.kind in (CHECK_FAILED, CHECK_HELD):
            checks.setdefault(e.subject, []).append(e)
        elif e.kind == LEDGER:
            key = (_midnight(e.t), e.subject)
            days[key] = days.get(key, 0) + count_of(e.words)
        else:
            timed.append((e.t, 1, f"{when(e.t, now)}: {e.words}"))
    for name, evs in checks.items():
        timed += [(t, 1, f"{when(t, now)}: {said}") for t, said in _check_items(name, evs, now)]
    timed += [(d, 0, f"{day_words(d, now)}: {ledger_words(kind, n)}") for (d, kind), n in days.items()]
    timed += [(d, 0, f"{day_words(d, now)}: {'; '.join(said)}") for d, said in tv.items()]
    return [text for _, _, text in sorted(timed)]


def on_terminal() -> bool:
    return sys.stdout.isatty()


def changed(
    events: list[Event], now: float, stamp: float | None = None, since: Period | None = None
) -> list[str]:
    """What changed since the look at `stamp`, in the last 7 days without one, or in `since`: a heading and
    a line each, indented; past SHOWN, the newest SHOWN after a count of the earlier ones."""
    from tvgw import status

    if since is not None:
        start, head, none = now - since.seconds, f"In the last {since.words}:", f"in the last {since.words}"
    elif stamp is not None:
        ago = f"{status._age(now - stamp)} ago"
        start, head, none = stamp, f"Since you last looked, {ago}:", f"since you last looked, {ago}"
    else:
        start, head, none = now - WEEK, "In the last 7 days:", "in the last 7 days"
    said = items(events, start, now)
    if not said:
        return [f"Nothing has changed {none}."]
    earlier = [f"  and {len(said) - SHOWN} earlier ones, not shown"] if len(said) > SHOWN else []
    return [head, *earlier, *(f"  {x}" for x in said[-SHOWN:])]


def status_lines(now: float, since: Period | None = None, mark: bool | None = None) -> list[str]:
    """`tvgw status`'s lines of what changed: since this account last looked, the last 7 days when it never
    did, or `since`. None at all when the log cannot be read. The look is marked (`mark`; None: when
    standard output is a terminal) after it is read, never with `since`."""
    events = read()
    if events is None:
        return []
    who = login() if since is None else None
    path = os.path.join(LOOKED, who) if who else None
    said = changed(events, now, _looked_at(path) if path else None, since)
    if path and (on_terminal() if mark is None else mark):
        _touch(path)
    return said
