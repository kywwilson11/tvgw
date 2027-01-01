"""(ports) `tvgw ports`: is each port wall ready to refuse? (design decisions 71 and 160)

Two walls are built and switched off: STRICT_PORTS=yes, which refuses every port but the web, the clock
and DNS (design decision 17), and the clock port closed, CLOCK_PORT=none. Each may refuse
only after two clean weeks of its own count (decision 17's condition, and the two-week rule since), and
with `auto` in the setting the gateway itself decides when. This is the reading that decision needs, from
what the gateway already keeps, and it changes nothing:

- **Unusual ports.** The odd-port rules' counter (every connection attempt to a port other than TCP 80
  and 443 and UDP 123 and 443, after the walls that refuse known ports) over the last READY_DAYS, as
  `queries.fw_activity`
  steps the snapshots `tvgw verify --record` takes every ten minutes; and its kernel-log samples in
  `oddport`, which name each destination and port. Ready means: the count has run READY_DAYS, it counted
  nothing in them, and the TV was online on at least ONLINE_DAYS of them, so that a clean count is not a
  TV that was off. Decision 17 also accepts entries that were looked up and accepted; this reading cannot
  know what the owner accepted, so any entry blocks it and is listed for the owner to judge.
- **The clock port.** The counter on the rule that lets the TV's NTP through (design decision 146), as
  `queries.clock_let_through` steps it, with the retired clock-server count's total while retention keeps
  its rows. Ready to close means: the count has run READY_DAYS, the TV sent NTP to no server in them, and
  it was online on ONLINE_DAYS of them. Any request blocks it.

Once a wall is on, the same reading is its probation report: what it refused in the last READY_DAYS. Its
undo is the setting back and an apply (with APPLY_CONFIRM=report the apply is probed before and after), and
`tvgw refused` ranks what it refuses with the filter's refusals. Nothing here undoes anything by itself.

With STRICT_PORTS=auto or CLOCK_PORT=auto (design decision 160), `decide()` turns the readings into what is
in force and why, and `walls.decided` in the state directory keeps it, one line a wall: a wall goes up when
its reading is ready, and one the TV uses stays open, with that said once. tvgw-apply reads the file and
builds what it says; a wall the file says nothing of refuses nothing. wallnight.py is the night run that
writes it and applies it. (design decision 161) It closes nothing that it could not open again: the gateway
must read which app is in front on the TV, which is how watch.py sees an app fail behind a wall, and must be
able to test the apply and undo it (`waits`).

A command and not a line of the daily brief: the decision is taken once, and needs a fortnight's window
the daily brief does not read; the brief's daily lines (`Unexpected ports`, `Clock port open`) are the
evidence, and the brief says the end of a count on the day it is decided (`brief_lines`).
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime

from tvgw import db, durable, plain, queries, verify, walls
from tvgw.config import Settings, strict_used
from tvgw.profile import Profile

READY_DAYS = 14  # a wall's count must run this long, clean, before it may refuse
# meta: the one number `tvgw forget` keeps of the TV's NTP (design decision 90): how many requests the
# count held, and when that stops vouching. No address and no time of a request
NTP_KEPT = "ntp_seen_kept"
ONLINE_DAYS = 7  # of those days, the ones the TV must have been online for a clean count to say anything
TOP = 10  # destinations or servers listed
STRICT_SERIES = (
    "STRICT_PORTS"  # both of the odd-port rule's comments begin so: the count-only accept and the reject
)
CLOCK_SERIES = walls.BY_KEY["clock"].comment  # the clock port's refusing rules
# the rows of the TV's NTP let through: the open rule's counter, and the retired count's total (queries)
NTP_ROWS = f"rule IN ({', '.join('?' * len(queries.NTP_LET_THROUGH))})"
READY, WAITING, BLOCKED, ON, NOT_COUNTED = "ready", "waiting", "blocked", "on", "not_counted"
# ---- a wall on auto (design decision 160) ----
AUTO = "auto"
# in STATE_DIR, root's, one line a wall: `<wall> <in force> <since, epoch> <why>`, and the nights so far on
# which its apply was undone, when there were any
DECIDED = "walls.decided"
# (design decision 161) beside verify.STATUS: the walls the watch took down, one a line, for tvgw-walls.path
REQUEST = "walls.request"
CLEAN, USES_IT, TAKEN_DOWN = "counted clean", "the TV uses it", "taken down"
# (design decision 161) opened with `tvgw ports --open`; put up and undone, or not tried for want of a test
# that passed, which is said of one night; and given up after UNDONE_NIGHTS of the first
BY_HAND, UNDONE, UNTESTED, TEST_FAILED = (
    "taken down by hand", "its apply was undone", "its test did not pass", "its test failed",
)  # fmt: skip
COUNTED = "counted"  # the home-side wall's reason for being up (design decision 162)
HELD_OFF = frozenset({TAKEN_DOWN, BY_HAND, TEST_FAILED})
HELD_OFF_DAYS = 30  # a wall that is HELD_OFF is not put up again for this long
UNDONE_NIGHTS = 3  # nights on which a wall's apply was undone, after which the gateway stops trying
UP = {"strict": "yes", "clock": "none"}  # the value in force while the wall refuses
DOWN = {"strict": "no", "clock": "any"}
KIND = {"strict": "oddport", "clock": "clock"}  # each wall's key in walls.KINDS
# (design decision 162) the home-side wall on auto keeps its decision in the same file, and no apply builds it
HOME, HOME_UP, HOME_OPEN = "home", "up", "open"
_VALUES = {wall: (UP[wall], DOWN[wall]) for wall in UP} | {HOME: (HOME_UP, HOME_OPEN)}
_DECIDED = re.compile(
    rf"(\S+) (\S+) (\d{{1,11}}) "
    rf"({'|'.join((CLEAN, USES_IT, TAKEN_DOWN, BY_HAND, UNDONE, UNTESTED, TEST_FAILED, COUNTED))})(?: (\d))?"
)
UNWATCHED = "This TV cannot be watched, so the gateway closes nothing by itself."
CANNOT_TEST = (
    "The gateway waits: it cannot test a change to its firewall here, so it closes nothing by itself."
)
TEST_DID_NOT_PASS = "The gateway waits: its own test did not pass last night."


@dataclass
class Readiness:
    """One wall's reading: its state, the one line that says it, and what stands behind it."""

    wall: str  # strict | clock
    state: str  # READY, WAITING, BLOCKED, ON or NOT_COUNTED
    line: str
    in_force: str  # what the gateway builds now: no or yes; any or none
    counting_since: float | None = None
    due: float | None = None  # when READY_DAYS clean days end, if nothing comes before
    online_days: int = 0
    counted: int = 0  # connection attempts (strict) or NTP requests (clock) in the window
    refused: int = 0  # what the wall refused in the window, once it is on
    rows: list[dict] = field(default_factory=list)
    how: list[str] = field(default_factory=list)  # the next step, in plain words

    def as_dict(self) -> dict:
        return {
            "wall": self.wall,
            "state": self.state,
            "line": self.line,
            "in_force": self.in_force,
            "counting_since": self.counting_since,
            "due": self.due,
            "online_days": self.online_days,
            "counted": self.counted,
            "refused": self.refused,
            "rows": self.rows,
            "how": self.how,
        }


def _date(t: float, now: float) -> str:
    d, n = datetime.fromtimestamp(t), datetime.fromtimestamp(now)
    text = f"{d.day} {plain.MONTHS[d.month - 1]}"
    return text if d.year == n.year else f"{text} {d.year}"


def _times(n: int, word: str) -> str:
    return f"{n:,} {word if n == 1 else word + 's'}"


def online_days(conn: sqlite3.Connection, since: float, until: float) -> int:
    """The local days in [since, until) on which the TV opened a connection."""
    row = conn.execute(
        "SELECT COUNT(DISTINCT date(t_start, 'unixepoch', 'localtime')) FROM flows"
        " WHERE t_start >= ? AND t_start < ?",
        (since, until),
    ).fetchone()
    return int(row[0] or 0)


def _first(conn: sqlite3.Connection, sql: str, args: tuple = ()) -> float | None:
    row = conn.execute(sql, args).fetchone()
    return row[0] if row else None


def _activity(conn: sqlite3.Connection, since: float, until: float, prefix: str) -> int:
    return sum(n for rule, n in queries.fw_activity(conn, since, until) if rule.startswith(prefix))


def _name(answered: dict[str, float]) -> str:
    """The most recently answered name of an address, '' when no answer named it."""
    return max(answered, key=lambda q: answered[q]) if answered else ""


def ntp_seen_kept(conn: sqlite3.Connection, now: float) -> int:
    """The NTP requests a forget kept the count of, while that count still vouches (READY_DAYS after the
    forget): what `tvgw ports --ntp-seen` adds to the record's own, so that a forget cannot make the
    clock port's guard (tvgw-apply, design decision 71) read "this TV never used NTP"."""
    try:
        kept = json.loads(db.get_meta(conn, NTP_KEPT) or "null")
        return int(kept["requests"]) if now < float(kept["until"]) else 0
    except (ValueError, TypeError, KeyError):
        return 0


def ntp_seen_recorded(conn: sqlite3.Connection, floor: float) -> int:
    """The NTP requests the record holds from READY_DAYS before `floor` on, read to its newest snapshot
    wherever the clock stands now: what `tvgw ports --ntp-seen` prints, and what `tvgw forget` reads
    before it folds the counters' samples into one total each."""
    return queries.clock_let_through(conn, floor - READY_DAYS * 86400)


def ntp_counted(conn: sqlite3.Connection, since: float) -> bool:
    """Whether the record holds a sample of the TV's NTP let through from `since` on."""
    sql = f"SELECT 1 FROM fw_counters WHERE {NTP_ROWS} AND t >= ? LIMIT 1"
    return _first(conn, sql, (*queries.NTP_LET_THROUGH, since)) is not None


def keep_ntp_seen(conn: sqlite3.Connection, floor: float, seen: int) -> None:
    """When `tvgw forget` folds the NTP counters' samples into one total at `floor`: keep, as one number,
    the requests `seen` (the record's, `ntp_seen_recorded`), with what an earlier forget still vouches
    for. The caller commits."""
    seen += ntp_seen_kept(conn, floor)
    if seen:
        db.set_meta(conn, NTP_KEPT, json.dumps({"requests": seen, "until": floor + READY_DAYS * 86400}))
    else:
        conn.execute("DELETE FROM meta WHERE key=?", (NTP_KEPT,))


def drop_ntp_seen(conn: sqlite3.Connection, now: float) -> None:
    """Remove the kept count once it vouches for nothing: two weeks after its forget. The caller
    commits."""
    if db.get_meta(conn, NTP_KEPT) is not None and not ntp_seen_kept(conn, now):
        conn.execute("DELETE FROM meta WHERE key=?", (NTP_KEPT,))


def strict_readiness(conn: sqlite3.Connection, now: float, in_force: str) -> Readiness:
    """STRICT_PORTS=yes: ready to refuse on probation, or what blocks it; once on, its probation report."""
    start = now - READY_DAYS * 86400
    since = _first(conn, "SELECT MIN(t) FROM fw_counters WHERE rule LIKE ?", (STRICT_SERIES + "%",))
    counted = _activity(conn, start, now, STRICT_SERIES)
    rows = []
    for proto, dport, dst, n, first, last in conn.execute(
        "SELECT lower(proto), dport, dst, COUNT(*), MIN(t), MAX(t) FROM oddport WHERE t >= ? AND t < ?"
        " GROUP BY 1, 2, 3 ORDER BY 4 DESC, 6 DESC LIMIT ?",
        (start, now, TOP),
    ):
        rows.append({"proto": proto, "dport": dport, "dst": dst, "samples": n, "first": first, "last": last})
    named = queries._answered(
        conn, sorted({r["dst"] for r in rows if r["dst"]}), now - queries.KNOWN_DAYS * 86400, now
    )
    for r in rows:
        r["name"] = _name(named.get(r["dst"], {}))
    last = _first(conn, "SELECT MAX(t) FROM oddport WHERE t >= ? AND t < ?", (start, now))
    online = online_days(conn, start, now)
    r = Readiness("strict", WAITING, "", in_force, since, online_days=online, counted=counted, rows=rows)
    undo = "To undo it: set STRICT_PORTS=no in /etc/tvgw/tvgw.conf, then run sudo tvgw-apply."
    if in_force == "yes":
        on = walls.strict_since(conn)
        r.state, r.refused = ON, counted
        began = f" since {_date(on, now)}" if on is not None else ""
        r.line = (
            f"STRICT_PORTS=yes{began}, on probation: it refused {_times(counted, 'connection attempt')} to"
            f" unusual ports in the last {READY_DAYS} days."
        )
        r.how = ["sudo tvgw refused shows what it refuses now, the likely cause of a broken app first.", undo]
        return r
    if since is None:
        r.state = NOT_COUNTED
        r.line = (
            "Not counted yet: the gateway holds no count of unusual ports. sudo tvgw verify --record keeps"
            " one every 10 minutes."
        )
        return r
    if counted or rows:
        tries = _times(counted or sum(x["samples"] for x in rows), "connection attempt")
        r.state = BLOCKED
        when = f", the last on {_date(last, now)}" if last is not None else ""
        r.due = (last if last is not None else now) + READY_DAYS * 86400
        r.line = (
            f"Not ready: the TV made {tries}"
            f" to unusual ports in the last {READY_DAYS} days{when}. {READY_DAYS} clean days would end on"
            f" {_date(r.due, now)} if no other comes."
        )
        r.how = ["Each one is listed below; one you know and accept is still listed here."]
        return r
    if now - since < READY_DAYS * 86400:
        r.due = since + READY_DAYS * 86400
        r.line = (
            f"Not ready yet: the count started on {_date(since, now)}, and its {READY_DAYS} days end on"
            f" {_date(r.due, now)}. No unusual port so far."
        )
        return r
    if online < ONLINE_DAYS:
        r.line = (
            f"Not ready: the TV was online on only {online} of the last {READY_DAYS} days, too few for a"
            " clean count to say anything."
        )
        return r
    r.state = READY
    r.line = (
        f"Ready to refuse on probation: no unusual port in the {READY_DAYS} days to {_date(now, now)} (the TV"
        f" was online on {online} of them)."
    )
    r.how = [
        "To switch: set STRICT_PORTS=yes in /etc/tvgw/tvgw.conf, then run sudo tvgw-apply. With TV_PROBE=on"
        " and APPLY_CONFIRM=report the apply is probed before and after, and the probe checks that an unusual"
        " port is refused and the web is not.",
        undo,
    ]
    return r


def clock_readiness(
    conn: sqlite3.Connection, now: float, profile: Profile | None, in_force: str
) -> Readiness:
    """The clock port: ready to close on probation, or what blocks it; once closed, its probation report."""
    start = now - READY_DAYS * 86400
    since = _first(conn, f"SELECT MIN(t) FROM fw_counters WHERE {NTP_ROWS}", queries.NTP_LET_THROUGH)
    counted = queries.clock_let_through(conn, start, now)
    online = online_days(conn, start, now)
    r = Readiness("clock", WAITING, "", in_force, since, online_days=online, counted=counted)
    undo = (
        "To undo it: set CLOCK_PORT=any in /etc/tvgw/tvgw.conf (or profile, the default), then run sudo"
        " tvgw-apply."
    )
    if in_force == "none":
        r.state, r.refused = ON, _activity(conn, start, now, CLOCK_SERIES)
        r.line = (
            f"The clock port is closed, on probation: it refused {_times(r.refused, 'NTP request')} in the"
            f" last {READY_DAYS} days."
        )
        r.how = [
            "sudo tvgw refused names a server it refuses, first of all, since the TV may need its clock.",
            undo,
        ]
        return r
    if since is None:
        r.state = NOT_COUNTED
        r.line = (
            "Not counted yet: the gateway holds no count of the TV's NTP. sudo tvgw-apply loads it, and sudo"
            " tvgw verify --record keeps it every 10 minutes."
        )
        return r
    if counted:
        r.state = BLOCKED
        r.line = (
            f"Not ready: the TV sent {_times(counted, 'NTP request')} in the last {READY_DAYS} days: closing"
            " the port would cut its clock off."
        )
        return r
    if now - since < READY_DAYS * 86400:
        r.due = since + READY_DAYS * 86400
        r.line = (
            f"Not ready yet: the NTP count started on {_date(since, now)}, and its {READY_DAYS} days"
            f" end on {_date(r.due, now)}. So far the TV sent NTP to no server."
        )
        return r
    if online < ONLINE_DAYS:
        r.line = (
            f"Not ready: the TV was online on only {online} of the last {READY_DAYS} days, too few for a"
            " clean count to say anything."
        )
        return r
    r.state = READY
    r.line = (
        f"Ready to close on probation: the TV sent NTP to no server in the {READY_DAYS} days to"
        f" {_date(now, now)} (it was online on {online} of them)."
    )
    r.how = [
        "To switch: set CLOCK_PORT=none in /etc/tvgw/tvgw.conf, then run sudo tvgw-apply. The apply keeps the"
        " port open, and says so, if the TV has sent NTP by then; with TV_PROBE=on the probe checks that the"
        " port is refused.",
        undo,
    ]
    return r


def in_force(s: Settings, applied: dict[str, str]) -> tuple[str, str, str]:
    """(STRICT_PORTS, the clock port as built, what asked for it) from the record of the last apply
    (settings.applied), else from the settings file, before any apply recorded one."""
    record = applied if applied.get("STRICT_PORTS") else {"STRICT_PORTS": s.strict_ports}
    strict = "yes" if strict_used(record) else "no"
    used = applied.get("CLOCK_PORT_USED") or ("none" if s.clock_port == "none" else "any")
    key = applied.get("CLOCK_PORT") or s.clock_port
    said = applied.get("CLOCK_PORT_PROFILE", "")
    if key == "profile":
        asked = (
            "the profile's [firewall] ntp could not be read at the last apply"
            if said == "unread"
            else f"the profile's [firewall] ntp = {said}"
            if said
            else "the profile's [firewall] ntp"
        )
    else:
        asked = f"CLOCK_PORT={key}"
    return strict, used, asked


def in_force_of(s: Settings, applied: dict[str, str]) -> dict[str, str]:
    """What the gateway builds now, wall by wall."""
    strict, clock, _asked = in_force(s, applied)
    return {"strict": strict, "clock": clock}


def report(
    conn: sqlite3.Connection, now: float, profile: Profile | None, s: Settings, applied: dict
) -> list[Readiness]:
    strict, used, _asked = in_force(s, applied)
    return [strict_readiness(conn, now, strict), clock_readiness(conn, now, profile, used)]


# ---- a wall on auto (design decision 160) -----------------------------------------------------------------


@dataclass(frozen=True)
class Decided:
    """What is in force for one wall on auto, since when, and why: a line of DECIDED."""

    value: str
    since: float  # the day alone, its local midnight, where the second would say when the TV was in use
    why: str  # CLEAN, USES_IT or one of the words below them
    nights: int = 0  # on which its apply was undone, until UNDONE_NIGHTS


def on_auto(s: Settings) -> frozenset[str]:
    """The walls the settings leave to the gateway."""
    asked = {"strict": s.strict_ports, "clock": s.clock_port}
    return frozenset(wall for wall, value in asked.items() if value == AUTO)


def read_decided(state_dir: str) -> dict[str, Decided]:
    """DECIDED, wall by wall; a file or a line that cannot be read decides nothing, as in tvgw-apply."""
    out: dict[str, Decided] = {}
    for line in verify.read_file(os.path.join(state_dir, DECIDED)).splitlines():
        m = _DECIDED.fullmatch(line)
        if m and m[2] in _VALUES.get(m[1], ()):
            out.setdefault(m[1], Decided(m[2], float(m[3]), m[4], int(m[5] or 0)))
    return out


def write_decided(state_dir: str, decided: Mapping[str, Decided]) -> None:
    """DECIDED, whole. Any account may read it: it holds no address and no name."""
    text = "".join(
        f"{wall} {d.value} {d.since:.0f} {d.why}{f' {d.nights}' if d.nights else ''}\n"
        for wall, d in sorted(decided.items())
    )
    durable.replace(os.path.join(state_dir, DECIDED), text, mode=0o644)


def put_decided(state_dir: str, wall: str, d: Decided | None) -> None:
    """One wall's line written, or taken out with None, and the other's left as it is now: the night run, the
    watch and a person each write this file."""
    now = read_decided(state_dir)
    left = {w: x for w, x in now.items() if w != wall} | ({wall: d} if d is not None else {})
    if left != now:
        write_decided(state_dir, left)


def midnight(t: float) -> float:
    """The start of `t`'s local day."""
    return datetime.fromtimestamp(t).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()


def taken_down(wall: str, now: float, why: str = TAKEN_DOWN) -> Decided:
    """The line of a wall opened today, by the watch or with BY_HAND: the second would say when the TV was in
    use, and `tvgw forget` keeps this file."""
    return Decided(_VALUES[wall][1], midnight(now), why)


def closed_by_itself(s: Settings) -> dict[str, Decided]:
    """The walls on auto that the gateway put up, each with its line. One the owner wrote is never here."""
    return {
        wall: d for wall, d in read_decided(s.state_dir).items() if wall in on_auto(s) and d.value == UP[wall]
    }


def held_off_until(d: Decided | None) -> float:
    """When a wall that was taken down, or whose test failed, may go up again; 0 for any other."""
    return d.since + HELD_OFF_DAYS * 86400 if d is not None and d.why in HELD_OFF else 0.0


def can_test(s: Settings) -> bool:
    """(design decision 161) An apply is tested before and after, and undone when the test after it fails."""
    return (s.tv_probe, s.apply_confirm, s.revert_supported) == ("on", "revert", "yes")


def watched(conn: sqlite3.Connection, now: float) -> bool:
    """(design decision 161) The gateway reads which app is in front, so the watch can see an app fail behind
    a wall. A reading of the TV's power alone shows no app failing, and no wall goes up on it."""
    return queries.app_read_since(conn, now - READY_DAYS * 86400)


def waits(conn: sqlite3.Connection, s: Settings, now: float) -> str:
    """Why no wall on auto goes up on this gateway, whatever was counted; "" when nothing stands in the
    way."""
    return UNWATCHED if not watched(conn, now) else "" if can_test(s) else CANNOT_TEST


def decide(
    readings: Iterable[Readiness],
    was: Mapping[str, Decided],
    now: float,
    clock_held: bool = False,
    watched: bool = True,
) -> dict[str, Decided]:
    """What DECIDED should say of each wall read, from what it says now (`was`): a wall it has decided nothing
    of is left out, and still counts. `clock_held` is tvgw-apply's own hold of the clock port, where a forget
    took the samples and kept their number (ntp_seen_kept): the reading looks clean, and the apply would
    leave the port open. Not `watched`, no wall goes up, since nothing could take it down again."""
    found = {
        r.wall: _decide(r, was.get(r.wall), now, not watched or (clock_held and r.wall == "clock"))
        for r in readings
    }
    return {wall: d for wall, d in found.items() if d is not None}


def _decide(r: Readiness, was: Decided | None, now: float, held: bool) -> Decided | None:
    if r.state == ON or now < held_off_until(was):
        return was
    if r.state == READY and not held:
        return was if was and was.value == UP[r.wall] else Decided(UP[r.wall], now, CLEAN)
    counted_long = r.counting_since is not None and now - r.counting_since >= READY_DAYS * 86400
    if r.state == BLOCKED and counted_long and r.online_days >= ONLINE_DAYS:
        return was if was and was.why == USES_IT else Decided(DOWN[r.wall], now, USES_IT)
    return was if was and was.value == DOWN[r.wall] else None  # up in the file, and neither built nor ready


def uses_it_line(conn: sqlite3.Connection, wall: str, t: float) -> str:
    """Why a wall on auto stays open, as decided at `t`. A forget since then took the number with it."""
    if wall == "clock":
        return "The TV sets its clock over the clock port, so the gateway leaves it open."
    r = strict_readiness(conn, t, DOWN[wall])
    n = r.counted or sum(x["samples"] for x in r.rows)
    tries = f" ({_times(n, 'attempt')} in {READY_DAYS} days)" if n else ""
    return f"The TV uses unusual ports{tries}, so the gateway leaves them open."


def brief_lines(conn: sqlite3.Connection, s: Settings, a: float, b: float) -> list[str]:
    """(brief) The end of a wall's count, on the day it was decided: the TV uses what it would refuse. And
    (design decision 161) a wall the watch took down, on that day, which is all its line says of when."""
    out = []
    for wall, d in read_decided(s.state_dir).items():
        if wall not in on_auto(s):
            continue
        if d.why == USES_IT and a <= d.since < b:
            out.append(uses_it_line(conn, wall, d.since))
        elif d.why == TAKEN_DOWN and midnight(a) <= d.since < b:
            out.append(FAILED_BEHIND[wall])
    return out


FAILED_BEHIND = {
    "strict": "An app failed to start while the gateway was refusing an unusual port. The gateway opened"
    f" those ports again, and leaves them open for {HELD_OFF_DAYS} days.",
    "clock": "An app failed to start while the gateway was refusing the clock port. The gateway opened it"
    f" again, and leaves it open for {HELD_OFF_DAYS} days.",
}
NAMES = {"strict": ("these ports", "them"), "clock": ("the clock port", "it")}


def say_auto(conn: sqlite3.Connection, r: Readiness, d: Decided | None, now: float, waits: str = "") -> None:
    """`r` of a wall on auto in the words for one nobody has to switch: which state it is in, since when, and
    what the gateway does next, or what it `waits` for (design decision 161)."""
    wall, it = NAMES[r.wall]
    if r.state == ON:
        r.how = r.how[:1]  # where to see what it refuses; not how to switch it
        if d is not None and d.why == CLEAN:
            what = "connection attempt" if r.wall == "strict" else "NTP request"
            r.line = (
                f"The gateway closed {wall} on {_date(d.since, now)}, after {READY_DAYS} days in which the TV"
                f" never used {it}. It refused {_times(r.refused, what)} in the last {READY_DAYS} days."
            )
    elif d is not None and now < held_off_until(d):
        until = _date(held_off_until(d), now)
        r.line = {
            TAKEN_DOWN: f"The gateway opened {wall} again on {_date(d.since, now)}, and leaves {it} open"
            f" until {until}.",
            BY_HAND: f"You opened {wall} again on {_date(d.since, now)}, and the gateway leaves {it} open"
            f" until {until}.",
            TEST_FAILED: f"The gateway tried {UNDONE_NIGHTS} nights to close {wall}, and its own test failed"
            f" each time, so it leaves {it} open until {until}.",
        }[d.why]
        r.how = []
    elif d is not None and d.why == USES_IT:
        r.line = uses_it_line(conn, r.wall, d.since)
        r.how = [
            waits
            or f"Decided on {_date(d.since, now)}. The gateway looks again each night, and closes {wall}"
            f" after {READY_DAYS} clean days."
        ]
    else:
        if d is not None and d.why == UNTESTED:
            waits = waits or TEST_DID_NOT_PASS
        r.how = [
            waits
            or f"The gateway counts by itself, and closes {wall} after {READY_DAYS} clean days, on a night"
            " when the TV is quiet."
        ]


CLOCK_WORDS = {
    "any": "NTP open to any server",
    "none": "closed",
}


def render(readings: list[Readiness], now: float, s: Settings, applied: dict) -> list[str]:
    """`tvgw ports` in plain words: one block a wall, its verdict first. say_auto has already put a wall on
    auto in its own words."""
    strict, used, asked = in_force(s, applied)
    if "strict" in on_auto(s):
        strict = f"auto, {'closed' if strict == 'yes' else 'open'}"
    out: list[str] = []
    for r in readings:
        counting = f"; counted since {_date(r.counting_since, now)}" if r.counting_since is not None else ""
        if r.wall == "strict":
            out.append(f"Unusual ports (STRICT_PORTS={strict}{counting}):")
        else:
            out.append(f"Clock port ({CLOCK_WORDS.get(used, used)}, as {asked} says{counting}):")
        out.append(f"  {r.line}")
        for x in r.rows:  # the strict wall's: the clock port's count names no server
            name = f" ({x['name']})" if x["name"] else ""
            out.append(
                f"    {x['proto'].upper()} port {x['dport']} at {x['dst']}{name}:"
                f" {_times(x['samples'], 'sample')}, last on {_date(x['last'], now)}"
            )
        out += [f"  {line}" for line in r.how]
        out.append("")
    out.append("tvgw ports read the gateway's own record; it changed nothing.")
    return out
