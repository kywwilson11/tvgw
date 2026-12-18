"""(review) `tvgw review`: the counts an evaluation of the gateway needs, asked where the record lives
(design decision 128).

A month's evaluation used to need a copy of the whole store on another computer and a person to write a
query for each table. The store is the household's viewing history, so the question "how did the last
month go?" is answered here instead: each section is one function `(conn, period) -> Section` that asks
the store a few questions and returns a title, columns, rows and notes, and the command prints them, or
prints the same data as JSON.

Nothing is written, run or sent. The store is opened as `tvgw sql` opens it, and the only files read
besides it are the daily files of the hourly report, for the one section that sets what the brief said
against what the checks held. A section whose table is missing, or whose table holds nothing in the
period, is `nothing recorded`, and the rest still print.

Without `names` the output holds counts, days, and the gateway's own rule, kind and check names, so it
can be pasted anywhere. With `names` each section adds what an evaluation needed names for, and the
output says on its first line that it belongs on the gateway. The sections count: they never judge, rank
or advise.
"""

from __future__ import annotations

import contextlib
import itertools
import json
import os
import re
import sqlite3
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta

from tvgw.profile import Profile

DAY = 86400
DEFAULT_DAYS = 30
GAP = 25 * 60  # seconds: a reading or sample series that is silent this long has a gap (every 10 minutes)
RETRY_NAMES = 300  # refused lookups of one name in the period that make it a retry storm
TOP_REFUSED = 50  # names listed with `names`
TOP_WALLS = 10  # counters whose days are listed
TOP_ATTENTION = 10  # destinations of the attention count listed with `names`
# a ledger kind that an apply or a refresh writes all the time; every other row is listed on its own
ROUTINE = ("apply", "apply_confirm", "dhcp_change", "list_refresh")
# the ledger's kinds of the TV's own port coming up, going down and flapping (tv_link_up, tv_link_down,
# tv_flap) begin so: they are when the TV was switched on and off, so their times are listed only with names
TV_PORT = "tv_"
# the ledger's marks of the VPN's tunnel going away and coming back (ledger.KINDS)
VPN_DOWN = ("vpn_down", "vpn_gone", "pia_down")
VPN_UP = ("vpn_up", "vpn_back")
# a counter of the firewall that only counts, not a refusing rule, begins with one of these
COUNTING_SERIES = ("names: ", "in-path: ")
# a refusing rule's comment begins with one of walls.KINDS' comments or one of these
EXTRA_REFUSING = ("guard:", "TV DNS aimed elsewhere")
NOTHING = "nothing recorded"
SAFE = "Counts only: safe to share."
PRIVATE = "Holds names and viewing times: keep it on the gateway."
_FAILURE = re.compile(r"^(FAIL|WARN)\s+([^:]+?)\s*(?::|$)")


def day_of(t: float) -> str:
    return datetime.fromtimestamp(t).strftime("%Y-%m-%d")


def midnight(day: str) -> float:
    """The epoch second a local calendar day begins."""
    return datetime.strptime(day, "%Y-%m-%d").timestamp()


def at(t: float) -> str:
    return datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M")


def _day_sql(column: str) -> str:
    return f"strftime('%Y-%m-%d', {column}, 'unixepoch', 'localtime')"


@dataclass(frozen=True)
class Period:
    """What is counted, and how much may be said: [start, end) in epoch seconds, so a row at `start` is
    in it and a row at `end` is not. `names` lets sections name hosts and times of viewing; the rest is
    what a section needs from the gateway's settings."""

    start: float
    end: float
    names: bool = False
    uplink: str = "direct"  # UPLINK: the VPN's minutes are counted only when it is "vpn"
    reports_dir: str = ""  # REPORTS_DIR: the hourly report's daily files, for `said`
    profile: Profile | None = None  # the must-allow names and the upload budget's categories
    upload_ceiling: str = "auto"  # UPLOAD_CEILING

    @property
    def days(self) -> list[str]:
        """The local calendar days that [start, end) touches, oldest first."""
        first, last = date.fromtimestamp(self.start), date.fromtimestamp(self.end - 1e-6)
        return [(first + timedelta(days=n)).isoformat() for n in range((last - first).days + 1)]

    @property
    def args(self) -> tuple[float, float]:
        return self.start, self.end


@dataclass
class Section:
    """One table of the review. `rows` empty and `notes` empty is `nothing recorded`."""

    name: str
    title: str
    columns: tuple[str, ...] = ()
    rows: list[tuple] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not self.rows and not self.notes

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "title": self.title,
            "columns": list(self.columns),
            "rows": [list(r) for r in self.rows],
            "notes": list(self.notes),
        }


def tables(conn: sqlite3.Connection) -> set[str]:
    return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def newest(conn: sqlite3.Connection) -> float | None:
    """The time of the newest row of the tables that keep a time, None for a store with none."""
    have = tables(conn)
    parts = [f"SELECT MAX(t) AS t FROM {t}" for t in NEWEST_FROM if t in have]
    if not parts:
        return None
    return conn.execute(f"SELECT MAX(t) FROM ({' UNION ALL '.join(parts)})").fetchone()[0]


NEWEST_FROM = ("dns", "verify", "gw_samples", "ingest_runs", "changes", "tv_events", "fw_counters")


def per_day(conn: sqlite3.Connection, sql: str, args: tuple, zero: bool = True) -> dict[str, tuple]:
    """A query of the form `SELECT <local day>, a, b ...` as {day: (a, b, ...)}. A sum with nothing to add
    is 0; `zero=False` keeps a missing reading missing, for the health samples' worst values."""
    return {r[0]: tuple((x or 0) if zero else x for x in r[1:]) for r in conn.execute(sql, args)}


def minutes_by_day(intervals: list[tuple[float, float]], days: list[str]) -> dict[str, int]:
    """Whole minutes of the (start, end) intervals that fall on each local day of `days`."""
    out = dict.fromkeys(days, 0)
    for day in days:
        a = midnight(day)
        b = midnight((date.fromisoformat(day) + timedelta(days=1)).isoformat())
        out[day] = round(sum(max(0.0, min(e, b) - max(s, a)) for s, e in intervals) / 60)
    return out


def merged(intervals: list[tuple[float, float]]) -> list[tuple[float, float]]:
    """The intervals with overlapping ones joined, so a stretch is not counted twice."""
    out: list[tuple[float, float]] = []
    for s, e in sorted(intervals):
        if out and s <= out[-1][1]:
            out[-1] = (out[-1][0], max(e, out[-1][1]))
        else:
            out.append((s, e))
    return out


# ---- days ---------------------------------------------------------------------------------------------


def silent_uplink(conn: sqlite3.Connection, p: Period) -> list[tuple[float, float]]:
    """The stretches of [start, end) in which the home router answered nothing, from the ledger
    (`ledger.silences`); one with no end yet runs to the period's end."""
    from tvgw import ledger

    return merged([(s, p.end if e is None else e) for s, e, _ in ledger.silences(conn, *p.args)])


def vpn_outages(conn: sqlite3.Connection, p: Period) -> list[tuple[float, float]]:
    """The stretches in which the VPN's tunnel was away: from a down, gone or not-connected mark to the
    next up or back mark, or to the period's end while none came; a not-connected row that carries its own
    end is that stretch by itself. The marks of the week before count, since an outage may have begun
    before the period."""
    rows = conn.execute(
        "SELECT t, kind, t_end FROM changes WHERE t >= ? AND t < ? AND kind IN"
        f" ({','.join('?' * len(VPN_DOWN + VPN_UP))}) ORDER BY t, id",
        (p.start - 7 * DAY, p.end, *VPN_DOWN, *VPN_UP),
    )
    out: list[tuple[float, float]] = []
    open_at: float | None = None
    for t, kind, t_end in rows:
        if kind in VPN_UP:
            if open_at is not None:
                out.append((open_at, t))
                open_at = None
        elif kind == "pia_down" and t_end is not None:
            out.append((t, t_end))
        elif open_at is None:
            open_at = t
    if open_at is not None:
        out.append((open_at, p.end))
    return merged(out)


def restarts(conn: sqlite3.Connection, p: Period) -> dict[str, tuple]:
    """Per day, the samples whose boot id differs from the sample before (the first of the period is
    compared with the last before it, from up to an hour earlier)."""
    return per_day(
        conn,
        f"SELECT {_day_sql('t')}, COUNT(*) FROM (SELECT t, boot_id, LAG(boot_id) OVER (ORDER BY t) AS before"
        " FROM gw_samples WHERE t >= ? AND t < ?) WHERE t >= ? AND boot_id <> before GROUP BY 1",
        (p.start - 3600, p.end, p.start),
    )


# (ledger) a change row that says the routing and the load were unchanged (design decision 136). An older
# apply row has no word for its load and is never counted. json_valid first: json_extract fails on text
# that is not JSON
_CHANGED_NOTHING = (
    "CASE WHEN json_valid(detail) THEN json_extract(detail, '$.routing') IS 'unchanged'"
    " AND json_extract(detail, '$.load') IS 'unchanged' ELSE 0 END"
)


def days(conn: sqlite3.Connection, p: Period) -> Section:
    have = tables(conn)
    cond = "t >= ? AND t < ?"
    parts = {
        "verify": f"SELECT {_day_sql('t')}, COUNT(*), SUM(ok = 0) FROM verify WHERE {cond} GROUP BY 1",
        "ingest_runs": (
            f"SELECT {_day_sql('t')}, COUNT(*), SUM(warnings IS NOT NULL AND warnings NOT IN ('', '[]'))"
            f" FROM ingest_runs WHERE {cond} GROUP BY 1"
        ),
        "changes": (
            f"SELECT {_day_sql('t')}, SUM(kind = 'apply'), SUM(kind = 'apply' AND {_CHANGED_NOTHING}),"
            f" COUNT(*) FROM changes WHERE {cond} GROUP BY 1"
        ),
    }
    found = {t: per_day(conn, sql, p.args) for t, sql in parts.items() if t in have}
    boots = restarts(conn, p) if "gw_samples" in have else {}
    uplink = minutes_by_day(silent_uplink(conn, p), p.days) if "changes" in have else {}
    vpn = minutes_by_day(vpn_outages(conn, p), p.days) if "changes" in have and p.uplink == "vpn" else {}
    columns = ["day", "checks", "failed", "ingest runs", "with warnings", "applies", "changed nothing"]
    columns += ["ledger rows"]
    columns += ["restarts", "minutes without the uplink"] + (["minutes without the VPN"] if vpn else [])
    rows = []
    for day in p.days:
        checks, ingest, ledger_ = (
            found.get(t, {}).get(day, (0,) * width) for t, width in zip(parts, (2, 2, 3), strict=True)
        )
        row = (day, *checks, *ingest, *ledger_, *boots.get(day, (0,)), uplink.get(day, 0))
        rows.append(row + ((vpn.get(day, 0),) if vpn else ()))
    rows = rows if any(any(r[1:]) for r in rows) else []
    return Section("days", "what each day held", tuple(columns), rows)


# ---- checks, ingest, ledger -----------------------------------------------------------------------------


def checks(conn: sqlite3.Connection, p: Period) -> Section:
    seen: dict[tuple[str, str], list] = {}
    for t, raw in conn.execute(
        "SELECT t, failures FROM verify WHERE t >= ? AND t < ? AND ok = 0 ORDER BY t", p.args
    ):
        try:
            lines = json.loads(raw or "[]")
        except ValueError:
            lines = []
        for line in lines if isinstance(lines, list) else []:
            m = _FAILURE.match(line) if isinstance(line, str) else None
            level, name = (m.group(1), m.group(2)) if m else ("FAIL", "(not readable)")
            hit = seen.setdefault((name, level), [0, t, t])
            hit[0] += 1
            hit[2] = t
    rows = [(name, level, n, at(a), at(b)) for (name, level), (n, a, b) in sorted(seen.items())]
    return Section(
        "checks", "the checks that failed or warned", ("check", "level", "times", "first", "last"), rows
    )


def ingest(conn: sqlite3.Connection, p: Period) -> Section:
    runs = conn.execute(
        "SELECT t, stats, warnings FROM ingest_runs WHERE t >= ? AND t < ? ORDER BY t", p.args
    ).fetchall()
    if not runs:
        return Section("ingest", "the hourly ingest's runs", ())
    pcaps = 0
    for _, stats, _ in runs:
        with contextlib.suppress(ValueError, TypeError, AttributeError):  # a row this code did not write
            pcaps += int((json.loads(stats or "{}") or {}).get("pcaps") or 0)
    flagged = sum(1 for _, _, w in runs if w not in (None, "", "[]"))
    longest = max((b[0] - a[0] for a, b in itertools.pairwise(runs)), default=0)
    columns = ("runs", "with warnings", "longest gap between runs (min)", "capture files read")
    return Section(
        "ingest", "the hourly ingest's runs", columns, [(len(runs), flagged, round(longest / 60, 1), pcaps)]
    )


def ledger_rows(conn: sqlite3.Connection, p: Period) -> Section:
    kinds = conn.execute(
        "SELECT kind, COUNT(*) FROM changes WHERE t >= ? AND t < ? GROUP BY kind ORDER BY 2 DESC, 1", p.args
    ).fetchall()
    rows = [(kind, n, "yes" if kind in ROUTINE else "no") for kind, n in kinds]
    odd = conn.execute(
        f"SELECT t, kind, source, subject FROM changes WHERE t >= ? AND t < ? AND kind NOT IN"
        f" ({','.join('?' * len(ROUTINE))}) ORDER BY t, id",
        (*p.args, *ROUTINE),
    ).fetchall()
    notes = [f"Rows whose kind is not routine: {len(odd)}."] if odd else []
    if not p.names and any(k.startswith(TV_PORT) for _, k, _, _ in odd):
        notes.append("Rows of the TV's own port are counted above and listed only with --names.")
        odd = [row for row in odd if not row[1].startswith(TV_PORT)]
    for t, kind, source, subject in odd:
        notes.append(f"  {at(t)}  {kind} ({source})" + (f"  {subject}" if p.names and subject else ""))
    return Section("ledger", "the change ledger's rows by kind", ("kind", "rows", "routine"), rows, notes)


# ---- walls and counts -----------------------------------------------------------------------------------


def counter_deltas(conn: sqlite3.Connection, p: Period, like: str = "%") -> list[tuple[str, str, int, int]]:
    """(rule, day, packets, bytes) the firewall's counters moved by on each day, for the rules that match
    `like`. A counter is cumulative: a delta is the difference of two snapshots of one rule, belongs to the
    day of the later one, and where the count fell (a reload) is the new count itself. Two nft rules may
    share a comment, so the snapshots are summed per rule and time first. The delta of the first snapshot
    in the period reaches back to the last one before it."""
    before = conn.execute("SELECT MAX(t) FROM fw_counters WHERE t < ?", (p.start,)).fetchone()[0]
    return conn.execute(
        "WITH snap AS (SELECT rule, t, SUM(COALESCE(packets, 0)) AS p, SUM(COALESCE(bytes, 0)) AS b"
        " FROM fw_counters WHERE t >= ? AND t < ? AND rule LIKE ? GROUP BY rule, t),"
        " d AS (SELECT rule, t, p, b, LAG(p) OVER w AS pp, LAG(b) OVER w AS pb FROM snap"
        " WINDOW w AS (PARTITION BY rule ORDER BY t))"
        f" SELECT rule, {_day_sql('t')}, SUM(CASE WHEN p >= pp THEN p - pp ELSE p END),"
        " SUM(CASE WHEN b >= pb THEN b - pb ELSE b END) FROM d WHERE t >= ? AND pp IS NOT NULL GROUP BY 1, 2",
        (p.start if before is None else before, p.end, like, p.start),
    ).fetchall()


def refusing(rule: str) -> bool:
    """Whether a counter belongs to a rule that refuses (a wall) and not to one that only counts."""
    from tvgw import walls

    return rule.startswith(tuple(k.comment for k in walls.KINDS if k.comment) + EXTRA_REFUSING)


def wall_counts(conn: sqlite3.Connection, p: Period) -> Section:
    totals: dict[str, list] = {}
    for rule, day, packets, nbytes in counter_deltas(conn, p):
        if packets > 0:
            hit = totals.setdefault(rule, [0, 0, {}])
            hit[0] += packets
            hit[1] += nbytes
            hit[2][day] = packets
    ranked = sorted(totals.items(), key=lambda kv: (-kv[1][0], kv[0]))
    rows = [
        (rule, "refusing" if refusing(rule) else "counting", n, b, len(by)) for rule, (n, b, by) in ranked
    ]
    notes = [
        f"{rule}, per day: " + ", ".join(f"{day} {n}" for day, n in sorted(by.items()))
        for rule, (_, _, by) in ranked[:TOP_WALLS]
    ]
    columns = ("rule", "kind", "packets", "bytes", "days it moved")
    return Section("walls", "the firewall's counters that moved", columns, rows, notes)


def counts(conn: sqlite3.Connection, p: Period) -> Section:
    """The address gate, name binding, the made-up-address shadow and the attention count, one row for
    each day and series that counted above zero, and for each count the days it did and since when."""
    have = tables(conn)
    found: dict[str, dict[tuple[str, str], int]] = {}
    since: dict[str, float | None] = {}

    def series_from_table(label: str, table: str, series: str, extra: str = "") -> None:
        if table not in have:
            return
        sql = f"SELECT {_day_sql('t')}, {series}, COUNT(*) FROM {table} WHERE t >= ? AND t < ? GROUP BY 1, 2"
        for day, name, n in conn.execute(sql, p.args):
            found.setdefault(label, {})[(day, name)] = n
        first = conn.execute(f"SELECT MIN(t) FROM {table}").fetchone()[0]
        since[label] = min((x for x in (since.get(label), first) if x is not None), default=None)

    def series_from_counters(label: str, like: str, prefix: str) -> None:
        if "fw_counters" not in have:
            return
        for rule, day, packets, _ in counter_deltas(conn, p, like):
            if packets > 0:
                found.setdefault(label, {})[(day, rule.removeprefix(prefix))] = packets
        since[label] = conn.execute("SELECT MIN(t) FROM fw_counters WHERE rule LIKE ?", (like,)).fetchone()[0]

    series_from_table("address gate", "gate", "'gate'")
    series_from_table("address gate", "gate_inpath", "'in-path'")
    series_from_counters("name binding", "names: %", "names: ")
    series_from_counters("mint shadow", "in-path: mint: %", "in-path: mint: ")
    series_from_table("attention", "attention", "state")
    rows = sorted((day, label, name, n) for label, by in found.items() for (day, name), n in by.items())
    notes = [
        f"{label}: above zero on {len({d for d, _ in by})} of {len(p.days)} days; in the record since"
        f" {day_of(since[label])}."
        for label, by in sorted(found.items())
        if since.get(label)
    ]
    if p.names and "attention" in have:
        notes += attention_destinations(conn, p)
    return Section("counts", "what each count counted, per day", ("day", "count", "series", "n"), rows, notes)


def attention_destinations(conn: sqlite3.Connection, p: Period) -> list[str]:
    """The destinations the attention count counted most, with the name of the newest hello to the address."""
    top = conn.execute(
        "SELECT dst, dport, COUNT(*) FROM attention WHERE t >= ? AND t < ? GROUP BY dst, dport"
        " ORDER BY 3 DESC, 1, 2 LIMIT ?",
        (*p.args, TOP_ATTENTION),
    ).fetchall()
    out = [f"The {len(top)} largest destinations of the attention count:"] if top else []
    for dst, dport, n in top:
        name = conn.execute("SELECT sni FROM tls WHERE dst = ? ORDER BY t DESC LIMIT 1", (dst,)).fetchone()
        out.append(f"  {n:>6}  {name[0] if name else '(no name)'}  {dst}:{dport}")
    return out


# ---- budget ----------------------------------------------------------------------------------------------


def budget_days(conn: sqlite3.Connection, p: Period) -> Section:
    from tvgw import budget

    stored = budget.load(conn)
    title = "the upload budget and the days it was exceeded"
    if p.profile is None:
        return Section("budget", title, notes=[] if stored is None else [f"Stored state: {stored['state']}."])
    rep = budget.report(conn, p.start, p.end, p.profile, p.upload_ceiling)
    over = Counter(day_of(e["hour"]) for e in rep["events"] + rep["late"])
    if stored is None and not over:
        return Section("budget", title)
    notes = [f"Ceiling {rep['ceiling']} bytes net per destination-hour, from {rep['source']}."]
    if stored is not None:
        notes.insert(0, f"Stored state: {stored['state']}.")
    return Section(
        "budget", title, ("day", "destination-hours over the ceiling"), sorted(over.items()), notes
    )


# ---- lookups ---------------------------------------------------------------------------------------------


def lookups(conn: sqlite3.Connection, p: Period) -> Section:
    title = "lookups asked and refused"
    perday = conn.execute(
        f"SELECT {_day_sql('t')}, COUNT(*), SUM(blocked = 1) FROM dns WHERE t >= ? AND t < ? GROUP BY 1",
        p.args,
    ).fetchall()
    if not perday:
        return Section("lookups", title)
    rows = [(day, n, refused or 0) for day, n, refused in perday]
    reasons = conn.execute(
        "SELECT COALESCE(reason, '(none)'), COUNT(*) FROM dns WHERE t >= ? AND t < ? AND blocked = 1"
        " GROUP BY 1 ORDER BY 2 DESC, 1",
        p.args,
    ).fetchall()
    notes = ["Refusals by reason: " + (", ".join(f"{r} {n}" for r, n in reasons) or "none") + "."]
    storms = conn.execute(
        "SELECT qname, COUNT(*) FROM dns WHERE t >= ? AND t < ? AND blocked = 1 GROUP BY qname"
        " HAVING COUNT(*) > ? ORDER BY 2 DESC, 1",
        (*p.args, RETRY_NAMES),
    ).fetchall()
    notes.append(f"Names refused more than {RETRY_NAMES} times: {len(storms)}.")
    if "hosts" in tables(conn):
        new = conn.execute(
            "SELECT COUNT(*) FROM hosts WHERE first_seen >= ? AND first_seen < ?", p.args
        ).fetchone()[0]
        notes.append(f"New names first seen in the period: {new}.")
    flipped = conn.execute(
        "SELECT qname FROM dns WHERE t >= ? AND t < ? GROUP BY qname"
        " HAVING SUM(blocked = 1) > 0 AND SUM(blocked = 0) > 0 ORDER BY 1",
        p.args,
    ).fetchall()
    notes.append(f"Names that were both refused and answered: {len(flipped)}.")
    notes.append(must_allow_note(conn, p))
    if p.names:
        top = conn.execute(
            "SELECT qname, COUNT(*) FROM dns WHERE t >= ? AND t < ? AND blocked = 1 GROUP BY qname"
            " ORDER BY 2 DESC, 1 LIMIT ?",
            (*p.args, TOP_REFUSED),
        ).fetchall()
        notes += name_list(f"The {len(top)} most refused names:", top)
        notes += name_list(f"Names refused more than {RETRY_NAMES} times:", storms)
        notes += name_list("Names that were both refused and answered:", [(q, None) for (q,) in flipped])
    return Section("lookups", title, ("day", "asked", "refused"), rows, notes)


def name_list(head: str, pairs: list[tuple]) -> list[str]:
    """A heading and one line for each (name, count); a count of None is a name alone."""
    lines = [f"  {name}" if n is None else f"  {n:>6}  {name}" for name, n in pairs]
    return [head, *lines] if lines else []


def must_allow_note(conn: sqlite3.Connection, p: Period) -> str:
    """Whether a name the profile says the TV needs was refused, in words either way."""
    if p.profile is None:
        return "Must-allow names: not checked, no profile was read."
    hosts = [h.lower() for h in p.profile.must_allow]
    refused = conn.execute(
        f"SELECT LOWER(qname), COUNT(*) FROM dns WHERE t >= ? AND t < ? AND blocked = 1 AND LOWER(qname) IN"
        f" ({','.join('?' * len(hosts))}) GROUP BY 1 ORDER BY 1",
        (*p.args, *hosts),
    ).fetchall()
    if not refused:
        return "Must-allow names refused: none."
    said = f"Must-allow names refused: {len(refused)} ({sum(n for _, n in refused)} lookups)"
    return f"{said}: " + ", ".join(name for name, _ in refused) + "." if p.names else f"{said}."


# ---- said ------------------------------------------------------------------------------------------------


def daily_files(p: Period) -> Iterator[tuple[str, dict]]:
    """(day, the hourly report's daily JSON) for the days of the period that have a readable file."""
    for day in p.days:
        try:
            with open(os.path.join(p.reports_dir, "daily", f"{day}.json"), encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            yield day, data


def said(conn: sqlite3.Connection, p: Period) -> Section:
    from tvgw import plain

    held = per_day(
        conn,
        f"SELECT {_day_sql('t')}, COUNT(*), SUM(ok = 0) FROM verify WHERE t >= ? AND t < ? GROUP BY 1",
        p.args,
    )
    rows, raised, notes = [], [], []
    for day, data in daily_files(p):
        lines = [str(x).strip() for x in data.get("plain") or [] if isinstance(x, str)]
        first = next(
            (x.removeprefix("Protection:").strip() for x in lines if x.startswith("Protection:")), ""
        )
        action = next((x for x in lines if x.startswith("Action:")), "")
        asked = bool(action) and action != f"Action: {plain.NOTHING}"
        fw = data.get("firewall") if isinstance(data.get("firewall"), dict) else {}
        runs, failed = held.get(day, (0, 0))
        rows.append(
            (day, first, fw.get("runs", 0), fw.get("failed", 0), runs, failed, "yes" if asked else "no")
        )
        if asked:
            raised.append(day)
            if p.names:
                notes.append(f"  {day}  {action}")
    if raised:
        notes.insert(
            0, f"Days an action line was raised: {len(raised)} of {len(rows)}: " + ", ".join(raised) + "."
        )
    columns = (
        "day",
        "the brief's first line said",
        "checks (brief)",
        "failed (brief)",
        "checks (store)",
        "failed (store)",
        "action raised",
    )
    return Section(
        "said", "what the brief's first line said against what the checks held", columns, rows, notes
    )


# ---- tv --------------------------------------------------------------------------------------------------


def tv(conn: sqlite3.Connection, p: Period) -> Section:
    title = "the live reading's rows, gaps and hours"
    found = conn.execute(
        f"SELECT {_day_sql('t')}, kind, COUNT(*) FROM tv_events WHERE t >= ? AND t < ? GROUP BY 1, 2", p.args
    ).fetchall()
    if not found:
        return Section("tv", title)
    kinds = sorted({k for _, k, _ in found})
    gaps = [
        (a, b)
        for a, b in conn.execute(
            "SELECT before, t FROM (SELECT t, LAG(t) OVER (ORDER BY t) AS before FROM tv_events"
            " WHERE kind = 'alive' AND t >= ? AND t < ?) WHERE t - before > ?",
            (*p.args, GAP),
        )
    ]
    if not p.names:
        # a reading that beats while the TV is on is its hours per day, and the minutes it was silent are the
        # same number from the other side: without names there is one row for the period and a count of gaps
        totals = Counter()
        for _, kind, n in found:
            totals[kind] += n
        notes = [f"The live reading was silent for more than 25 minutes {len(gaps)} times."]
        return Section("tv", title, ("kind", "rows"), [(k, totals[k]) for k in kinds], notes)
    by = {(d, k): n for d, k, n in found}
    rows = [(day, *(by.get((day, k), 0) for k in kinds)) for day in p.days]
    total = round(sum(b - a for a, b in gaps) / 60)
    notes = [
        f"The live reading was silent for more than 25 minutes {len(gaps)} times, {total} minutes in all.",
        *(f"  {at(a)} to {at(b)}  {round((b - a) / 60)} min" for a, b in gaps),
    ]
    hours = hours_by_state(conn, p)
    states = sorted({s for h in hours.values() for s in h})
    columns = ("day", *kinds, *(f"{s} (h)" for s in states))
    rows = [(*r, *(round(hours.get(r[0], {}).get(s, 0) / 3600, 1) for s in states)) for r in rows]
    return Section("tv", title, columns, rows, notes)


def hours_by_state(conn: sqlite3.Connection, p: Period) -> dict[str, dict[str, float]]:
    """Seconds per local day in each power state. A state holds from its `power` row to the next; a `conn`
    row that says the reading went down makes the time after it `no reading` until the next `power` row. The
    state at the period's start is the newest row before it, and the count stops at the newest reading."""
    last = conn.execute("SELECT MAX(t) FROM tv_events").fetchone()[0]
    stop = min(p.end, last) if last else p.start
    state, spans = "no reading", []
    earlier = conn.execute(
        "SELECT kind, value FROM tv_events WHERE (kind = 'power' OR (kind = 'conn' AND value = 'down'))"
        " AND t < ? ORDER BY t DESC, id DESC LIMIT 1",
        (p.start,),
    ).fetchone()
    if earlier and earlier[0] == "power":
        state = earlier[1]
    mark = p.start
    rows = conn.execute(
        "SELECT t, kind, value FROM tv_events WHERE kind IN ('power', 'conn') AND t >= ? AND t < ?"
        " ORDER BY t, id",
        (p.start, stop),
    )
    for t, kind, value in rows:
        new = value if kind == "power" else "no reading" if value == "down" else state
        spans.append((mark, t, state))
        state, mark = new, t
    spans.append((mark, stop, state))
    out: dict[str, dict[str, float]] = {}
    for a, b, name in spans:
        for day in p.days:
            lo = max(a, midnight(day))
            hi = min(b, midnight((date.fromisoformat(day) + timedelta(days=1)).isoformat()))
            if hi > lo:
                out.setdefault(day, {}).setdefault(name or "no reading", 0.0)
                out[day][name or "no reading"] += hi - lo
    return out


# ---- host ------------------------------------------------------------------------------------------------


def host(conn: sqlite3.Connection, p: Period) -> Section:
    from tvgw import updates

    title = "the gateway's own health, restarts and updates"
    health = per_day(
        conn,
        f"SELECT {_day_sql('t')}, MIN(wlan_signal), MAX(100.0 * ct_count / NULLIF(ct_max, 0)), SUM(drops),"
        " MAX(soc_temp), MIN(mem_avail_pct), SUM(t - before > ?)"
        " FROM (SELECT t, wlan_signal, ct_count, ct_max, soc_temp, mem_avail_pct, before,"
        " CASE WHEN ct_drop IS NULL OR earlier IS NULL THEN 0 WHEN ct_drop >= earlier THEN ct_drop - earlier"
        " ELSE ct_drop END AS drops FROM (SELECT t, wlan_signal, ct_count, ct_max, ct_drop, soc_temp,"
        " mem_avail_pct, LAG(t) OVER (ORDER BY t) AS before, LAG(ct_drop) OVER (ORDER BY t) AS earlier"
        " FROM gw_samples WHERE t >= ? AND t < ?)) WHERE t >= ? GROUP BY 1",
        (GAP, p.start - 3600, p.end, p.start),
        zero=False,
    )
    boots = restarts(conn, p)
    notes = []
    waiting = updates.load_system(conn)
    if waiting:
        notes.append(
            f"Updates waiting at the last check: {waiting.get('waiting', 0)},"
            f" {waiting.get('security', 0)} of them for security."
        )
    ran = Counter(
        str(r.get("result") or r.get("trigger") or "run")
        for r in updates.load_runs(conn)
        if isinstance(r.get("t"), int | float) and p.start <= r["t"] < p.end
    )
    if ran:
        notes.append(
            f"Update runs in the period: {sum(ran.values())} ("
            + ", ".join(f"{k} {n}" for k, n in sorted(ran.items()))
            + ")."
        )
    rows = [(day, *boots.get(day, (0,)), *health[day]) for day in p.days if day in health]
    columns = (
        "day", "restarts", "Wi-Fi signal, worst (dBm)", "connection table, fullest (%)", "connection drops",
        "temperature, highest (C)", "memory free, lowest (%)", "sample gaps over 25 min",
    )  # fmt: skip
    return Section(
        "host",
        title,
        columns,
        [tuple(round(x, 1) if isinstance(x, float) else x for x in r) for r in rows],
        notes,
    )


# ---- the command -----------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Spec:
    name: str
    run: Callable[[sqlite3.Connection, Period], Section]
    needs: tuple[str, ...]  # the tables without which the section has nothing to say
    title: str


SPECS = (
    Spec("days", days, (), "what each day held"),
    Spec("checks", checks, ("verify",), "the checks that failed or warned"),
    Spec("ingest", ingest, ("ingest_runs",), "the hourly ingest's runs"),
    Spec("ledger", ledger_rows, ("changes",), "the change ledger's rows by kind"),
    Spec("walls", wall_counts, ("fw_counters",), "the firewall's counters that moved"),
    Spec("counts", counts, (), "what each count counted, per day"),
    Spec("budget", budget_days, ("flows", "meta"), "the upload budget and the days it was exceeded"),
    Spec("lookups", lookups, ("dns",), "lookups asked and refused"),
    Spec("said", said, ("verify",), "what the brief's first line said against what the checks held"),
    Spec("tv", tv, ("tv_events",), "the live reading's rows, gaps and hours"),
    Spec("host", host, ("gw_samples",), "the gateway's own health, restarts and updates"),
)
NAMES = tuple(s.name for s in SPECS)


def period_for(
    conn: sqlite3.Connection,
    now: float,
    days_back: int | None = None,
    since: str | None = None,
    until: str | None = None,
) -> tuple[float, float]:
    """[start, end) from the options. `since` and `until` are local days: the period begins at the start of
    `since` and ends at the end of `until`. With neither, it is the last `days_back` (30) local days, the
    last of them the day of the newest row, which it ends just after."""
    last = newest(conn)
    top = now if last is None else last
    end = midnight((date.fromisoformat(until) + timedelta(days=1)).isoformat()) if until else top + 1
    if since:
        return midnight(since), end
    first = date.fromtimestamp(end - 1e-6) - timedelta(days=(days_back or DEFAULT_DAYS) - 1)
    return midnight(first.isoformat()), end


def run(conn: sqlite3.Connection, p: Period, only: list[str] | None = None) -> list[Section]:
    """The sections asked for (all by default), in their usual order. One whose tables are missing is empty,
    and so is one that cannot ask: a store cut short must not cost the rest."""
    have = tables(conn)
    out = []
    for spec in SPECS:
        if only and spec.name not in only:
            continue
        empty = Section(spec.name, spec.title)
        out.append(spec.run(conn, p) if set(spec.needs) <= have else empty)
    return out
