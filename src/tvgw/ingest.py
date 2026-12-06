"""Incremental ingest of every source into the store. Idempotent; takes a lock; run hourly.

Sources (see each function): conntrack flows, AdGuard's query log, finished pcaps (via tshark), the
nginx URL-filter log, the hourly TV-state readings, the kernel unexpected-port log and our own
policy files (recorded as rule history). Then the `hosts` dimension is refreshed, (listguard) the
subscribed lists are read against the TV's own rules (`listguard.run`), and old rows pruned. Each
source is its own transaction: one broken source neither stops the others nor rolls them back, and the
lock is never held for long. Everything that touches the outside world (files,
tshark, journalctl) is a parameter so the logic is testable without a gateway.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import signal
import sqlite3
import subprocess
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import asdict, dataclass, field

from tvgw import (
    activity,
    adguard,
    attention,
    budget,
    conntrack,
    db,
    flowlog,
    forget,
    gfts,
    ledger,
    lgkeys,
    listguard,
    minimize,
    namebound,
    onscreen,
    pcaps,
    threats,
    tshark,
)
from tvgw.config import Settings, decisions_days
from tvgw.logtail import TailState, read_new_lines, renamed_away
from tvgw.names import is_local_address, is_public_name, normalize
from tvgw.profile import Profile

# (acr) adport; (inpath) gate_inpath, read every hour and empty unless DNSGATE_FILL=inpath
SOURCES = ("flows", "dns", "pcaps", "gfts", "tvstate", "oddport", "gate", "adport", "gate_inpath", "rules")
BATCH = 10_000  # lines per transaction: bounds memory and the write lock however long the backlog
OPTIONAL_SOURCES = (
    "tvstate",
    "onscreen",
    "tvlive",
)  # the LAN-API history exists only for profiles with a reader;
# (depth) the on-screen record only once the owner has answered
PCAP_MAX_ATTEMPTS = 24  # failures, counted once per clock hour: a day to fix the cause before giving up
PCAP_BUDGET = (
    20 * 60
)  # seconds of tshark per run: the unit allows 45 min; tvcheck and the reports need the rest
PCAP_HEADER = 24  # bytes of a pcap global header: a shorter file was never a capture
SYN_CHECK = 20  # connection attempts to :443 in one file that must have produced at least one hello
# (bounds) a pcap's `pcaps_done.error` while tshark reads it, committed before tshark starts; a run that
# finds one left over knows that read never ended, and says so with STOPPED
IN_PROGRESS = "in progress"
STOPPED = "the run stopped while reading it"
# (bounds) seconds one step may run before its clock stops it: the longest whole run on the reference
# took 40 s (the mean is under a second). The pcaps step has its own budget, and may start a tshark run
# just before the budget ends
STEP_LIMIT = 300.0
STEP_LIMITS = {"pcaps": PCAP_BUDGET + tshark.TIMEOUT}
# (bounds) meta: the lookups from another address on the TV's side the last run that saw any counted,
# `{t, lookups, addresses}`, counts only (verify's `tv_side_others` reads it)
OTHERS_KEY = "dns_other_clients"
# (design decision 113) seconds: a session of the live reading whose first `conn` event after an hourly
# reading that found no TV came later than this answered the session's pings after the reading failed
ANSWERED_AFTER = 60.0


class SourceMissing(Exception):
    """A source's input (a log, the pcap directory) does not exist: not read, which is not empty."""


class SourceSkipped(Exception):
    """A source whose input exists but of which nothing could be read this run (the pcaps, when it
    cannot be told which file the capture is writing or every pending file failed): it has warned why,
    and the run must not stamp it as read."""


class StepTimeout(BaseException):
    """(bounds) A step ran past its clock. A BaseException, so no `except Exception` inside a step can
    take it for a failure of its own and carry on: only `run()`'s step catches it."""


class _Clock:
    """(bounds) The run's clock for its steps: one SIGALRM timer, armed for one step at a time and
    cleared when that step ends, however it ends. Only the main thread receives a signal, so off it (no
    caller of `run` does that) the steps run without a clock. `restore()` puts back the handler that was
    there before `install()`."""

    def __init__(self) -> None:
        self.step: str | None = None  # the step the timer is armed for; None between steps
        self.installed = False
        self.before: Callable | int | None = None

    def install(self) -> None:
        if threading.current_thread() is threading.main_thread():
            self.before = signal.signal(signal.SIGALRM, self._expired)
            self.installed = True

    def restore(self) -> None:
        if self.installed:  # every step cleared its own timer as it ended
            signal.signal(signal.SIGALRM, signal.SIG_DFL if self.before is None else self.before)
            self.installed = False

    def _expired(self, signum: int, frame: object) -> None:
        if self.step is not None:  # a signal handled after its step ended stops nothing
            raise StepTimeout(self.step)

    @contextlib.contextmanager
    def on(self, name: str, seconds: float) -> Iterator[None]:
        """`name`'s clock, `seconds` long, for the block; no clock before `install()` or off the main
        thread."""
        if not self.installed:
            yield
            return
        self.step = name
        signal.setitimer(signal.ITIMER_REAL, seconds)
        try:
            yield
        finally:
            self.step = None
            signal.setitimer(signal.ITIMER_REAL, 0)


@dataclass
class Stats:
    flows: int = 0
    dns: int = 0
    pcaps: int = 0
    tls: int = 0
    http: int = 0
    lanprobe: int = 0
    gfts: int = 0
    tvstate: int = 0
    oddport: int = 0
    gate: int = 0
    adport: int = 0  # (acr)
    gate_inpath: int = 0  # (inpath)
    answer_ip: int = 0  # (namebound) stored lookups the backfill read this run
    attention: int = 0  # (attention) design decision 69
    rules_added: int = 0
    rules_removed: int = 0
    hosts: int = 0
    pruned: int = 0
    seconds: float = 0.0
    warnings: list[str] = field(default_factory=list)
    # (design decision 113) plain counted sentences of what the run did that is no warning, kept with its
    # counts in `ingest_runs.stats`: no time, no app
    notes: list[str] = field(default_factory=list)

    def summary(self) -> str:
        return (
            f"+{self.flows} flows, +{self.dns} dns, +{self.pcaps} pcaps ({self.tls} tls, {self.http} http, "
            f"{self.lanprobe} lan probes), +{self.gfts} gfts, +{self.tvstate} tvstate, "
            f"+{self.oddport} oddport, "
            f"rules +{self.rules_added}/-{self.rules_removed}, {self.hosts} hosts touched, "
            f"pruned {self.pruned}, {self.seconds:.1f}s"
            + (f"; {len(self.warnings)} warning(s)" if self.warnings else "")
        )


# ---- tail state persisted in the store ------------------------------------------------
def _state(conn: sqlite3.Connection, source: str) -> TailState:
    row = conn.execute(
        "SELECT inode, offset, head, rotated FROM ingest_state WHERE source=?", (source,)
    ).fetchone()
    return TailState(row[0], row[1], bytes(row[2] or b""), rotated=row[3]) if row else TailState()


def _save_state(conn: sqlite3.Connection, source: str, st: TailState, last_t: float | None = None) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO ingest_state(source, inode, offset, last_t, head, rotated)"
        " VALUES (?,?,?,?,?,?)",
        (source, st.inode, st.offset, last_t if last_t is not None else time.time(), st.head, st.rotated),
    )


def _tail(
    conn: sqlite3.Connection,
    source: str,
    path: str,
    insert: Callable[[list[str]], int],
    warn: Callable[[str], None],
) -> int:
    """Feed `insert` the new lines of `path`, BATCH at a time, each batch committed together with the
    cursor that covers it: rows and cursor land as one (exactly once), a run that dies loses only the
    batch in flight, and the lock is held per batch rather than per backlog. A log renamed away whose
    successor its writer has not created yet is read from `path.1`, not missing. Returns the rows
    stored."""
    st = _state(conn, source)
    if not os.path.exists(path) and not renamed_away(path, st):
        raise SourceMissing(path)
    n = 0
    while True:
        lines, st = read_new_lines(path, st, BATCH)
        if st.gap:
            warn(
                f"{source}: log rotated or truncated since the last run"
                " and the lines written before it could not be recovered"
            )
        if st.inode is not None:
            _save_state(conn, source, st)
        n += insert(lines)
        conn.commit()
        if len(lines) < BATCH:
            return n


# ---- sources ----------------------------------------------------------------------------
def ingest_flows(
    conn: sqlite3.Connection,
    s: Settings,
    warn: Callable[[str], None] = print,
    lost_lines: Callable[[str], Iterable[str]] | None = None,
) -> int:
    """conntrack's DESTROY lines for the TV, then whether conntrack lost any: its journal's ENOBUFS lines
    (`_lost_events`, from `journal_flowlog_lines` by default) and the event socket's drop counter that
    `tvgw verify --record` stores (`_event_drops`)."""
    bad = 0

    def insert(lines: list[str]) -> int:
        nonlocal bad
        rows = []
        for line in lines:
            try:
                f = conntrack.parse_flow(line)
            except ValueError:  # a counter SQLite cannot store
                f = None
            if f is None:  # every line of this log is machine-written in one format
                bad += 1
            elif f.src == s.tv_ip:
                rows.append(
                    (
                        f.t_start,
                        f.t_end,
                        f.proto,
                        f.dst,
                        f.dport,
                        f.sport,
                        f.pkts_up,
                        f.bytes_up,
                        f.pkts_down,
                        f.bytes_down,
                        f.state,
                        f.timeout_left,
                    )
                )
        conn.executemany(
            "INSERT INTO flows(t_start,t_end,proto,dst,dport,sport,pkts_up,bytes_up,pkts_down,"
            "bytes_down,state,timeout_left) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            rows,
        )
        return len(rows)

    n = _tail(conn, "flows", s.flows_log, insert, warn)
    if bad:
        warn(f"flows: {bad} malformed line(s) skipped")
    _lost_events(conn, lost_lines or journal_flowlog_lines, warn)
    _event_drops(conn, warn)  # (events)
    return n


def _event_drops(conn: sqlite3.Connection, warn: Callable[[str], None]) -> None:
    """(events) The flow logger's event socket counts every event the kernel could not queue to it,
    and `tvgw verify --record` stores that count every ten minutes (`flowlog.DROPS_RULE`): one
    warning when it grew since the last run, with the number lost. It survives a reboot, which the
    journal's ENOBUFS lines may not. The snapshots are read in the order they were stored (rowid), from
    the one the last check ended on, its cursor in `ingest_state` (`flowlog_drops`, the rowid in
    `offset`); a count lower than the one before is a new socket (the logger restarted) and all of it
    is new. The first check only starts the cursor, and a cursor whose snapshot was pruned starts again
    from the next one, whose count since its socket opened cannot be split."""
    row = conn.execute("SELECT offset FROM ingest_state WHERE source='flowlog_drops'").fetchone()
    cursor = row[0] if row else None
    snaps = conn.execute(
        "SELECT rowid, t, packets FROM fw_counters WHERE rule=? AND rowid >= ? ORDER BY rowid",
        (flowlog.DROPS_RULE, cursor or 0),
    ).fetchall()
    if not snaps:
        # every snapshot from the cursor on was pruned and SQLite reused their rowids: start again
        top = conn.execute("SELECT MAX(rowid), MAX(t) FROM fw_counters WHERE rule=?", (flowlog.DROPS_RULE,))
        newest, newest_t = top.fetchone()
        if cursor is not None and newest is not None and newest < cursor:
            _save_state(conn, "flowlog_drops", TailState(0, newest), last_t=newest_t)
        return
    lost, first, prev = 0, None, snaps[0][2]  # the cursor's snapshot, or the next when it was pruned
    for _rowid, t, packets in snaps[1:]:
        step = packets - prev if packets >= prev else packets
        if step > 0:
            lost += step
            first = t if first is None else first
        prev = packets
    if cursor is not None and lost:
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(first))
        warn(
            f"flows: the flow logger's event socket dropped {lost} event(s) since the last run (first seen"
            f" by tvgw verify at {when}): connections that ended then are not in the store"
        )
    _save_state(conn, "flowlog_drops", TailState(0, snaps[-1][0]), last_t=snaps[-1][1])


def _lost_events(
    conn: sqlite3.Connection, lines_since: Callable[[str], Iterable[str]], warn: Callable[[str], None]
) -> None:
    """When its netlink socket overflows, conntrack drops events and says so on stderr ('We have hit
    ENOBUFS! We are losing events.'), which reaches the unit's journal and not flows.log, and carries
    on: the connections that ended then are missing from a log that reads as whole. Every such line
    since the last check is one warning. The check's cursor (`flowlog`: the time of the last good
    read) moves only when the journal could be read, so a failure raises, the flows step is not
    stamped as read, and the same stretch is checked again next run. The first check only starts
    the cursor: what came before it was ingested without one."""
    now = time.time()
    row = conn.execute("SELECT last_t FROM ingest_state WHERE source='flowlog'").fetchone()
    if row and row[0]:
        lost = []
        for line in lines_since(f"@{int(row[0])}"):
            try:
                t = float(line.split(" ", 1)[0])
            except (ValueError, IndexError):
                continue
            if t > row[0]:  # --since has one-second granularity
                lost.append(t)
        if lost:
            first = time.strftime("%Y-%m-%d %H:%M", time.localtime(min(lost)))
            warn(
                f"flows: conntrack lost events {len(lost)} time(s) since the last run (ENOBUFS, first at"
                f" {first}): connections that ended then are not in the store"
            )
    _save_state(conn, "flowlog", TailState(0, 0), last_t=now)


def _tv_side_other(s: Settings) -> Callable[[object], bool]:
    """(bounds) Whether a query-log client is another address on the TV's side: inside TV_NET, and not
    TV_IP, the gateway's own address there (GW_IP) or the probe's (TV_PROBE_IP), whose lookups are the
    gateway's by design."""
    net = ipaddress.IPv4Network(s.tv_net)
    ours = {s.tv_ip, s.gw_ip, s.tv_probe_ip}

    def other(client: object) -> bool:
        if not isinstance(client, str) or client in ours:
            return False
        try:
            return ipaddress.IPv4Address(client) in net
        except ValueError:
            return False

    return other


def ingest_dns(
    conn: sqlite3.Connection,
    s: Settings,
    warn: Callable[[str], None] = print,
    names: minimize.NameHasher | None = None,  # (record) title-bearing names tagged before insert
) -> int:
    """AdGuard's query log: one `dns` row for each of TV_IP's lookups. A line that is not a record, or
    (bounds) one holding a value SQLite cannot bind, is counted as malformed and skipped, and the
    cursor moves past it. An answer is stored to its first `adguard.ANSWER_RECORDS` records, and the
    lookups whose answer held more are counted. Another address on the TV's side has its lookups
    counted, never stored, and the run's count so far is kept in meta (OTHERS_KEY) with the batch that
    saw them. Each count is one warning a run."""
    bad = cut = elsewhere = 0
    addresses: set[str] = set()  # held for the run's count of them, never stored
    other = _tv_side_other(s)
    tag = names or minimize.NameHasher((), "")
    namebound.mark_start(conn, time.time())  # (namebound) the stored lookups before this are the backfill's

    def insert(lines: list[str]) -> int:
        nonlocal bad, cut, elsewhere
        n, before = 0, elsewhere
        for line in lines:
            try:
                e = adguard.querylog_entry(line)
                if e.get("IP") != s.tv_ip:  # another client's, read no further
                    if other(e.get("IP")):
                        elsewhere += 1
                        addresses.add(e["IP"])
                    continue
                r = adguard.querylog_record(e)
            except ValueError:  # not a record (a torn or NUL-filled line): counted, never fatal to the hour
                bad += 1
                continue
            try:
                answers = tag.answers(r.answers, r.t)  # (record)
                cur = conn.execute(
                    "INSERT INTO dns(t,qname,qtype,answers,blocked,reason,rule,filter_id,upstream,cached,"
                    "elapsed_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        r.t,
                        tag.name(r.qname, r.t),  # (record)
                        r.qtype,
                        answers,
                        int(r.blocked),
                        r.reason,
                        r.rule,
                        r.filter_id,
                        r.upstream,
                        int(r.cached),
                        r.elapsed_ms,
                    ),
                )
            except (OverflowError, ValueError):  # (bounds) unbindable: an id past 64 bits, a lone surrogate
                bad += 1
                continue
            # (namebound) the addresses the answer named, keyed to its row, with its lifetime
            namebound.record(conn, cur.lastrowid, r.t, answers, r.a_ttl)
            cut += r.cut
            n += 1
        if elsewhere > before:
            counted = {"t": time.time(), "lookups": elsewhere, "addresses": len(addresses)}
            db.set_meta(conn, OTHERS_KEY, json.dumps(counted))
        return n

    # state key "adguard" predates this name: renaming it would re-read the whole query log
    n = _tail(conn, "adguard", s.adguard_querylog, insert, warn)
    if bad:
        warn(f"dns: {bad} malformed query-log record(s) skipped")
    if cut:
        warn(f"dns: {cut} answer(s) held more than {adguard.ANSWER_RECORDS} records; cut")
    if elsewhere:
        warn(
            f"dns: {elsewhere} lookup(s) came from {len(addresses)} other address(es) on the TV's side;"
            " they are not in the record"
        )
    return n


def _mark_pcap(
    conn: sqlite3.Connection,
    name: str,
    *,
    tls: int = 0,
    http: int = 0,
    syn443: int = 0,
    error: str | None = None,
    attempts: int = 0,
) -> None:
    """What the store knows about one pcap: read (error NULL), or failed this many times and why."""
    conn.execute(
        "INSERT INTO pcaps_done(name,done_at,tls_rows,http_rows,syn443_rows,error,attempts)"
        " VALUES (?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET done_at=excluded.done_at,"
        " tls_rows=excluded.tls_rows, http_rows=excluded.http_rows, syn443_rows=excluded.syn443_rows,"
        " error=excluded.error, attempts=excluded.attempts",
        (name, time.time(), tls, http, syn443, error, attempts),
    )


def ingest_pcaps(
    conn: sqlite3.Connection,
    s: Settings,
    extract: Callable[[str], list] = tshark.extract,
    warn: Callable[[str], None] = print,
    live: Callable[[str], set[str] | None] | None = None,
    budget: float = PCAP_BUDGET,
    clock: Callable[[], float] = time.monotonic,
    names: minimize.NameHasher | None = None,  # (record) title-bearing names tagged before insert
) -> tuple[int, int, int, int]:
    """Every finished pcap exactly once: a file is finished when no capture process (dumpcap, or
    tcpdump before capture v2) holds it open (`live`, `pcaps.live_files` by default), and when that
    cannot be told nothing is read. A dumpcap ring is read exactly as the tcpdump ring was: the same
    directory, the same `.pcap` format, one file per hour, told finished by /proc, never by name. A
    file tshark
    cannot read is retried on every run, and its failures count once per clock hour: after
    PCAP_MAX_ATTEMPTS of them, a day however often ingest runs (a deploy runs it two or three times),
    it is recorded as unreadable, so one bad file cannot hold the warning line for a week or hide the
    next fault behind it, and a fault a deploy caused cannot use up the day in an afternoon. Files past
    `budget` seconds of wall time wait for the next run, so a backlog of slow files cannot starve
    the steps after this one. Returns (files, tls rows, http rows, lan-probe rows); raises
    SourceSkipped, having warned, when nothing could be read: the live file unknown, or every
    pending file failed. (bounds) A file's attempt is counted and committed before tshark starts
    (IN_PROGRESS), so a read that the process dies in counts as one: a file that killed the job every
    hour used to stop the pcaps and every step after them for 14 days, until retention deleted it. The
    next run records such a read as STOPPED, and says so once the file is given up. A listed file that
    is deleted before or while it is read, as a capture ring deletes its oldest, is overwritten, not
    unreadable: one warning counts them, no attempt is recorded, and the next file is read."""
    if not os.path.isdir(s.pcap_dir):
        raise SourceMissing(s.pcap_dir)
    # the directory is listed before /proc is asked, never after: a file the capture opened in between
    # would be listed but not held, and its first moments (empty, the header still in the writer's
    # buffer) taken for a finished hour and recorded as no capture at all. dumpcap closes the old file
    # before it opens the next, so a rotation in between leaves the old file finished and the new one
    # unlisted, whichever side of the listing the open falls
    listed = set(pcaps.finished(s.pcap_dir, set()))
    held = (live or pcaps.live_files)(s.pcap_dir)
    if held is None:
        warn("pcaps: cannot tell which file the capture is writing (needs /proc and root); skipped this run")
        raise SourceSkipped(s.pcap_dir)
    marks = {
        r[0]: (r[1], r[2] or 0, r[3] or 0.0)
        for r in conn.execute("SELECT name, error, attempts, done_at FROM pcaps_done")
    }
    n_files = n_tls = n_http = n_lan = gave_up = 0
    # (bounds) a read still in progress never ended: the unit's time limit, the memory killer or the step's
    # clock stopped the run inside it. Its attempt was counted when it began, and its hour is kept
    stopped = sorted(name for name, mark in marks.items() if mark[0] == IN_PROGRESS)
    if stopped:
        conn.execute("UPDATE pcaps_done SET error=? WHERE error=?", (STOPPED, IN_PROGRESS))
        conn.commit()
    for name in stopped:
        marks[name] = (STOPPED, *marks[name][1:])
        if marks[name][1] >= PCAP_MAX_ATTEMPTS:
            gave_up += 1
            warn(f"{name}: {STOPPED}; recorded as unreadable after {marks[name][1]} attempts")

    def settled(name: str) -> bool:  # read, or given up on
        mark = marks.get(name)
        return mark is not None and (mark[0] is None or mark[1] >= PCAP_MAX_ATTEMPTS)

    pending = [
        p for p in pcaps.finished(s.pcap_dir, held) if p in listed and not settled(os.path.basename(p))
    ]
    deadline = clock() + budget
    tag = names or minimize.NameHasher((), "")  # (record)
    failed: list[str] = []
    gone = (
        0  # (bounds) listed, then deleted before tshark had read them, as a capture ring deletes its oldest
    )
    for i, path in enumerate(pending):
        if clock() >= deadline:
            warn(f"pcaps: {len(pending) - i} file(s) deferred to the next run (time budget)")
            break
        name = os.path.basename(path)
        mark = marks.get(name)
        attempts = mark[1] if mark else 0
        try:
            size = os.path.getsize(path)
        except FileNotFoundError:  # overwritten, not unreadable: no attempt, and the next file is read
            gone += 1
            continue
        if size < PCAP_HEADER:
            _mark_pcap(conn, name, error=f"not a capture file ({size} bytes)", attempts=PCAP_MAX_ATTEMPTS)
            conn.commit()
            warn(f"{name}: not a capture file ({size} bytes)")
            continue
        counted = attempts
        if mark is None or int(mark[2] // 3600) != int(time.time() // 3600):
            counted += 1  # a second failure in the same hour is the same attempt
        _mark_pcap(conn, name, error=IN_PROGRESS, attempts=counted)  # (bounds) committed before tshark
        conn.commit()
        try:
            rows = extract(path)
        except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as e:
            if not os.path.exists(path):  # deleted while tshark read it: its mark goes with it
                conn.execute("DELETE FROM pcaps_done WHERE name=?", (name,))
                conn.commit()
                gone += 1
                continue
            _mark_pcap(conn, name, error=str(e)[:200], attempts=counted)
            conn.commit()
            if counted >= PCAP_MAX_ATTEMPTS:
                gave_up += 1
                warn(f"{name}: {e}; recorded as unreadable after {counted} attempts")
            else:
                failed.append(f"{name}: {e}")
            continue
        # names and URIs are cut, never rejected: a crafted hello or header keeps its evidence
        # without growing a row without bound
        hellos = [r for r in rows if isinstance(r, tshark.TlsHello) and r.src == s.tv_ip]
        tls = [
            (
                r.t,
                r.dst,
                r.dport,
                r.sport,
                tag.name(r.sni, r.t)[:2000],
                int(r.ech),
                r.ja4,
                r.transport,
                int(r.partial),
            )
            for r in hellos
            if r.sni
        ]
        # (extractor) a hello without a name goes to its own table: every reader of `tls` takes sni
        # for the connection's name, and these have none (or, when partial, none that was captured)
        nameless = [
            (r.t, r.dst, r.dport, r.sport, r.ja4, r.transport, int(r.partial)) for r in hellos if not r.sni
        ]
        # requests to the gateway come from nginx's log, with status and bytes; the pcap copy would
        # count them twice, and the URL-filter hosts are exactly the ones that resolve to the gateway
        http = [
            # (record) the host tagged and the query values cut to their lengths as the settings ask
            (
                r.t,
                tag.name(r.host, r.t)[:2000],
                r.method,
                minimize.minimize_uri(r.uri, s.uri_values)[:2000],
                r.user_agent[:300],
                None,
                None,
                "pcap",
            )
            for r in rows
            if isinstance(r, tshark.HttpRequest) and r.src == s.tv_ip and r.dst != s.gw_ip
        ]
        syns: dict[tuple[int, str, int], tshark.Syn] = {}
        for r in rows:
            if isinstance(r, tshark.Syn) and r.src == s.tv_ip:
                syns.setdefault((r.sport, r.dst, r.dport), r)  # a retransmitted SYN repeats the key
        lan = [
            (r.t, r.dst, "tcp", r.dport)
            for r in syns.values()
            if r.dst != s.gw_ip and is_local_address(r.dst)
        ]
        syn443 = sum(1 for _, _, dport in syns if dport == 443)
        if syn443 >= SYN_CHECK and not hellos:  # (extractor) a nameless hello is a hello too
            # (decision 114) the TV's tries go out unanswered while the home router answers nothing: the
            # ledger as the store holds it now says so, its spool loaded by this run's `changes` step before
            hour = ledger.pcap_hour(name)
            silent = hour is not None and bool(ledger.silences(conn, hour, hour + 3600))
            why = (
                "the home router was not answering then" if silent else "check the capture filter and tshark"
            )
            warn(f"{name}: {syn443} connection attempts to :443 but no TLS hello: {why}")
        conn.executemany(
            "INSERT INTO tls(t,dst,dport,sport,sni,ech,ja4,transport,partial) VALUES (?,?,?,?,?,?,?,?,?)", tls
        )
        conn.executemany(
            "INSERT INTO tls_noname(t,dst,dport,sport,ja4,transport,partial) VALUES (?,?,?,?,?,?,?)",
            nameless,
        )
        conn.executemany(
            "INSERT INTO http(t,host,method,uri,ua,status,bytes,src) VALUES (?,?,?,?,?,?,?,?)", http
        )
        conn.executemany("INSERT INTO lanprobe(t,dst,proto,dport) VALUES (?,?,?,?)", lan)
        _mark_pcap(conn, name, tls=len(tls), http=len(http), syn443=syn443, attempts=attempts)
        conn.commit()  # a long backlog (Pi was off) must not hold the lock for the whole run
        n_files, n_tls, n_http, n_lan = n_files + 1, n_tls + len(tls), n_http + len(http), n_lan + len(lan)
    if gone:
        warn(f"pcaps: {gone} capture file(s) were overwritten before they were read")
    if failed:
        warn(f"{len(failed)} pcap(s) could not be read ({failed[0]}); will retry next run")
    if (failed or gave_up) and not n_files:  # the hours those files cover are unknown, not quiet
        raise SourceSkipped(s.pcap_dir)
    return n_files, n_tls, n_http, n_lan


def deletable_pcaps(conn: sqlite3.Connection) -> set[str]:
    """Names of the pcaps the store has read, or given up on: the ones retention may delete."""
    q = "SELECT name FROM pcaps_done WHERE error IS NULL OR attempts >= ?"
    return {r[0] for r in conn.execute(q, (PCAP_MAX_ATTEMPTS,))}


def ingest_gfts(
    conn: sqlite3.Connection,
    s: Settings,
    warn: Callable[[str], None] = print,
    names: minimize.NameHasher | None = None,  # (record)
) -> int:
    bad = 0
    tag = names or minimize.NameHasher((), "")

    def insert(lines: list[str]) -> int:
        nonlocal bad
        parsed = [gfts.parse_line(line) for line in lines]
        bad += parsed.count(None)  # every line of this log is machine-written in one format
        rows = [  # method NULL for lines written before the log format carried $request_method
            (
                r.t,
                tag.name(r.host, r.t),  # (record)
                r.method,
                minimize.minimize_uri(r.uri, s.uri_values)[:2000],  # (record) biz_code is kept
                r.user_agent[:300],
                r.status,
                r.bytes,
                "gfts",
            )
            for r in parsed
            if r and r.client == s.tv_ip
        ]
        conn.executemany(
            "INSERT INTO http(t,host,method,uri,ua,status,bytes,src) VALUES (?,?,?,?,?,?,?,?)", rows
        )
        return len(rows)

    n = _tail(conn, "gfts", s.gfts_log, insert, warn)
    if bad:
        warn(f"gfts: {bad} malformed line(s) skipped")
    return n


def ingest_tvstate(conn: sqlite3.Connection, s: Settings, warn: Callable[[str], None] = print) -> int:
    def insert(lines: list[str]) -> int:
        rows = [(t, power, app) for t, power, app in map(_history_line, lines) if t is not None and power]
        conn.executemany("INSERT OR REPLACE INTO tvstate(t,power,app) VALUES (?,?,?)", rows)
        return len(rows)

    n = _tail(conn, "tvstate", s.tvcheck_history, insert, warn)
    try:
        with open(s.tvcheck_txt, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return n
    if not lines or not lines[0].startswith("read "):
        return n
    t, _ = _stamped(lines[0][5:])
    if t is None:
        return n
    for ln in lines[1:]:
        k, eq, v = ln.partition(" = ")
        # lgwebos writes 'ERR <type> <msg>' for a key the TV stalled on and an 'info' pseudo-key for
        # the version/power/app reads: those are read errors, not settings
        if not eq or k in ("power", "app", "info") or v.startswith("ERR "):
            continue
        last = conn.execute(
            "SELECT value FROM tvsettings WHERE key=? ORDER BY t DESC LIMIT 1", (k,)
        ).fetchone()
        if not last or last[0] != v:
            conn.execute("INSERT OR IGNORE INTO tvsettings(t,key,value) VALUES (?,?,?)", (t, k, v))
    return n


def ingest_tvlive(
    conn: sqlite3.Connection, s: Settings, warn: Callable[[str], None] = print, now: float | None = None
) -> int:
    """(app in front) The live reading's events (tvlive-events.log, design decision 67) into `tv_events`,
    each line once, at the time the gateway wrote it: beside the hourly readings in `tvstate`, never in
    them, so everything that counts readings counts what it did. A line that is not an event (the
    service's own notes) is skipped. The log's rotated copies past TV_EVENTS_DAYS go first, whether or not
    the log itself is there, and `prune` ages the rows the same way: a gateway that turned the live reading
    off still loses the finer record on time."""
    from tvgw import appfront, tvlive  # here: appfront imports queries, which imports nothing of this

    cutoff = (time.time() if now is None else now) - s.tv_events_days * 86400

    def insert(lines: list[str]) -> int:
        rows = [(e.t, e.kind, e.value, e.detail) for e in map(appfront.parse_event, lines) if e is not None]
        rows = [r for r in rows if r[0] >= cutoff]  # a line already past its retention is not stored
        conn.executemany("INSERT INTO tv_events(t,kind,value,detail) VALUES (?,?,?,?)", rows)
        return len(rows)

    path = os.path.join(s.state_dir, tvlive.EVENTS_FILE)
    _age_rotations(path, cutoff)  # before the tail, which raises SourceMissing when the log is gone
    return _tail(conn, "tvlive", path, insert, warn)


def held_readings(conn: sqlite3.Connection, since: int) -> int:
    """(design decision 113) The `tvstate` rows stored after rowid `since` (this run's) that say
    `unreachable` (`activity.OFF_READING`) while the live reading held a session to the TV, rewritten with
    the session's last power and app before the reading: an hourly reading that could not reach the TV a
    minute into a session was stored as "off". The live service reads the same failed reading from the
    history file, ends its session as a conflict and backs off, which stays; the history file is not
    touched, and rows of earlier runs are not rewritten. Returns the rows rewritten: none on a store from
    before the live reading's table."""
    unreached = conn.execute(
        "SELECT t FROM tvstate WHERE rowid > ? AND power = ?", (since, activity.OFF_READING)
    ).fetchall()
    n = 0
    for (t,) in unreached:
        try:
            held = _held_at(conn, t)
        except sqlite3.OperationalError:  # a store from before the live reading's table (schema 12)
            return 0
        if held is not None:
            conn.execute("UPDATE tvstate SET power = ?, app = ? WHERE t = ?", (*held, t))
            n += 1
    return n


def _held_at(conn: sqlite3.Connection, t: float) -> tuple[str, str | None] | None:
    """(power, app) of the live reading's session that held the TV at `t`, or None: the last `conn` event
    before `t` is `up`, tvlive.CONFLICT_AFTER or more before it; the first one at or after `t`, if any, is
    the session ending in the conflict (`tvlive.CONFLICT`) or comes more than ANSWERED_AFTER after it; and
    the session has a `power` event by `t`. The app is the session's last before `t`, None when it has
    none."""
    from tvgw import tvlive  # here, as ingest_tvlive imports it

    def last(kind: str, a: float, b: float, upto: str) -> str | None:
        """The value of the last `kind` event from `a` up to `b` (`upto`: `<` or `<=`), None for none."""
        row = conn.execute(
            f"SELECT value FROM tv_events WHERE kind = ? AND t >= ? AND t {upto} ?"
            " ORDER BY t DESC, id DESC LIMIT 1",
            (kind, a, b),
        ).fetchone()
        return None if row is None else row[0]

    links = "SELECT t, value, detail FROM tv_events WHERE kind = 'conn'"
    up = conn.execute(f"{links} AND t < ? ORDER BY t DESC, id DESC LIMIT 1", (t,)).fetchone()
    if up is None or up[1] != "up" or t - up[0] < tvlive.CONFLICT_AFTER:
        return None
    end = conn.execute(f"{links} AND t >= ? ORDER BY t, id LIMIT 1", (t,)).fetchone()
    if end is not None and end[0] - t <= ANSWERED_AFTER and (end[1], end[2]) != ("down", tvlive.CONFLICT):
        return None
    power = last("power", up[0], t, "<=")
    return None if power is None else (power, last("app", up[0], t, "<") or None)


def _age_rotations(path: str, cutoff: float) -> None:
    """(app in front) Delete the rotated copies of a log whose newest line is older than `cutoff`: a
    `copytruncate` rotation keeps old second-level events, which must not outlive TV_EVENTS_DAYS. The
    live file is left to the writer; only `.1`, `.2.gz` and the like are touched, by their modification
    time, which is when they were last written."""
    import glob

    for old in glob.glob(f"{path}.*"):
        with contextlib.suppress(OSError):
            if os.path.getmtime(old) < cutoff:
                os.unlink(old)


def ingest_onscreen(conn: sqlite3.Connection, s: Settings, warn: Callable[[str], None] = print) -> int:
    """(depth) The owner's on-screen answers (onscreen.log, design decision 57) into `tvsettings` as
    `onscreen.<setting>`, each line once (the log is tailed like the others), so the brief reads them
    beside the TV's own readings. Every answer is stored, the same answer again included: a yes repeated
    after the TV's software changed is what makes it current again. A line onscreen.parse refuses is
    skipped and counted."""
    bad = 0

    def insert(lines: list[str]) -> int:
        nonlocal bad
        rows = []
        for line in lines:
            c = onscreen.parse(line)
            if c is None:
                bad += bool(line.strip())
                continue
            rows.append((c.t, c.key, c.value))
        conn.executemany("INSERT OR REPLACE INTO tvsettings(t,key,value) VALUES (?,?,?)", rows)
        return len(rows)

    n = _tail(conn, "onscreen", onscreen.log_path(s.state_dir), insert, warn)
    if bad:
        warn(f"onscreen: {bad} line(s) that are not an answer skipped")
    return n


PAIRING_KEY = "lan_api.pairing"  # (W12) as queries.PAIRING_KEY: the one key both sides agree on


def ingest_pairing(conn: sqlite3.Connection, s: Settings, warn: Callable[[str], None] = print) -> int:
    """(W12) Whether the TV still takes the gateway's key, copied from the key store (lgkeys.py) into
    `tvsettings` as `lan_api.pairing`: `refused`, dated when the TV refused the key, or `ok`, dated when
    the pairing was made (or now, for a key from before the record). Stored only when it differs from
    the last value stored, so the brief's line comes once per change. Only for the LG profile; a gateway
    that never paired, or whose key file is not there, stores nothing."""
    if s.profile != "lg-webos":
        return 0
    try:
        rec = lgkeys.record(os.path.join(s.state_dir, "lgtv-keys.sqlite"), s.tv_ip)
    except Exception as e:  # a locked or unreadable key file: nothing copied this hour
        warn(f"pairing: the key file could not be read ({type(e).__name__})")
        return 0
    if rec is None:
        return 0
    state = "refused" if rec.refused else "ok"
    t = rec.refused_at if rec.refused else (rec.paired_at or time.time())
    last = conn.execute(
        "SELECT value FROM tvsettings WHERE key=? ORDER BY t DESC LIMIT 1", (PAIRING_KEY,)
    ).fetchone()
    if last and last[0] == state:
        return 0
    conn.execute("INSERT OR REPLACE INTO tvsettings(t,key,value) VALUES (?,?,?)", (t, PAIRING_KEY, state))
    return 1


def _stamped(line: str) -> tuple[float | None, str]:
    """A line starting with a timestamp: '2026-10-27T05:20:00-05:00 rest' (what tvgw-analyze writes now,
    unambiguous across a DST change) or the older naive '2026-10-27 05:20 rest'. -> (epoch, rest)."""
    first, _, rest = line.partition(" ")
    if "T" in first:
        return adguard.parse_time(first), rest
    hhmm, _, rest = rest.partition(" ")
    return adguard.parse_time(f"{first}T{hhmm}:00"), rest


def _history_line(line: str) -> tuple[float | None, str, str | None]:
    """A tvcheck-history line -> (epoch, power, app). tvgw-analyze writes tab-separated fields; the
    lines from before it did are space-separated, with the power state as the first word."""
    if "\t" in line:
        stamp, power, app = [*line.split("\t", 2), "", ""][:3]
        t = adguard.parse_time(stamp)
    else:
        t, rest = _stamped(line)
        power, _, app = rest.partition(" ")
    return t, power.strip(), app.strip() or None


_ODD_RE = re.compile(r"DST=([0-9a-fA-F.:]+) .*PROTO=([A-Z0-9]+) .*DPT=(\d+)")
# block4.txt read the way tvgw-apply hands it to nft (`grep -oE` in ip_elements, whitespace stripped),
# so the history holds what the firewall loads: not a note line's leading digits, nor a cut address
BLOCK4_ENTRY = re.compile(r"^[^\S\n]*([0-9]{1,3}(?:\.[0-9]{1,3}){3}(?:/[0-9]{1,2})?)", re.MULTILINE)


def journal_kernel_lines(
    since: str, prefix: str, run: Callable[..., subprocess.CompletedProcess] = subprocess.run
) -> list[str]:
    """The kernel log lines carrying one of our rule prefixes since `since` (a journalctl --since
    value). The explicit transport match stands in for -k, which implies -b and so hides every line
    between the last run and a reboot. A failure to read the journal raises: a silent [] would look
    like a quiet log."""
    return _journal(["-g", prefix, "--since", since, "_TRANSPORT=kernel"], run)


def journal_flowlog_lines(
    since: str, run: Callable[..., subprocess.CompletedProcess] = subprocess.run
) -> list[str]:
    """conntrack's lost-event warnings in tvgw-flowlog's journal since `since`; raises like
    journal_kernel_lines."""
    return _journal(["-u", "tvgw-flowlog", "-g", "ENOBUFS", "--since", since], run)


def _journal(args: list[str], run: Callable[..., subprocess.CompletedProcess]) -> list[str]:
    out = run(
        ["journalctl", "-q", "--no-pager", "-o", "short-unix", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    # a non-zero exit with nothing on stderr is a quiet journal: some versions exit 1 for no matches
    if out.returncode and out.stderr.strip():
        raise RuntimeError(f"journalctl rc={out.returncode}: {out.stderr.strip()[:200]}")
    return out.stdout.splitlines()


def journal_oddport_lines(
    since: str, run: Callable[..., subprocess.CompletedProcess] = subprocess.run
) -> list[str]:
    return journal_kernel_lines(since, "tvgw-oddport", run)


def journal_gate_lines(
    since: str, run: Callable[..., subprocess.CompletedProcess] = subprocess.run
) -> list[str]:
    return journal_kernel_lines(since, "tvgw-gate", run)


def journal_adport_lines(
    since: str, run: Callable[..., subprocess.CompletedProcess] = subprocess.run
) -> list[str]:
    return journal_kernel_lines(since, "tvgw-adport", run)  # (acr)


def ingest_adport(conn: sqlite3.Connection, lines_since: Callable[[str], Iterable[str]] | None = None) -> int:
    """(acr) Kernel log lines from the adtech port wall: its samples (at most six a minute) of the TV's
    connections to LG's ad-tech ports, which it rejects. A rejected SYN never confirms its conntrack
    entry, so these and the wall's counter are the only record of an attempt. The reader is looked up
    at call time, as journal_flowlog_lines is, so a test box without journalctl can stand it in."""
    return _ingest_kernel_log(conn, lines_since or journal_adport_lines, "adport")


def journal_inpath_lines(
    since: str, run: Callable[..., subprocess.CompletedProcess] = subprocess.run
) -> list[str]:
    # (inpath) the prefix shares no word with tvgw-gate, whose reader must not take these lines for its own
    return journal_kernel_lines(since, "tvgw-inpath", run)


def ingest_gate_inpath(
    conn: sqlite3.Connection, lines_since: Callable[[str], Iterable[str]] | None = None
) -> int:
    """(inpath) Kernel log lines from the DNS gate's second count (design decision 64): the sampled new
    connections to addresses the in-path filler's set did not hold, at most six a minute, into
    `gate_inpath`. Nothing logs them unless DNSGATE_FILL=inpath, so on any other gateway this reads an
    empty answer. The reader is looked up at call time, as the adtech wall's is."""
    return _ingest_kernel_log(conn, lines_since or journal_inpath_lines, "gate_inpath")


def ingest_oddport(
    conn: sqlite3.Connection, lines_since: Callable[[str], Iterable[str]] = journal_oddport_lines
) -> int:
    """Kernel log lines from the unexpected-port rule (see _ingest_kernel_log)."""
    return _ingest_kernel_log(conn, lines_since, "oddport")


def ingest_gate(
    conn: sqlite3.Connection, lines_since: Callable[[str], Iterable[str]] = journal_gate_lines
) -> int:
    """Kernel log lines from the DNS gate: the sampled new connections to addresses no lookup returned."""
    return _ingest_kernel_log(conn, lines_since, "gate")


def _ingest_kernel_log(
    conn: sqlite3.Connection, lines_since: Callable[[str], Iterable[str]], source: str
) -> int:
    """One of the kernel log sources into its table of the same name. journalctl's --since has
    one-second granularity, so ask from the second of the last event and skip what is already stored.
    For these sources `ingest_state.last_t` is the newest event time; for the tail sources it is the
    time of the read. A reader that fails raises, and the run turns that into a warning and withholds
    the read stamp."""
    row = conn.execute("SELECT last_t FROM ingest_state WHERE source=?", (source,)).fetchone()
    last_t = row[0] if row and row[0] else None
    since = f"@{int(last_t)}" if last_t else "-30d"
    lines = list(lines_since(since))
    n, last = 0, last_t
    for line in lines:
        try:
            t = float(line.split(" ", 1)[0])
        except (ValueError, IndexError):
            continue
        if last_t is not None and t <= last_t:
            continue
        m = _ODD_RE.search(line)
        conn.execute(
            f"INSERT INTO {source}(t,proto,dst,dport,raw) VALUES (?,?,?,?,?)",
            (
                t,
                m.group(2) if m else None,
                m.group(1) if m else None,
                int(m.group(3)) if m else None,
                # (record) parsed from the whole line, stored without the Pi's host name and MAC header
                minimize.scrub_kernel_line(line)[-400:],
            ),
        )
        n, last = n + 1, max(last or 0, t)
    if n:
        _save_state(conn, source, TailState(0, 0), last_t=last)
    return n


def current_rules(
    s: Settings, warn: Callable[[str], None] = lambda message: None
) -> tuple[set[tuple[str, str]], set[str]]:
    """Our policy as it stands, as (kind, text) pairs, plus the kinds whose source could be read.
    A kind that could not be read is unknown, not empty: callers must not retire its rules, and the
    brief hears why, or the history would quietly stop tracking that kind."""
    readers: tuple[tuple[str, str, Callable[[str], list[str] | None]], ...] = (
        ("gfts-block", s.nginx_conf, lambda text: re.findall(r'\$request_uri ~\* "([^"]+)"', text)),
        ("block4", s.block4, BLOCK4_ENTRY.findall),
        ("adguard", s.adguard_yaml, adguard.user_rules_from_yaml),
    )
    out: set[tuple[str, str]] = set()
    readable: set[str] = set()
    for kind, path, parse in readers:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                rules = parse(fh.read())
        except OSError as e:
            warn(f"rules: {kind}: {e}")
            continue
        if rules is None:
            warn(f"rules: {kind}: not in a form we can read")
            continue
        readable.add(kind)
        out.update((kind, r) for r in rules)
    return out, readable


def ingest_rules(
    conn: sqlite3.Connection,
    current: set[tuple[str, str]],
    readable: set[str] | None = None,
    now: float | None = None,
) -> tuple[int, int]:
    now = now or time.time()
    readable = {k for k, _ in current} if readable is None else readable
    active = {
        (r[0], r[1]): r[2] for r in conn.execute("SELECT kind, text, id FROM rules WHERE removed_at IS NULL")
    }
    added = removed = 0
    for key in current:
        if key in active:
            conn.execute("UPDATE rules SET last_seen=? WHERE id=?", (now, active[key]))
        else:
            conn.execute(
                "INSERT INTO rules(kind,text,first_seen,last_seen) VALUES (?,?,?,?)", (*key, now, now)
            )
            added += 1
    for key, rid in active.items():
        if key not in current and key[0] in readable:
            conn.execute("UPDATE rules SET removed_at=? WHERE id=?", (now, rid))
            removed += 1
    return added, removed


# ---- the hosts dimension ----------------------------------------------------------------
_HOST_SOURCES = (("dns", "qname"), ("tls", "sni"), ("http", "host"))


def _watermarks(conn: sqlite3.Connection) -> dict[str, int] | None:
    """The last counted row id per source table, or None when `hosts` must be rebuilt: no usable
    watermark, or one whose row is gone or carries another time. SQLite reuses rowids once a table
    empties (prune, a hand deletion), so the ids below such a watermark may be new rows."""
    try:
        wm = json.loads(db.get_meta(conn, "hosts_wm") or "null")
        if not isinstance(wm, dict):
            return None
        out: dict[str, int] = {}
        for table, _ in _HOST_SOURCES:
            v = wm.get(table, 0)
            if isinstance(v, list):
                wid, t = v
                if wid > 0 and conn.execute(f"SELECT t FROM {table} WHERE id=?", (wid,)).fetchone() != (t,):
                    return None
            else:
                wid = v  # the bare-id shape of earlier versions: trusted this once, rewritten with its time
            out[table] = int(wid)
        return out
    except (ValueError, TypeError):
        return None


def refresh_hosts(conn: sqlite3.Connection, profile: Profile) -> int:
    """Upsert first/last seen, counters, category and latest DNS verdict for every public name.

    Counters advance by row id: `meta.hosts_wm` keeps, per source table, the last counted id and
    that row's time, so a row is counted exactly once however late it arrives. The dimension is
    rebuilt from the base tables when there is no usable watermark or its row is gone (ids below it
    may have been reused); after a rebuild the counters mean the rows the store still holds.
    Categories are recomputed for every name whenever the profile's rules change, so a profile
    change shows up without waiting for the name to be seen again."""
    wm = _watermarks(conn)
    if wm is None:
        wm = dict.fromkeys((t for t, _ in _HOST_SOURCES), 0)
        conn.execute("DELETE FROM hosts WHERE notes IS NULL")
        conn.execute("UPDATE hosts SET dns_n=0, tls_n=0, http_n=0, first_seen=NULL, last_seen=NULL")
    seen: dict[str, dict] = {}
    new_wm: dict[str, list] = {}
    for table, col in _HOST_SOURCES:
        newest = conn.execute(f"SELECT id, t FROM {table} ORDER BY id DESC LIMIT 1").fetchone()
        new_wm[table] = list(newest) if newest else [0, None]
        q = (
            f"SELECT {col}, MIN(t), MAX(t), COUNT(*) FROM {table} "
            f"WHERE id > ? AND id <= ? AND {col} != '' GROUP BY {col}"
        )
        for raw_name, first, last, n in conn.execute(q, (wm[table], new_wm[table][0])):
            if not is_public_name(raw_name):
                continue
            name = normalize(raw_name)
            d = seen.setdefault(name, {"first": first, "last": last, "dns": 0, "tls": 0, "http": 0})
            d["first"], d["last"] = min(d["first"], first), max(d["last"], last)
            d[table] += n
    for name, d in seen.items():
        row = conn.execute(
            "SELECT blocked, rule FROM dns WHERE qname=? ORDER BY t DESC LIMIT 1", (name,)
        ).fetchone()
        conn.execute(
            """INSERT INTO hosts(name,first_seen,last_seen,category,dns_n,tls_n,http_n,last_blocked,last_rule)
               VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET
               first_seen=MIN(COALESCE(first_seen, excluded.first_seen), excluded.first_seen),
               last_seen=MAX(COALESCE(last_seen, 0), excluded.last_seen),
               category=excluded.category, dns_n=dns_n+excluded.dns_n, tls_n=tls_n+excluded.tls_n,
               http_n=http_n+excluded.http_n, last_blocked=COALESCE(excluded.last_blocked, last_blocked),
               last_rule=COALESCE(excluded.last_rule, last_rule)""",
            (
                name,
                d["first"],
                d["last"],
                profile.categorize(name),
                d["dns"],
                d["tls"],
                d["http"],
                row[0] if row else None,
                row[1] if row else None,
            ),
        )
    # exactly the inputs categorize() uses; hosts grows forever, so the full pass runs only when they change
    fingerprint = hashlib.sha256(json.dumps([profile.rules, profile.strip_prefixes]).encode()).hexdigest()
    if db.get_meta(conn, "hosts_profile") != fingerprint:
        for name, cat in conn.execute("SELECT name, category FROM hosts").fetchall():
            c = profile.categorize(name)
            if c != cat:
                conn.execute("UPDATE hosts SET category=? WHERE name=?", (c, name))
        db.set_meta(conn, "hosts_profile", fingerprint)
    db.set_meta(conn, "hosts_wm", json.dumps(new_wm))
    return len(seen)


def prune(
    conn: sqlite3.Connection,
    days: int,
    now: float | None = None,
    pcap_dir: str | None = None,
    decisions_days: int | None = None,
    tv_events_days: int | None = None,
) -> int:
    now = now or time.time()
    cutoff = now - days * 86400
    n = 0
    if tv_events_days is not None:  # (app in front) the finer record of the app in front, its own span
        with contextlib.suppress(sqlite3.OperationalError):  # a store from before schema 12
            n += conn.execute("DELETE FROM tv_events WHERE t < ?", (now - tv_events_days * 86400,)).rowcount
        # (attention) the attention count's samples and counters say when the TV was idle or on an input:
        # kept as long as the live record they come from, never past it (design decision 69)
        with contextlib.suppress(sqlite3.OperationalError):  # a store from before schema 14
            n += conn.execute("DELETE FROM attention WHERE t < ?", (now - tv_events_days * 86400,)).rowcount
        n += conn.execute(
            "DELETE FROM fw_counters WHERE rule LIKE ? AND t < ?",
            (f"{attention.RULE_PREFIX}%", now - tv_events_days * 86400),
        ).rowcount
    if decisions_days is not None:  # (autonomy) DECISIONS_DAYS; None keeps every row (the default)
        from tvgw import autoblock

        # (fin-release) an owed push to AdGuard lives only in its deferral row: that one is kept
        owed = autoblock.owed_push_id(conn) or 0
        n += conn.execute(
            "DELETE FROM decisions WHERE t < ? AND id != ?", (now - decisions_days * 86400, owed)
        ).rowcount
    n += namebound.prune(conn, now, days)  # (namebound) its own span, ANSWER_IP_DAYS at most
    for table, col in (
        ("flows", "t_end"),
        ("dns", "t"),
        ("tls", "t"),
        ("tls_noname", "t"),  # (extractor) schema 8
        ("http", "t"),
        ("lanprobe", "t"),
        ("tvstate", "t"),  # (app in front) the hourly readings: kept for DB_DAYS, as settings.md says
        ("oddport", "t"),
        ("gate", "t"),
        ("adport", "t"),  # (acr) schema 9
        ("gate_inpath", "t"),  # (inpath) schema 11
        ("verify", "t"),
        ("fw_counters", "t"),
        ("ingest_runs", "t"),
        ("changes", "t"),  # (ledger) schema 9: the store's retention, like every evidence table
        ("gw_samples", "t"),
        ("judge_shadow", "t"),
        ("threat_hits", "last"),  # (threats) schema 16: the day's names on a list, by their last lookup
    ):
        n += conn.execute(f"DELETE FROM {table} WHERE {col} < ?", (cutoff,)).rowcount
    # a pcap's done-mark may only go once the file itself is gone, or it would be ingested twice; a
    # directory that is not there (moved away for a while) says nothing about the files in it
    if pcap_dir is None or os.path.isdir(pcap_dir):
        for (name,) in conn.execute(
            "SELECT name FROM pcaps_done WHERE done_at < ?", (now - 7 * 86400,)
        ).fetchall():
            if pcap_dir is None or not os.path.exists(os.path.join(pcap_dir, name)):
                conn.execute("DELETE FROM pcaps_done WHERE name=?", (name,))
    last = db.get_meta(conn, "last_vacuum")
    if not last or float(last) < now - 30 * 86400:
        # the attempt is recorded, not the success: a VACUUM that fails on a full card must not be
        # retried every hour, each try writing a copy of the store to the card
        db.set_meta(conn, "last_vacuum", str(now))
        conn.commit()
        free, pages = (conn.execute(f"PRAGMA {p}").fetchone()[0] for p in ("freelist_count", "page_count"))
        # steady-state churn reuses freed pages; only a lowered DB_DAYS or a hand deletion leaves a
        # file worth rewriting under an exclusive lock
        if free * 4 >= pages:
            conn.execute("VACUUM")
    return n


# ---- the hourly run -------------------------------------------------------------------------
def run(
    s: Settings,
    profile: Profile,
    extract: Callable[[str], list] = tshark.extract,
    oddport_lines: Callable[[str], Iterable[str]] = journal_oddport_lines,
    gate_lines: Callable[[str], Iterable[str]] = journal_gate_lines,
    lock: bool = True,
    live: Callable[[str], set[str] | None] | None = None,
    flowlog_lines: Callable[[str], Iterable[str]] | None = None,
    adport_lines: Callable[[str], Iterable[str]] | None = None,  # (acr) None: the journal
    inpath_lines: Callable[[str], Iterable[str]] | None = None,  # (inpath) None: the journal
) -> Stats:
    os.makedirs(s.state_dir, exist_ok=True)
    lock_fh = None
    if lock:
        lock_path = os.path.join(s.state_dir, ".ingest.lock")
        lock_fh = open(lock_path, "w")  # noqa: SIM115 - held until the end
        with contextlib.suppress(OSError):
            os.chmod(lock_path, 0o600)
        fcntl.flock(lock_fh, fcntl.LOCK_EX)
    stats = Stats()
    t0 = time.time()
    conn = db.connect(s.db_path)
    warn = stats.warnings.append
    clock = _Clock()  # (bounds)

    def step(name: str, fn: Callable[[], None]) -> None:
        """One source, one transaction; a source that fails, has no input or could read none of it
        is not stamped as read, so coverage calls it not assessed rather than an empty hour (design
        decision 14). (bounds) Each step runs on its clock (STEP_LIMIT, or its own in STEP_LIMITS): one
        that runs past it is stopped, its transaction rolled back and named in one warning, and the
        steps after it still run. What it committed before stays, with the cursor that covers it, so
        the next run reads on from there: nothing skipped, nothing stored twice."""
        limit = STEP_LIMITS.get(name, STEP_LIMIT)
        try:
            with clock.on(name, limit):
                fn()
            conn.commit()
            read[name] = t0
        except StepTimeout:
            conn.rollback()
            warn(
                f"{name}: stopped at its limit of {limit:g} s; what it had not stored waits for the next run"
            )
        except Exception as e:
            conn.rollback()
            if isinstance(e, SourceMissing):
                if name not in OPTIONAL_SOURCES:
                    warn(f"{name}: {e} is missing")
            elif not isinstance(e, SourceSkipped):  # a skipped source has said why
                warn(f"{name}: {type(e).__name__}: {str(e)[:200]}")

    names = minimize.hasher(s, profile)  # (record) a no-op unless NAME_HMAC=on and the profile has FAST
    tagged = {"names": names} if names.active else {}  # (record) the sources' calls unchanged when off

    def read_pcaps() -> None:
        stats.pcaps, stats.tls, stats.http, stats.lanprobe = ingest_pcaps(
            conn, s, extract, warn, live, **tagged
        )

    def minimized() -> None:  # (record) today's reductions, once, on the rows stored before them
        minimize.rewrite_stored(conn, s, names)
        names.retire()

    def threat_match() -> None:  # (threats) each settled day's names against the lists' local copies, once
        for w in threats.step(conn, s, profile, t0):
            warn(f"threats: {w}")

    def rules() -> None:
        current, readable = current_rules(s, warn)
        stats.rules_added, stats.rules_removed = ingest_rules(conn, current, readable)

    def held(stored: int) -> None:  # (design decision 113) the readings this run stored after `stored`
        n = held_readings(conn, stored)
        if n:
            readings = "reading" if n == 1 else "readings"
            stats.notes.append(
                f"{n} hourly {readings} found no TV while the live reading held it:"
                " stored as the live reading had it"
            )

    try:
        clock.install()  # (bounds)
        try:
            read = json.loads(db.get_meta(conn, "sources_read") or "{}")
        except ValueError:
            read = {}
        # the cheap sources first; tshark is the slow one and runs within PCAP_BUDGET, so a backlog of
        # pcaps cannot starve the steps after it before the unit's timeout
        step("flows", lambda: setattr(stats, "flows", ingest_flows(conn, s, warn, flowlog_lines)))
        step("dns", lambda: setattr(stats, "dns", ingest_dns(conn, s, warn, **tagged)))
        step("gfts", lambda: setattr(stats, "gfts", ingest_gfts(conn, s, warn, **tagged)))
        # (design decision 113) every row the tvstate step stores comes after this one, a REPLACE included
        (stored,) = conn.execute("SELECT COALESCE(MAX(rowid), 0) FROM tvstate").fetchone()
        step("tvstate", lambda: setattr(stats, "tvstate", ingest_tvstate(conn, s, warn)))
        step("onscreen", lambda: ingest_onscreen(conn, s, warn))  # (depth)
        step("tvlive", lambda: ingest_tvlive(conn, s, warn))  # (app in front) design decision 67
        step("held", lambda: held(stored))  # (design decision 113) after this run's readings and events
        step("pairing", lambda: ingest_pairing(conn, s, warn))  # (W12)
        step("oddport", lambda: setattr(stats, "oddport", ingest_oddport(conn, oddport_lines)))
        step("gate", lambda: setattr(stats, "gate", ingest_gate(conn, gate_lines)))
        step("adport", lambda: setattr(stats, "adport", ingest_adport(conn, adport_lines)))  # (acr)
        # (inpath) the second gate count's samples, beside the gate's own
        step("gate_inpath", lambda: setattr(stats, "gate_inpath", ingest_gate_inpath(conn, inpath_lines)))
        # (namebound) the answers stored before answer_ip existed, a slice an hour (design decision 70)
        step("answer_ip", lambda: setattr(stats, "answer_ip", namebound.backfill(conn, t0)))
        # (attention) the attention count's samples, from the kernel's own sets (design decision 69); none
        # where its table is not loaded
        step("attention", lambda: setattr(stats, "attention", attention.ingest_samples(conn)))
        step("rules", rules)
        step("changes", lambda: ledger.ingest(conn, s, _tail, warn))  # (ledger) design decision 48
        step("pcaps", read_pcaps)
        step("minimize", minimized)  # (record)
        step("forgotten", lambda: forget.drop_late(conn))  # (record) late evidence of a forgotten time
        step("hosts", lambda: setattr(stats, "hosts", refresh_hosts(conn, profile)))  # counts tls and http
        # (budget) the upload budget's ceiling, set once from the clean history (design decision 66)
        step("budget", lambda: budget.fix(conn, profile, t0, s.db_days))
        # (listguard) the subscribed lists against the TV's own rules, and a preview of each list's update,
        # from the files AdGuard already downloaded (design decision 68)
        step("lists", lambda: listguard.run(conn, s, profile, t0))
        step("threats", threat_match)  # (threats) design decision 80
        if s.trial == "record":  # (trials) the coins and the measured days, refusing nothing (decision 98)
            from tvgw import trials  # here: only a gateway that keeps the record needs it

            def trial_record() -> None:
                got = trials.hourly(conn, s, t0)
                if "waiting" in got:  # no key: nothing drawn, and the owner is told why
                    warn(f"trials: {got['waiting']}")

            step("trials", trial_record)
        step(
            "prune",
            lambda: setattr(
                stats,
                "pruned",
                prune(
                    conn,
                    s.db_days,
                    pcap_dir=s.pcap_dir,
                    decisions_days=decisions_days(s),
                    tv_events_days=s.tv_events_days,
                ),
            ),
        )
        stats.seconds = time.time() - t0
        # one row per run: a brief for a window reads the warnings of the runs that fed it, not the last
        # run's; meta.last_run and last_warnings stay for the hardware suite
        conn.execute(
            "INSERT OR REPLACE INTO ingest_runs(t, seconds, stats, warnings) VALUES (?,?,?,?)",
            (
                t0,
                stats.seconds,
                json.dumps({k: v for k, v in asdict(stats).items() if k != "warnings"}),
                json.dumps(stats.warnings),
            ),
        )
        db.set_meta(conn, "sources_read", json.dumps({k: read[k] for k in SOURCES if k in read}))
        db.set_meta(conn, "last_warnings", json.dumps(stats.warnings))
        db.set_meta(conn, "last_run", str(t0))
        conn.commit()
        conn.execute("PRAGMA optimize")
    finally:
        clock.restore()  # (bounds)
        conn.close()
        if lock_fh:
            lock_fh.close()
    return stats
