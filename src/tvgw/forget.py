"""`tvgw forget`: delete the gateway's viewing record, keep the gateway.

The store and the files beside it are, together, an hour-by-hour record of what the household watched
(docs/how-it-works/privacy-and-retention.md). `forget` removes every part of it that tvgw itself
keeps: the store's rows that hold names, addresses or times of use, the pcaps, the reports and
proposals, the flow, URL-filter and TV-reading logs with their rotations, the copies in `backup/` and
the name keys. It keeps what makes the gateway work and what proves it held: the settings, the rules
and their history, the machine's rules (less the apps and the times of day beside them:
`localrules.forget_viewing`), the owner's site rules (`LOCAL_RULES`, wherever it points), the
verify history, one total of each firewall counter (and no timeline: design decision 90), the TV's
settings history and the owner's on-screen confirmations, the schema and the ingest cursors of the
sources it did not empty, the journal's moved up to the time of the forget.

Every table and every file tree is classified here, as data (`TABLES`, `STATE_ENTRIES`,
`LOG_ENTRIES`), and tests/unit/test_forget.py fails when `db.SCHEMA` gains a table, or the code and
the deploy files gain a path under /var/lib/tvgw or /var/log/tvgw, that these do not name: a new store
cannot escape it unnoticed. At run time an entry nobody classified is kept and reported, never deleted.

Late evidence comes back on its own: conntrack reports an idle connection two hours after its last
packet, the capture's open file holds up to an hour, AdGuard flushes its query log in batches. So the
run records `meta.forget_before`, and every ingest after it deletes any row older than that
(`drop_late`), whatever source it came from, for `LATE_DAYS`; then the floor is removed.

What tvgw cannot reach (the journal, AdGuard's statistics, copies pulled off the Pi, the analyst's
requests at Anthropic, CI logs, the card's freed blocks) is listed by `residue()` on every run.
"""

from __future__ import annotations

import contextlib
import fcntl
import fnmatch
import json
import os
import re
import shutil
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from tvgw import db, localrules, pcaps, queries

FORGET, KEEP = "forget", "keep"

# ---- the store, table by table ----------------------------------------------------------------------
# table -> (policy, why). A table db.SCHEMA creates and this does not name fails the CI test.
TABLES: dict[str, tuple[str, str]] = {
    "meta": (KEEP, "the schema version and the gateway's bookkeeping; its viewing keys are removed"),
    "ingest_state": (
        KEEP,
        "read positions; those of the logs forget empties are reset, the journal's moved to its time",
    ),
    "ingest_runs": (FORGET, "per-run counts and warnings: when the TV was busy"),
    "pcaps_done": (FORGET, "the names of the captures read, which are deleted with them"),
    "flows": (FORGET, "every connection, its destination, times and bytes"),
    "dns": (FORGET, "every lookup and its answers"),
    "tls": (FORGET, "every TLS server name"),
    "tls_noname": (FORGET, "every nameless TLS hello: destination and time"),
    "http": (FORGET, "every plain-HTTP request"),
    "lanprobe": (FORGET, "the TV's connection attempts into private ranges"),
    "tvstate": (FORGET, "the power state and foreground app, hour by hour"),
    "tv_events": (FORGET, "(app in front) the power state and the app in front, to the second"),
    "tvsettings": (KEEP, "the TV's configuration and its changes; the Live Plus and radio red lines read it"),
    "oddport": (FORGET, "connections to unexpected ports"),
    "gate": (FORGET, "connections to addresses no lookup returned"),
    "auto_rules": (
        KEEP,
        "the rules the gateway added on its own: policy, not viewing. Why, and the time of day, go",
    ),
    "judgments": (FORGET, "the analyst's verdict on each name it was shown"),
    "hosts": (FORGET, "every name ever seen, with first and last sighting"),
    "rules": (KEEP, "the policy's history"),
    "verify": (KEEP, "the verify history"),
    "fw_counters": (KEEP, "the firewall's counters: one total of each stays, the proof that it held"),
    # research pass 2 (schema 9)
    "adport": (FORGET, "(acr) the TV's attempts on LG's ad-tech ports: destinations and times"),
    "changes": (FORGET, "(ledger) the change ledger: TV link edges and consent flips say when it was used"),
    "gw_samples": (FORGET, "(ledger) ten-minute samples with the TV port's byte counters"),
    # research pass 4 (schema 11)
    # research pass 5 (schema 15)
    "answer_ip": (FORGET, "(namebound) the addresses each lookup's answer named, and when"),
}
# forgotten tables with a time column: what `drop_late` trims below meta.forget_before. A pair is
# (column, fallback when it is NULL): a flow's start, or its end when conntrack never saw it begin
TIME_COLUMNS: dict[str, str | tuple[str, str]] = {
    "flows": ("t_start", "t_end"),
    "dns": "t",
    "tls": "t",
    "tls_noname": "t",
    "http": "t",
    "lanprobe": "t",
    "tvstate": "t",
    "tv_events": "t",
    "oddport": "t",
    "gate": "t",
    "judgments": "t",
    "ingest_runs": "t",
    "adport": "t",
    "changes": "t",
    "gw_samples": "t",
    "answer_ip": "t",  # (namebound)
}
# meta keys that carry viewing: the hosts watermark (row ids of forgotten rows), the last warnings
# (which can name a pcap or a host), (budget) the upload budget's ceiling an older version stored,
# whose derivation names a destination and an hour,
# (listguard) the list-update previews, which name what the TV looked up (listguard.PREVIEW_KEY). The
# list guard's own state, the lists' lines and the TV's rules, is policy and stays. (namebound) The answer
# table's record of what it covers goes with its rows, so no window before the forget is read as covered;
# (threats) the days the threat lists were matched, which without their rows would read as matched with
# nothing found
META_FORGET = (
    "hosts_wm",
    "last_warnings",
    "upload_budget",
    "list_preview",
    "answer_ip_from",  # (namebound) namebound.META_KEYS: the next ingest starts the table's record again
    "answer_ip_done",
    "answer_ip_since",
    "threat_matched",  # (threats)
)
# rows that go from a table forget otherwise keeps: (table, condition, why). (ntp) The retired
# clock-server count (design decision 146) named the TV's time servers by address, and its total counted what
# the TV asked them (design decision 90): their rows stay in the store until retention removes them
ROWS_FORGET: tuple[tuple[str, str, str], ...] = (
    (
        "fw_counters",
        f"rule LIKE '{queries.NTP_SERIES}%' OR rule = '{queries.NTP_RULE}'",
        "(ntp) the TV's time servers by address, and the count of what it asked them",
    ),
)
# (design decision 90) What stays of the firewall's counters: for each series the rows of its newest
# snapshot, moved to the time of the forget. A snapshot every ten minutes is a timeline: the counters
# grow only while the TV is on, the refusals as much as the accepts, so the hours it was watched could be
# read back from them. One total says the rule held and when nothing. FW_LAST picks the rows that stay.
# A series whose newest snapshot is FW_STALE seconds older than the newest of all is a rule the firewall
# no longer has: its total at the forget's time would say it was there then, so it goes
FW_STALE = 86400.0


def _fw_last(rows: str) -> str:
    """SQL that holds for the rows that stay, among the counter rows `rows` (a table, or a named part of
    one)."""
    return (
        f"t = (SELECT MAX(t) FROM {rows} f WHERE f.rule = {rows}.rule)"
        f" AND t >= (SELECT MAX(t) FROM {rows}) - {FW_STALE}"
    )


FW_LAST = _fw_last("fw_counters")  # once the rows of ROWS_FORGET are gone
FW_TIMELINE = "fw_counters (every snapshot of a series but its newest)"
FLOOR_KEY = "forget_before"
# how long after a forget a source can still deliver rows of the time before it: conntrack's default
# timeout for an established TCP connection is 5 days, the journal's cursor waits out an ingest outage.
# Past this the floor goes, and the hourly ingest stops paying for the trim.
LATE_DAYS = 7
# ingest_state cursors of the logs forget empties: reset, so the next ingest reads the emptied file from
# its start (logtail would otherwise look for the lost lines in a `.1` that is gone), and so that none
# keeps the first bytes of a file that is gone (`head`)
CURSORS = ("flows", "gfts", "tvstate", "tvlive", "changes")
QUERYLOG_CURSOR = "adguard"
# cursors of the journal's sources, which forget cannot empty: each keeps the second of the TV's newest
# sample. It is moved up to the forget's time, which the ingest reads the same way: lines up to it are
# skipped (ingest._ingest_kernel_log). Deleting the row would read thirty days of journal again
JOURNAL_CURSORS = ("oddport", "gate", "adport", "flowlog")
# meta: the capture files a forget could not delete because they were open (their names). The hourly
# `tvgw prune-pcaps` deletes each once the capture has moved on and ingest has read it, and the key goes
# with the floor
PCAPS_KEY = "forget_pcaps"
# what a failing check may say of the TV's last reading: its time. The verify history is kept, the TV
# is read only while it is on, and so a failure that named its reading's time was a mark of an hour of
# use. Since design decision 90 no failure says it; rows stored before are rewritten without it
READ_AT = re.compile(r" \(read [^)]*\)")

# ---- the files, by name under the state and log directories ---------------------------------------
# (app in front) tvlive.ATTEMPTS_FILE: emptied in place, never removed. The hourly reading writes only to a
# file that exists, and the live reading reads it before every attempt, so a removed file would stop both
# counting
ATTEMPTS = "tvlive-attempts"
# (fnmatch pattern of the first path component, policy, why). The first matching pattern wins.
STATE_ENTRIES: tuple[tuple[str, str, str], ...] = (
    ("tvgw.db", FORGET, "the store: its rows go table by table, the file stays"),
    ("tvgw.db-journal", KEEP, "SQLite's rollback journal; removing a live one corrupts the store"),
    (
        "tvgw.db.from-*",
        FORGET,
        "(updates) a whole store a newer tvgw had changed, set aside when it was put back, with its journal",
    ),
    ("backup", FORGET, "whole copies of the store; one fresh copy is made afterwards"),
    ("pcap", FORGET, "the captures; the file the capture is writing stays"),
    ("reports", FORGET, "every brief, report, proposal and pack; the directories stay"),
    ("tvcheck.txt", FORGET, "the last reading of the TV, with the app in front"),
    ("tvcheck-history.log", FORGET, "one power and app line an hour: emptied in place"),
    ("tvcheck-history.log.*", FORGET, "its rotations"),
    (".tvcheck.tmp", FORGET, "a reading in progress"),
    ("tvlive-events.log", FORGET, "(app in front) the live reading's events: emptied in place"),
    ("tvlive-events.log.*", FORGET, "(app in front) their rotations"),
    (
        ATTEMPTS,
        FORGET,
        "(app in front) the times the TV's API was reached in the last hour, which say when the TV was on:"
        " emptied in place, so the live reading and the hourly reading go on counting in it",
    ),
    ("tvlive-progress", FORGET, "(app in front) the live reading's give-up counts: operational, regenerated"),
    ("tvlive-stood-down", KEEP, "(app in front) why the live reading stood down, until the owner resumes it"),
    ("name-keys", FORGET, "the name keys: once gone, no tag left anywhere can be linked again"),
    ("archive", FORGET, "the retired text pipeline's archive"),
    ("sni.tsv", FORGET, "retired"),
    ("http.tsv", FORGET, "retired"),
    ("querylog.json", FORGET, "a retired copy of AdGuard's query log"),
    (
        "doh4.txt",
        KEEP,
        "the DoH resolver list in force: (dohguard) the public list less the networks the TV fetches from, so"
        " until its next refresh a comparison with the public list shows which networks those are",
    ),
    ("threat", KEEP, "(threats) the public threat and newly-registered-domain lists and their manifest"),
    ("cast", KEEP, "(cast) the TV's own AirPlay record, which it announces itself: no viewing in it"),
    ("home.confirmed", KEEP, "(home) the owner's confirmation of the home-side wall: a SHA-256 and a time"),
    (
        "home.used",
        KEEP,
        "(home) the ports and programs of this computer that the home network used: the home-side wall is"
        " built from them. No address, and the day each was last used goes",
    ),
    (".doh4.*", KEEP, "the DoH list being written"),
    ("doh4.held", KEEP, "(listguard) a DoH list refresh held back: counts of public addresses, and when"),
    (
        "doh4.base",
        KEEP,
        "(listguard) while a DoH refresh is held back, the list last taken: (dohguard) the public list less"
        " the networks the TV fetched from then, so until the hold ends a comparison shows which those are",
    ),
    (
        "doh4.spared",
        KEEP,
        "(dohguard) how many networks the DoH list in force leaves out because the TV fetches from them, and"
        " when: a count with no address, of what the list itself already shows",
    ),
    (
        "lists",
        KEEP,
        "(listguard) a copy of each subscribed blocklist, public text, for the next update's preview",
    ),
    ("lgtv-keys.sqlite", KEEP, "the LAN-API pairing key"),
    ("auto.rules", KEEP, "the machine's rules, with no app named, no reason, and each time cut to its day"),
    ("auto.rules.tmp", KEEP, "the machine's rules being written"),
    (".unit-stamps", KEEP, "what each long-running unit started with"),
    (".ingest.lock", KEEP, "the ingest lock"),
    ("watch.asked", KEEP, "(watch) when the watch over the gateway's own blocks last asked the record"),
    ("heal.json", KEEP, "(heal) the fixes the gateway tried: check names, times and exit codes"),
    (
        "walls.decided",
        KEEP,
        "(ports) what the gateway decided for each port wall on auto, since when and why: the day alone,"
        " where an app failed behind one",
    ),
    ("rules.lock", KEEP, "the lock every change to AdGuard's rules is made under"),
    ("deploy-deferred", KEEP, "(deploy window) the commit a CI deploy waited for the quiet window with"),
    ("last-good*", KEEP, "(revert) the firewall state a confirmed apply may put back: policy, root's alone"),
    ("apply-held*", KEEP, "(revert) the inputs of an apply the gateway undid: setting names and a hash"),
    (
        "apply-unconfined",
        KEEP,
        "(decision 164) when the firewall's unit lost its sandbox, and what its apply said: no viewing in it",
    ),
    ("changes.spool", FORGET, "(ledger) change lines not yet read: TV link edges among them"),
    ("changes.spool.1", FORGET, "(ledger) the spool's rotation"),
    (
        "status-events.log",
        FORGET,
        "(decision 130) what changed, for tvgw status: the TV's port and checks among it, counted by day",
    ),
    ("looked", KEEP, "(decision 130) when each account last looked at tvgw status"),
    ("probe", FORGET, "(ledger) tvgw tvprobe's record: power and app changes, a viewing record"),
    (
        "privacy.json",
        KEEP,
        "(account privacy) which of a service's privacy switches the owner marked done: policy, not viewing",
    ),
    ("onscreen.log", KEEP, "(plain) the owner's dated word on TV settings the TV does not report"),
    (".adguard-installed-by-tvgw", KEEP, "(adguard) the AdGuard Home version tvgw adguard install installed"),
    (".adguard-install.lock", KEEP, "(adguard) tvgw adguard install's lock"),
    ("adguard-user.json", KEEP, "(adguard) why AdGuard Home still runs as root, and since when"),
    (".installed-by-tvgw", KEEP, "(uninstall) what the install changed that removing the package gives back"),
    (".installed-by-tvgw.new", KEEP, "(uninstall) that record being written"),
    # (evidence) nothing writes this file since design decision 123 removed `tvgw evidence`; a gateway may
    # still hold the one an older version wrote, and its lines are a record of the TV's use, so it still goes
    (
        "evidence",
        FORGET,
        "(evidence) the hash-chained file of each day's facts: tracking domains, uploads, consent readings",
    ),
    ("requests", FORGET, "(requests) the request drafts: the companies the TV reached, by day"),
    ("reboot-pending.json", KEEP, "(updates) the restart the gateway made for an update, until checked"),
    ("packages", KEEP, "(updates) the tvgw package installed last, kept to go back to"),
    (
        "update-guard",
        KEEP,
        "(updates) the update guard's set and a put-back's record: firmware files and package names",
    ),
)
# each log by name, as deploy/logrotate/tvgw names them: a new log is unclassified, and the CI test
# fails, until someone decides whether it is kept or forgotten
LOG_ENTRIES: tuple[tuple[str, str, str], ...] = (
    ("flows.log", FORGET, "every connection the TV made: emptied in place, its writer keeps the file open"),
    ("flows.log.*", FORGET, "a rotated copy"),
    ("gfts.log", FORGET, "every URL the vendor file filter saw: emptied in place"),
    ("gfts.log.*", FORGET, "a rotated copy"),
    ("gfts-tls.log", FORGET, "the TLS passthrough's server names and times: emptied in place"),
    ("gfts-tls.log.*", FORGET, "a rotated copy"),
)
REPORTS_KEEP = (".from-the-store",)  # install.sh's mark that the legacy reports were moved once
# (site rules) LOCAL_RULES, kept wherever the settings put it (design decision 59)
LOCAL_RULES_WHY = "(site rules) the owner's own allow and block rules: policy, not a viewing record"


def classify(name: str, entries: tuple[tuple[str, str, str], ...]) -> tuple[str, str] | None:
    """(policy, why) for a first path component, or None when no entry names it."""
    for pattern, policy, why in entries:
        if fnmatch.fnmatchcase(name, pattern):
            return policy, why
    return None


@dataclass
class Step:
    """One thing forget does or would do: what (a table or a path), how many rows, files or lines, bytes."""

    action: str  # delete-rows | empty | delete | cut | keep | unclassified | backup
    what: str
    count: int = 0
    size: int = 0
    why: str = ""


@dataclass
class Result:
    steps: list[Step] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    residue: list[str] = field(default_factory=list)


def log_dir(s) -> str:
    return os.path.dirname(s.flows_log)


def _size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def _tree(path: str) -> tuple[int, int]:
    """(files, bytes) under `path`, a file or a directory."""
    if os.path.isfile(path):
        return 1, _size(path)
    n = size = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            n, size = n + 1, size + _size(os.path.join(root, f))
    return n, size


# ---- planning: what would go ------------------------------------------------------------------------
def plan_store(conn: sqlite3.Connection) -> list[Step]:
    steps = []
    tables = [
        r[0]
        for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        )
    ]
    for t in tables:
        policy = TABLES.get(t)
        if policy is None:
            steps.append(Step("unclassified", t, why="a table forget does not know: kept"))
            continue
        n = conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
        steps.append(Step("delete-rows" if policy[0] == FORGET else "keep", t, n, why=policy[1]))
    for table, where, why in ROWS_FORGET:  # (ntp) rows of a kept table
        if table in tables:
            n = conn.execute(f"SELECT COUNT(*) FROM {table} WHERE {where}").fetchone()[0]
            steps.append(Step("delete-rows", f"{table} ({where})", n, why=why))
    if "fw_counters" in tables:
        gone = " OR ".join(f"({where})" for _t, where, _w in ROWS_FORGET)  # as the run deletes them first
        total, stay = conn.execute(
            f"WITH rest AS (SELECT t, rule FROM fw_counters WHERE NOT ({gone}))"
            f" SELECT COUNT(*), COALESCE(SUM({_fw_last('rest')}), 0) FROM rest"
        ).fetchone()
        steps.append(
            Step("delete-rows", FW_TIMELINE, total - stay, why="one total of each series stays; no timeline")
        )
    return steps


def plan_files(s, live: set[str] | None, querylog: bool = False) -> list[Step]:
    """Every entry of the state and log directories with what forget does to it, plus the pcap and
    report directories and the TV readings wherever the settings put them. `live` is the set of
    realpaths the capture holds open (None: unknown, so no pcap is touched)."""
    steps: list[Step] = []
    seen: set[str] = {os.path.realpath(s.db_path)}  # the store goes row by row (plan_store)
    local = getattr(s, "local_rules", "")
    if local and os.path.isfile(local):  # (site rules) kept, even under the state directory
        seen.add(os.path.realpath(local))
        steps.append(Step("keep", local, *_tree(local), why=LOCAL_RULES_WHY))

    def special(path: str) -> bool:
        real = os.path.realpath(path)
        if real == os.path.realpath(s.pcap_dir):
            steps.extend(_plan_pcaps(path, live))
        elif real == os.path.realpath(s.reports_dir):
            steps.extend(_plan_reports(path))
        else:
            return False
        return True

    dirs = [(s.state_dir, STATE_ENTRIES), (log_dir(s), LOG_ENTRIES)]
    if os.path.dirname(s.gfts_log) != log_dir(s):
        dirs.append((os.path.dirname(s.gfts_log), LOG_ENTRIES))
    for directory, entries in dirs:
        try:
            names = sorted(os.listdir(directory))
        except FileNotFoundError:
            continue
        for name in names:
            path = os.path.join(directory, name)
            if os.path.realpath(path) in seen:
                continue
            seen.add(os.path.realpath(path))
            got = classify(name, entries)
            if got is None:
                steps.append(Step("unclassified", path, *_tree(path), why="not classified: kept"))
                continue
            policy, why = got
            if policy == KEEP:
                steps.append(Step("keep", path, *_tree(path), why=why))
            elif special(path):
                pass
            elif _is_live_log(name, path, s):
                steps.append(Step("empty", path, 1, _size(path), why))
            else:
                steps.append(Step("delete", path, *_tree(path), why=why))
    # the same trees where the settings put them outside the state directory (a test tree, a moved dir)
    for path in (s.pcap_dir, s.reports_dir):
        if os.path.isdir(path) and os.path.realpath(path) not in seen:
            seen.add(os.path.realpath(path))
            special(path)
    for path, why in (
        (s.tvcheck_history, "one power and app line an hour"),
        (s.tvcheck_txt, "the last reading"),
    ):
        if os.path.isfile(path) and os.path.realpath(path) not in seen:
            seen.add(os.path.realpath(path))
            steps.append(Step("empty" if path == s.tvcheck_history else "delete", path, 1, _size(path), why))
    if querylog:
        for path in (s.adguard_querylog, s.adguard_querylog + ".1"):
            if os.path.exists(path):
                act = "empty" if path == s.adguard_querylog else "delete"
                steps.append(Step(act, path, 1, _size(path), "AdGuard's query log (--querylog)"))
    return steps


def _is_live_log(name: str, path: str, s) -> bool:
    """A log a running writer appends to: emptied in place, never unlinked, or the writer would go on
    writing into a file nobody can open (conntrack's redirect, nginx, tvgw-analyze's `>>`). The live
    reading's attempts file too: its writers count only in a file that is there."""
    return os.path.isfile(path) and (name.endswith(".log") or name == ATTEMPTS or path == s.tvcheck_history)


def _plan_pcaps(pcap_dir: str, live: set[str] | None) -> list[Step]:
    if live is None:
        return [Step("keep", pcap_dir, *_tree(pcap_dir), why="cannot tell which file the capture writes")]
    steps = []
    for name in sorted(os.listdir(pcap_dir)):
        path = os.path.join(pcap_dir, name)
        if os.path.realpath(path) in live:
            steps.append(Step("keep", path, 1, _size(path), "the file the capture is writing"))
        elif os.path.isfile(path):
            steps.append(Step("delete", path, 1, _size(path), "a capture"))
    return steps


def _plan_reports(reports: str) -> list[Step]:
    steps = []
    for root, _dirs, files in os.walk(reports):
        for f in sorted(files):
            path = os.path.join(root, f)
            if root == reports and f in REPORTS_KEEP:
                continue
            steps.append(Step("delete", path, 1, _size(path), "a report, proposal or pack"))
    return steps


# ---- the run -----------------------------------------------------------------------------------------
def run(
    s,
    *,
    dry_run: bool = False,
    querylog: bool = False,
    live: Callable[[str], set[str] | None] = pcaps.live_files,
    backup: Callable[[str, str], object] | None = None,
    lock: bool = True,
    now: Callable[[], float] | None = None,  # time.time, read at the call (the tests pin it)
) -> Result:
    """Forget, or with `dry_run` only say what would go. Holds the ingest lock for the whole run, so
    no ingest writes between the store and the files. `backup(db_path, backup_dir)` makes the one
    fresh copy afterwards (`backup.run` by default)."""
    out = Result()
    named = False  # whether the capture files left open were noted for deletion
    lock_fh = None
    if lock and not dry_run:
        os.makedirs(s.state_dir, exist_ok=True)
        lock_path = os.path.join(s.state_dir, ".ingest.lock")
        lock_fh = open(lock_path, "a", encoding="utf-8")  # noqa: SIM115 - held to the end
        with contextlib.suppress(OSError):
            os.chmod(lock_path, 0o600)  # as ingest.run leaves it
        fcntl.flock(lock_fh, fcntl.LOCK_EX)
    try:
        held = live(s.pcap_dir) if os.path.isdir(s.pcap_dir) else set()
        if held is None:
            out.warnings.append("pcaps: cannot tell which file the capture writes (needs root); none deleted")
        conn = db.connect(s.db_path, readonly=dry_run) if os.path.exists(s.db_path) else None
        try:
            if conn is not None:
                out.steps.extend(plan_store(conn))
            out.steps.extend(plan_files(s, held, querylog))
            if not dry_run:
                if conn is not None:
                    _forget_store(conn, s, (now or time.time)(), querylog, held, out)
                    named = True
                    _compact(conn, s, out)
                _forget_files(s, out)
            _machine_rules(s, dry_run, out)
            _home_used(s, dry_run, out)
        finally:
            if conn is not None:
                conn.close()
        if not dry_run:
            _fresh_backup(s, backup, out)
    finally:
        if lock_fh:
            lock_fh.close()
    out.residue = residue(s, querylog, held, named or dry_run)
    return out


def floor(conn: sqlite3.Connection) -> float | None:
    """When the store was last forgotten, for LATE_DAYS after it; None otherwise."""
    try:
        at = db.get_meta(conn, FLOOR_KEY)
    except sqlite3.Error:
        return None
    return float(at) if at else None


def _open_pcaps(pcap_dir: str, live: set[str] | None) -> list[str]:
    """The names of the capture files forget leaves because they are open: every one when the open file
    cannot be told apart."""
    if not os.path.isdir(pcap_dir):
        return []
    return sorted(
        name
        for name in os.listdir(pcap_dir)
        if name.endswith(".pcap") and (live is None or os.path.realpath(os.path.join(pcap_dir, name)) in live)
    )


def doomed_pcaps(conn: sqlite3.Connection) -> frozenset[str]:
    """The capture files the last forget named for deletion (PCAPS_KEY): `tvgw prune-pcaps` reads it."""
    try:
        names = json.loads(db.get_meta(conn, PCAPS_KEY) or "[]")
    except ValueError:
        return frozenset()
    return frozenset(n for n in names if isinstance(n, str)) if isinstance(names, list) else frozenset()


def _forget_store(
    conn: sqlite3.Connection,
    s,
    t: float,
    querylog: bool,
    live: set[str] | None,
    out: Result,
) -> None:
    """Every forgotten table emptied with secure_delete on, in one transaction with the counters'
    timeline, the floor, the cursor resets, the names of the capture files left open and the count the
    clock port's guard reads, which the record held before its counters were folded into one total each."""
    # at the call: ports reads walls, which reads ingest, which reads this module
    from tvgw import listpause, ports

    conn.execute("PRAGMA secure_delete=ON")  # deleted content is overwritten with zeros, not just freed
    with conn:
        for table, (policy, _why) in TABLES.items():
            if policy == FORGET and _exists(conn, table):
                conn.execute(f"DELETE FROM {table}")
        recorded = ports.ntp_seen_recorded(conn, t)  # before its rows go
        for table, where, _why in ROWS_FORGET:  # (ntp)
            if _exists(conn, table):
                conn.execute(f"DELETE FROM {table} WHERE {where}")
        if _exists(conn, "fw_counters"):  # design decision 90: one total of each series, at the floor
            conn.execute(f"DELETE FROM fw_counters WHERE NOT ({FW_LAST})")
            conn.execute("UPDATE fw_counters SET t = ?", (t,))
        conn.executemany("DELETE FROM meta WHERE key=?", [(k,) for k in META_FORGET])
        listpause.forget_reached(conn)  # (pause) the names of its report; the pause itself stays
        _cut_auto_rules(conn)
        db.set_meta(conn, FLOOR_KEY, repr(t))
        cursors = (*CURSORS, QUERYLOG_CURSOR) if querylog else CURSORS
        conn.executemany("DELETE FROM ingest_state WHERE source=?", [(c,) for c in cursors])
        conn.executemany(  # a source with no row yet gets one: its first read would go 30 days back
            "INSERT INTO ingest_state(source, inode, offset, last_t) VALUES (?, 0, 0, ?)"
            " ON CONFLICT(source) DO UPDATE SET last_t = MAX(COALESCE(last_t, 0), excluded.last_t)",
            [(c, t) for c in JOURNAL_CURSORS],
        )
        if _exists(conn, "verify"):
            stamped = conn.execute(
                "SELECT rowid, failures FROM verify WHERE failures LIKE '%(read %'"
            ).fetchall()
            conn.executemany(
                "UPDATE verify SET failures = ? WHERE rowid = ?",
                [(_without_reading_times(failures), rowid) for rowid, failures in stamped],
            )
        db.set_meta(conn, PCAPS_KEY, json.dumps(_open_pcaps(s.pcap_dir, live)))
        ports.keep_ntp_seen(conn, t, recorded)


def _cut_auto_rules(conn: sqlite3.Connection) -> None:
    """(design decision 161) The record of the gateway's own rules, as their file
    (localrules.forget_viewing): an allow was made, and a block taken back, the second an app failed to
    start, and why a block was made is the analyst's free text, which can name an app."""
    from tvgw import ports  # at the call, as `_forget_store` reads it

    rows = conn.execute("SELECT rowid, added_t, decided_t FROM auto_rules").fetchall()
    conn.executemany(
        "UPDATE auto_rules SET added_t = ?, decided_t = ?, reason = NULL, verifier_reason = NULL"
        " WHERE rowid = ?",
        [(ports.midnight(a), None if d is None else ports.midnight(d), rowid) for rowid, a, d in rows],
    )


def _without_reading_times(failures: str) -> str:
    """A `verify.failures` value, a JSON list of failures, with none saying when the TV was read. Each
    failure is cleaned by itself, so that one cannot take words from the next."""
    try:
        listed = json.loads(failures)
    except ValueError:
        listed = None
    if isinstance(listed, list) and all(isinstance(failure, str) for failure in listed):
        return json.dumps([READ_AT.sub("", failure) for failure in listed])
    return READ_AT.sub("", failures)  # not the list of strings verify writes: cleaned as text


def _compact(conn: sqlite3.Connection, s, out: Result) -> None:
    """After the forget is committed: VACUUM when the card has room for it, and an integrity check."""
    size = _size(s.db_path)
    try:
        st = os.statvfs(os.path.dirname(os.path.abspath(s.db_path)))
        room = st.f_bavail * st.f_frsize
    except OSError:
        room = 0
    if room > 2 * size:  # VACUUM writes a whole copy, and the rollback journal beside it
        conn.execute("VACUUM")
    else:
        out.warnings.append(
            f"store: VACUUM skipped, {room // 2**20} MB free for a {size // 2**20} MB file; the deleted rows"
            " are zeroed in place and the file shrinks at the next 30-day check"
        )
    verdict = [r[0] for r in conn.execute("PRAGMA integrity_check")]
    if verdict != ["ok"]:
        out.warnings.append("store: integrity_check after forget: " + "; ".join(verdict)[:200])


def _exists(conn: sqlite3.Connection, table: str) -> bool:
    return (
        conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
        is not None
    )


def _forget_files(s, out: Result) -> None:
    for step in out.steps:
        if step.action not in ("empty", "delete") or step.what == s.db_path:
            continue
        try:
            if step.action == "empty":
                _empty(step.what)
            elif os.path.isdir(step.what) and not os.path.islink(step.what):
                if os.path.realpath(step.what) == os.path.realpath(os.path.join(s.state_dir, "backup")):
                    for f in os.listdir(step.what):  # the directory stays, with its group and mode
                        _unlink(os.path.join(step.what, f))
                else:
                    shutil.rmtree(step.what)
            else:
                _unlink(step.what)
        except OSError as e:
            out.warnings.append(f"{step.what}: {e.strerror or e}")


def _machine_rules(s, dry_run: bool, out: Result) -> None:
    """The machine's file, wherever AUTO_RULES puts it: the rules stay, and which app one was made for, and at
    what time, goes (decision 159). A file that cannot be read or written stops nothing else."""
    path = s.auto_rules
    if not os.path.isfile(path):
        return
    try:
        why = "which app each allow was for, the time, and why each rule was made: the rules stay"
        out.steps.append(Step("cut", path, localrules.viewing_lines(path), why=why))
        if not dry_run and not localrules.forget_viewing(path, s.state_dir):
            out.warnings.append(f"{path}: the rules were being changed, so the apps in it stay; run it again")
    except (OSError, ValueError) as e:  # ValueError: not UTF-8
        out.warnings.append(f"{path}: {e}")


def _home_used(s, dry_run: bool, out: Result) -> None:
    """(design decision 162) What the home network used on this computer: the days go, and the ports and the
    programs stay, since the home-side wall is built from them."""
    from tvgw import homeauto, homewall, ledger  # at the call, as `_forget_store` reads ports

    path = os.path.join(s.state_dir, os.path.basename(homewall.USED))
    home = homewall.Home(spool=ledger.spool_path(s), used=path)
    count = homeauto.read_used(home)
    if count is None:
        return
    try:
        lines = sum(1 for u in count.used if u.day) + len(count.told)
        why = "the day each port was last used, and what the wall refused: the ports stay"
        out.steps.append(Step("cut", path, lines, why=why))
        if not dry_run:
            homeauto.forget(s, home)
    except OSError as e:
        out.warnings.append(f"{path}: {e.strerror or e}")


def _empty(path: str) -> None:
    """Truncate in place under an exclusive lock: the live reading's attempts file is rewritten under its
    writer's lock, which would otherwise put the forgotten lines back between its read and its write."""
    fd = os.open(path, os.O_WRONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        os.ftruncate(fd, 0)
    finally:
        os.close(fd)


def _unlink(path: str) -> None:
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path)
    else:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)


def _fresh_backup(s, backup: Callable[[str, str], object] | None, out: Result) -> None:
    """One copy of the store as it now is, so the daily copy and its check do not wait a day; then any
    copy a backup run made meanwhile from the store before the forget goes too."""
    if not os.path.exists(s.db_path):
        return
    if backup is None:
        from tvgw import backup as backup_mod

        def backup(db_path: str, backup_dir: str) -> object:
            return backup_mod.run(db_path, backup_dir)

    backup_dir = os.path.join(s.state_dir, "backup")
    try:
        made = backup(s.db_path, backup_dir)
    except (OSError, sqlite3.Error, RuntimeError, ValueError) as e:
        out.warnings.append(f"backup: no fresh copy: {e}")
        return
    keep = os.path.basename(getattr(made, "path", "") or "")
    for f in os.listdir(backup_dir):
        if f != keep:
            _unlink(os.path.join(backup_dir, f))
    out.steps.append(Step("backup", os.path.join(backup_dir, keep), 1, _size(os.path.join(backup_dir, keep))))


# ---- after the run -----------------------------------------------------------------------------------
def drop_late(conn: sqlite3.Connection, now: float | None = None) -> int:
    """Delete any row older than the last forget: late evidence (an idle connection's report, the
    capture's open file, AdGuard's buffered lookups) of the time the owner asked to forget. A no-op
    on a store that was never forgotten; LATE_DAYS after the forget the floor is removed and it is a
    no-op again. Each predicate can use its table's time index. The caller commits."""
    from tvgw import ports  # at the call, as `_forget_store` reads it

    now = time.time() if now is None else now
    ports.drop_ntp_seen(conn, now)  # the kept NTP count outlives the floor: its own two weeks
    t = floor(conn)
    if t is None:
        return 0
    if now - t > LATE_DAYS * 86400:
        conn.execute("DELETE FROM meta WHERE key IN (?, ?)", (FLOOR_KEY, PCAPS_KEY))
        return 0
    before = conn.execute("PRAGMA secure_delete").fetchone()[0]
    conn.execute("PRAGMA secure_delete=ON")  # the late rows are zeroed like the ones forget deleted
    n = 0
    try:
        # the counters' kept rows sit at the floor: one below it is a `verify --record` that began
        # before the forget and wrote after it
        for table, col in {**TIME_COLUMNS, "fw_counters": "t"}.items():
            if not _exists(conn, table):
                continue
            if isinstance(col, tuple):
                first, fallback = col
                where, args = f"{first} < ? OR ({first} IS NULL AND {fallback} < ?)", (t, t)
            else:
                where, args = f"{col} < ?", (t,)
            n += conn.execute(f"DELETE FROM {table} WHERE {where}", args).rowcount
    finally:
        # the prune that follows in the same ingest frees its rows the ordinary way
        conn.execute(f"PRAGMA secure_delete={int(before)}")
    return n


def residue(
    s,
    querylog: bool = False,
    live: set[str] | None = frozenset(),
    named: bool = True,
) -> list[str]:
    """What tvgw cannot reach, each with how long it lasts: printed on every run, dry or not. `named` is
    whether the capture files left open could be noted for deletion (there was a
    store to note them in)."""
    days = getattr(s, "journal_days", "14")
    out = [
        f"the systemd journal: kernel log lines and dnsmasq's DHCP lines, kept {days} days by"
        " /etc/systemd/journald.conf.d/60-tvgw.conf (JOURNAL_DAYS); journald cannot delete chosen"
        " entries, and `journalctl --vacuum-time` removes every service's history",
        "AdGuard Home's statistics (top names and clients), until its own interval",
        "copies pulled to a workstation with `make backup`: delete them there",
        "(evidence, requests) copies of the evidence file or the request drafts made by hand, and drafts"
        " `tvgw requests --draft --out` wrote outside the state directory: delete them there",
        "the analyst's requests at Anthropic: 30 days on the standard API, at least 30 days on a"
        " Covered Model such as claude-fable-5-1, 29 days for a Message Batch",
        "GitHub Actions logs of the hardware job from before 2026-11-11, if a failing test quoted a"
        " live value",
        "the card's freed blocks, the rollback journal's among them: flash keeps what was overwritten"
        " until it reuses the block, and only encryption from the start allows a reliable erase",
    ]
    if not querylog:
        out.insert(1, "AdGuard Home's query log: run again with --querylog to empty it")
    days = getattr(s, "pcap_days", 7)
    if not named and (live is None or live):
        out.append(
            "the capture's files: with no store yet there is nowhere to note them for deletion; a file"
            f" that was open stays for PCAP_DAYS ({days} days) once it is read"
        )
    elif live is None:
        out.append(
            "the pcaps: which file the capture writes could not be told, so none was deleted now; each"
            " goes within about two hours of being finished, once ingest has read it (it drops the rows)"
        )
    elif live:
        out.append(
            "the capture's open file: up to an hour before now; it is deleted within about two hours,"
            " once the capture has moved on and ingest has read it (it drops the rows)"
        )
    return out
