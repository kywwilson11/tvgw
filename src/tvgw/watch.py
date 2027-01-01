"""The watch over the gateway's own blocks (design decision 158): the moment an app fails to start while one
of them was refusing something, that block is taken back, for good.

`machine.py` puts a block in force with nobody asked. What breaks an app is a name it needed, so there is one
question, asked for as long as the block stands: did an app fail to start while it was refusing something? How
much the TV streams is never judged: a block that breaks one app changes that little, and an evening without
the TV changes it a lot.

It is asked twice, since neither record can answer alone:

- `look` answers at once, from the live reading's own lines (`tvlive.py`). Each says what the TV's port had
  counted when it was written, so an app that came to the front, went back to the home screen within
  `didit.SHORT` seconds and brought under `didit.LITTLE_DOWN` bytes down is known the second it ends
  (`quick_exit`). The filter's query log says what was refused in those minutes, and by which rule.
- `settled` asks the record the same once an hour (`didit.since`), for what the lines cannot show: a start
  that stalled, a TV with hourly readings alone, an exit whose bytes are not known. A connection's bytes reach
  the record when conntrack lets it go, up to `receipt.SETTLE` seconds later, so it looks that far back each
  time.

A start counts only for an app the gateway has seen working (`didit.eligible`), and only when the TV itself
reported the change to it: an app that was in front when the session to the TV came up, or when the TV woke,
did not fail because it was left within a minute.

An app that failed for another reason in the same minutes takes a good block back too. That costs one block;
the other way round costs the owner's evening.

`tvgw-watch.path` starts `tvgw watch` when the live reading writes a line, and when the hourly job leaves
REQUEST.
"""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import time
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, replace

from tvgw import (
    adguard,
    adguardcfg,
    aghinstall,
    appfront,
    db,
    didit,
    durable,
    ledger,
    localrules,
    machine,
    queries,
    receipt,
    refused,
    tvlive,
    verify,
)
from tvgw.config import Settings
from tvgw.profile import Profile

WHY = ledger.FAILED_BEHIND  # follows "The gateway took back its own block of NAME:" in the brief
# no name: the journal dates the line to the second, which the brief and the page never do
TOOK_BACK = (
    "tvgw watch: an app failed to start behind a block of the gateway's own, so the block is out; sudo tvgw"
    " machine names it"
)
REQUEST = "watch.request"  # beside verify.STATUS, in /run/tvgw: the hourly job asks for `settled`
PLACE = "watch.place"  # beside it: how far the live reading's lines were read
ASKED = "watch.asked"  # in STATE_DIR: when `settled` last ran, which must outlive a restart
# seconds `settled` looks back beyond the run before it: a start that had not settled then, and the two
# readings and the ingest it may still have been waiting for
OVERLAP = receipt.SETTLE + 2 * queries.STANDBY_GAP
LONGEST = 7 * 86400.0  # seconds `settled` looks back at most, however long the gateway was away
# The filter holds the last few lookups in memory, and only its page shows them (`querylog.size_memory`).
# Where tvgw has no password for the page, the file is read again this often, and this many seconds apart
LOG_TRIES, LOG_PAUSE = 13, 10.0
# seconds after which a quick exit no longer waits for the file: the hourly question has been asked by then
LOG_WAIT = 3600.0


# ---- the live reading's lines as stays --------------------------------------------------------------------
@dataclass(frozen=True)
class Stay:
    """One app in front, from the line that brought it there to the one that ended it."""

    line: int  # which of the lines read it began at
    app: str
    start: float
    heard: bool  # the TV reported the change to it: it was not already in front when the session began
    end: float | None = None  # None while it is still in front
    down: int | None = None  # bytes the gateway sent to the TV's port meanwhile, None when not known
    then: str | None = None  # the app the TV showed next, None when it went off or the session ended first


def _sent(line: str) -> int | None:
    """The `tx` of a line `appfront.parse_event` took."""
    n = json.loads(line).get("tx")
    return n if isinstance(n, int) and not isinstance(n, bool) else None


def stays(lines: Iterable[str], heard: bool = False) -> list[Stay]:
    """The events file's lines as stays, the last without an end when its app is still in front. What ends the
    session to the TV, the TV switching off and a clock that was set each end the stay before them with
    nothing shown next, and the app named after them was not heard coming to the front. `heard` says the same
    of an app on the first line."""
    out: list[Stay] = []
    now: Stay | None = None  # the app in front
    sent: int | None = None  # the counter when it came to the front
    for i, line in enumerate(lines):
        e = appfront.parse_event(line)
        if e is None:
            continue
        if e.kind == "app":
            tx = _sent(line)
            if now is not None:
                down = tx - sent if tx is not None and sent is not None and tx >= sent else None
                out.append(replace(now, end=e.t, down=down, then=e.value))
            now, sent, heard = Stay(i, e.value, e.t, heard), tx, True
        elif e.kind != "alive" and not (
            e.kind == "power" and appfront.power_class(e.value, e.detail) != appfront.OFF
        ):
            if now is not None:
                out.append(replace(now, end=e.t))
            now, heard = None, False
    return out if now is None else [*out, now]


def quick_exit(stay: Stay) -> bool:
    """The app was back at the home screen within didit.SHORT seconds of the TV bringing it to the front, with
    almost nothing down. Bytes that are not known say nothing."""
    return (
        stay.heard
        and appfront.app_kind(stay.app) == appfront.APP
        and stay.app not in didit.SYSTEM_APPS
        and stay.end is not None
        and stay.then is not None
        and appfront.app_kind(stay.then) == appfront.HOME
        and stay.end - stay.start < didit.SHORT
        and stay.down is not None
        and stay.down < didit.LITTLE_DOWN
    )


def behind(stay: Stay, refusals: Iterable[adguard.DnsRecord], rules: Iterable[str]) -> list[str]:
    """Which of `rules`, the gateway's own, refused a lookup of the TV's within didit.SLACK seconds of the
    stay. A list's rule of the same text has the list's id, and is not one of them."""
    lo, hi = stay.start - didit.SLACK, (stay.end or stay.start) + didit.SLACK
    found = {r.rule for r in refusals if r.blocked and r.filter_id == 0 and lo <= r.t <= hi}
    return [rule for rule in rules if rule in found]


# ---- where the last look stopped ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Place:
    """The byte of the events file the next look starts at, whether an app on that line was heard coming to
    the front, which only the lines before it say, and where the lines read so far end."""

    at: int = 0
    heard: bool = False
    end: int = 0


def read_place() -> Place | None:
    """None without one: after a restart, and at the first look."""
    try:
        doc = json.loads(verify.read_file(verify.beside(PLACE)))
        return Place(int(doc["at"]), bool(doc["heard"]), int(doc["end"]))
    except (ValueError, TypeError, KeyError):
        return None


def write_place(place: Place) -> None:
    durable.replace(verify.beside(PLACE), json.dumps(asdict(place)) + "\n", mode=0o600)


def read_lines(path: str, at: int) -> list[bytes]:
    """The whole lines of the file from byte `at` on, each with its newline; none without a file."""
    try:
        with open(path, "rb") as fh:
            fh.seek(at)
            data = fh.read()
    except FileNotFoundError:
        return []
    return data[: data.rfind(b"\n") + 1].splitlines(keepends=True)


def size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except FileNotFoundError:
        return 0


# ---- the two looks
# -------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class System:
    """Every call that leaves this module, each replaceable. `refusals` gives the filter's records of the TV
    from a moment on, and the moment they reach; `store` opens the record, which is only read."""

    machine: machine.System
    refusals: Callable[[float], tuple[list[adguard.DnsRecord], float]]
    store: Callable[[], sqlite3.Connection]
    now: Callable[[], float] = time.time
    say: Callable[[str], None] = print


def live(s: Settings, prof: Profile) -> System:
    def refusals(since: float) -> tuple[list[adguard.DnsRecord], float]:
        """As `tvgw refused` reads them: the query log's file, and the page for what the filter still holds in
        memory, where tvgw has the password to ask it."""
        now = time.time()
        cfg = adguardcfg.load_yaml(s.adguard_yaml)
        found, _ = adguard.records_since(aghinstall.querylog_path(cfg, s), since, s.tv_ip)
        try:
            user, password = aghinstall.credentials(cfg)
            base = aghinstall.page_base(cfg)
            held, _ = refused.api_records(
                lambda older: aghinstall.querylog(base, user, password, client=s.tv_ip, older_than=older),
                since,
                s.tv_ip,
            )
        except aghinstall.AskError:
            return found, max((r.t for r in found), default=since)
        return [*found, *held], now

    def store() -> sqlite3.Connection:
        return db.connect(s.db_path, readonly=True, timeout=machine.STORE_WAIT)

    return System(machine.live(s, prof), refusals, store)


@dataclass(frozen=True)
class Watch:
    """One run of the watch."""

    s: Settings
    prof: Profile
    system: System

    def look(self) -> None:
        """Judge every stay that ended since the last look, and take back each block behind a quick exit. It
        reads until nothing more was written, since the path unit does not see a line written while this runs.
        Without a place the stays that had ended by now are old, and only the app in front is kept."""
        path = os.path.join(self.s.state_dir, tvlive.EVENTS_FILE)
        place, read = read_place(), -1
        while (length := size(path)) != read:
            old = place is None
            if (
                place is None or place.end > length
            ):  # (logrotate) cut to nothing since: every line is a new one
                place = Place()
            lines = read_lines(path, place.at)
            found = stays((ln.decode("utf-8", "replace") for ln in lines), place.heard)
            # the first stay that has not ended, or cannot be judged yet, is where the next look starts
            left = next((x for x in found if x.end is None or not (old or self.judged(x))), None)
            at = len(lines) if left is None else left.line
            place = Place(
                place.at + sum(map(len, lines[:at])),
                left is not None and left.heard,
                place.at + sum(map(len, lines)),
            )
            write_place(place)
            read = length

    def judged(self, stay: Stay) -> bool:
        """The stay needs no second look: it was no quick exit, nothing of the gateway's own was behind it, or
        what was is taken back. False while the filter has not written its minutes down, for LOG_WAIT at most,
        and while something else holds the filter's rules."""
        standing = localrules.machine_rules(self.s.auto_rules)
        if not standing or not quick_exit(stay):
            return True
        for left in reversed(range(LOG_TRIES)):
            refusals, until = self.system.refusals(stay.start - didit.SLACK)
            rules = behind(stay, refusals, standing)
            over = until >= stay.end or self.system.now() - stay.end > LOG_WAIT
            if rules or over or not left:
                break
            self.system.machine.sleep(LOG_PAUSE)
        if not rules:
            return over
        with contextlib.closing(self.system.store()) as conn:
            pictures = didit.evidence(conn, self.prof, stay.start, stay.end)
        return not didit.eligible(stay.app, pictures, stay.start) or self.take_back(rules)

    def settled(self) -> None:
        """The same question to the record: every failed start since the last time, shown to the owner or not,
        takes back each block that refused something in its minutes. The time is kept only once no block it
        found stands, so the same minutes are asked about again until then."""
        self.settle()
        now, standing = self.system.now(), localrules.machine_rules(self.s.auto_rules)
        if not standing:
            return
        kept = os.path.join(self.s.state_dir, ASKED)
        try:
            last = min(float(verify.read_file(kept)), now)
        except ValueError:  # the first time
            last = now
        with contextlib.closing(self.system.store()) as conn:
            since = max(last - OVERLAP, now - LONGEST)
            found = didit.since(conn, self.prof, since, now, gw_ip=self.s.gw_ip)
        refused_by = {c.rule for start in [*found.failed, *found.unshown] for c in start.causes}
        if self.take_back([rule for rule in standing if rule in refused_by]):
            durable.replace(kept, f"{now:.0f}\n", mode=0o640)

    def take_back(self, rules: list[str]) -> bool:
        """Whether none of `rules` stands any more. A filter that could not be written is made good by the
        next `settle`; the rules lock held by something else leaves the block for the next look."""
        if rules:
            self.settle()
        for rule in rules:
            done = machine.take_back(self.s, rule, WHY, self.system.machine)
            for line in done.lines if done.code != localrules.OK else [TOOK_BACK]:
                self.system.say(line)
        return not set(rules) & set(localrules.machine_rules(self.s.auto_rules))

    def settle(self) -> None:
        """What an earlier run took back and could not write to the filter goes first."""
        for line in machine.settle(self.s, self.prof, self.system.machine).lines:
            self.system.say(line)


def main(s: Settings, prof: Profile) -> int:
    """`tvgw watch`: 0 whatever it found, and when the filter's rules are held by something else. REQUEST goes
    first, so that a run that stops part way is not asked for the same at every line until the next hour."""
    asked = os.path.exists(verify.beside(REQUEST))
    if asked:
        os.unlink(verify.beside(REQUEST))
    watch = Watch(s, prof, live(s, prof))
    watch.look()
    if asked:
        watch.settled()
    return 0
