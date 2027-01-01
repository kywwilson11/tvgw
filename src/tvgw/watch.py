"""The watch over the gateway's own blocks (design decision 158): the moment an app fails to start while one
of them was refusing something, that block is taken back, for good. And the repair (design decision 159): when
it was a shared list that refused something, that one name is allowed, and the allow stays only if it helped.
Between the two (design decision 161) stands a port wall the gateway put up by itself: one that refused
something as the app failed is taken down.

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

A start with no such block behind it is the port walls' next (`Watch.walls_behind`). What one refused is in
the kernel log, as samples with their times (walls.py); a sample in the start's minutes, by a wall on auto
that `walls.decided` says the gateway put up, takes that wall down for ports.HELD_OFF_DAYS. The watch only
writes that down: its unit cannot load firewall rules, so it leaves ports.REQUEST, and `tvgw-walls.path` has
the firewall built without the wall at once (wallnight.py). A wall the owner wrote in the settings file is not
looked at.

With AUTO_ALLOW=on a failed start with neither behind it is repaired (`Watch.repair`).
What was refused in its minutes is ranked as `didit` ranks causes, and the first name `machine.may_allow`
passes is allowed: one for each failed start, never one the profile or the owner blocks. A strong cause
(`didit.Cause.strong`) is allowed at once, and a name only refused for the first time when the app has failed
`didit.REPEAT` times within minutes. The allow is then on trial, and the same two looks end it: the app's next
start works, and it is kept; the app fails again, and it is taken back and the next name tried; or
`machine.UNPROVEN_DAYS` pass, the one end left once `tvgw forget` took out which app it was for. A kept one
goes when no list refuses the name any more.

`tvgw-watch.path` starts `tvgw watch` when the live reading writes a line, and when the hourly job leaves
REQUEST. Most runs find an app that worked, so what only a failed start needs is read at its first use.
"""

from __future__ import annotations

import contextlib
import functools
import json
import os
import sqlite3
import subprocess
import time
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import asdict, dataclass, replace

from tvgw import appfront, db, durable, later, localrules, names, queries, tvlive
from tvgw.config import Settings
from tvgw.profile import Profile

# this runs at every change of the app in front, and only a failed start needs these (later.py)
adguard = later.module("tvgw.adguard")
adguardcfg = later.module("tvgw.adguardcfg")
aghinstall = later.module("tvgw.aghinstall")
didit = later.module("tvgw.didit")
ingest = later.module("tvgw.ingest")
ledger = later.module("tvgw.ledger")
machine = later.module("tvgw.machine")
ports = later.module("tvgw.ports")
receipt = later.module("tvgw.receipt")
refused = later.module("tvgw.refused")
walls = later.module("tvgw.walls")

# no name: the journal dates the line to the second, which the brief and the page never do
TOOK_BACK = (
    "tvgw watch: an app failed to start behind a block of the gateway's own, so the block is out; sudo tvgw"
    " machine names it"
)
ALLOWED = (
    "tvgw watch: an app failed to start behind a shared list's refusal, so the gateway allowed that one name;"
    " sudo tvgw machine names it"
)
NO_ALLOW = "tvgw watch: an app failed to start, and the name it may need was not allowed"  # with the refusal
ALLOW_OUT = "tvgw watch: an allow of the gateway's own is out; sudo tvgw machine names it"
OPENED = {  # (decision 161) by the wall
    "strict": "tvgw watch: an app failed to start while the gateway was refusing an unusual port, so it opens"
    " those ports again",
    "clock": "tvgw watch: an app failed to start while the gateway was refusing the clock port, so it opens"
    " it again",
}
RUN = "/run/tvgw"  # where verify.STATUS lies, whose module a run has no other use for
REQUEST = "watch.request"  # in RUN: the hourly job asks for `settled`
PLACE = "watch.place"  # in RUN: how far the live reading's lines were read
ASKED = "watch.asked"  # in STATE_DIR: when `settled` last ran, which must outlive a restart
LONGEST = 7 * 86400.0  # seconds `settled` looks back at most, however long the gateway was away
# The filter holds the last few lookups in memory, and only its page shows them (`querylog.size_memory`).
# Where tvgw has no password for the page, the file is read again this often, and this many seconds apart
LOG_TRIES, LOG_PAUSE = 13, 10.0
# seconds after which a quick exit no longer waits for the file: the hourly question has been asked by then
LOG_WAIT = 3600.0


def overlap() -> float:
    """Seconds `settled` looks back beyond the run before it: a start that had not settled then, and the two
    readings and the ingest it may still have been waiting for."""
    return receipt.SETTLE + 2 * queries.STANDBY_GAP


def beside(name: str) -> str:
    return os.path.join(RUN, name)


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
        and stay.end is not None
        and stay.then is not None
        and appfront.app_kind(stay.then) == appfront.HOME
        and stay.end - stay.start < appfront.SHORT
        and stay.down is not None
        and stay.down < appfront.LITTLE_DOWN
        and stay.app not in didit.SYSTEM_APPS  # last: it reads didit
    )


def started(stay: Stay) -> bool:
    """(decision 159) The TV brought the app to the front and it stayed there past didit.SHORT. One that went
    back to the home screen with little down, or with bytes not known, may have stalled: the record says."""
    if not stay.heard or stay.end is None or stay.end - stay.start < appfront.SHORT:
        return False
    back = stay.then is not None and appfront.app_kind(stay.then) == appfront.HOME
    little = stay.down is None or stay.down < appfront.LITTLE_DOWN
    return not (back and little and stay.end - stay.start < didit.STALL_MAX)


def episode(stay: Stay, every: Iterable[Stay]) -> tuple[float, int]:
    """(decision 159) When the run of quick exits that `stay` ends began, and how many it holds, as
    `didit.episodes` counts them: the same app's, each within didit.CLUSTER of the one before, with no start
    that worked between them."""
    first, times, end = stay.start, 0, stay.start
    for x in every:
        if x.app != stay.app or x.start > stay.start:
            continue
        if quick_exit(x) and x.end is not None:
            if not times or x.start - end > didit.CLUSTER:
                first, times = x.start, 0
            times, end = times + 1, x.end
        elif started(x):
            times = 0
    return (first, times) if times else (stay.start, 1)


def behind(stay: Stay, refusals: Iterable[adguard.DnsRecord], rules: Iterable[str]) -> list[str]:
    """Which of `rules`, the gateway's own, refused a lookup of the TV's within didit.SLACK seconds of the
    stay. A list's rule of the same text has the list's id, and is not one of them."""
    lo, hi = stay.start - didit.SLACK, (stay.end or stay.start) + didit.SLACK
    found = {r.rule for r in refusals if r.blocked and r.filter_id == 0 and lo <= r.t <= hi}
    return [rule for rule in rules if rule in found]


def refusing(samples: Iterable[walls.Sample], up: Mapping[str, float], lo: float, hi: float) -> list[str]:
    """(decision 161) Which of the walls `up`, each with the time it went up, refused something from `lo` to
    `hi`. The same samples are logged while a wall only counts, so one from before it went up is no
    refusal."""
    found = {(x.prefix, x.t) for x in samples if lo <= x.t <= hi}
    return [
        wall
        for wall, since in up.items()
        if any(prefix == walls.BY_KEY[ports.KIND[wall]].prefix and t >= since for prefix, t in found)
    ]


# ---- where the last look stopped ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Place:
    """The byte of the events file the next look starts at, whether an app on that line was heard coming to
    the front, which only the lines before it say, and where the lines read so far end."""

    at: int = 0
    heard: bool = False
    end: int = 0


def read_text(path: str) -> str:
    """The file's text, "" without one or when it cannot be read."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def read_place() -> Place | None:
    """None without one: after a restart, and at the first look."""
    try:
        doc = json.loads(read_text(beside(PLACE)))
        return Place(int(doc["at"]), bool(doc["heard"]), int(doc["end"]))
    except (ValueError, TypeError, KeyError):
        return None


def write_place(place: Place) -> None:
    durable.replace(beside(PLACE), json.dumps(asdict(place)) + "\n", mode=0o600)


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
    """Every call that leaves this module, each replaceable. `machine` gives what writes the filter's rules,
    asked for only when they change; `refusals` the filter's records of the TV from a moment on, and the
    moment they reach; `store` opens the record, which is only read; `samples` what the port walls logged
    from a moment on, and raises when the kernel's log cannot be read."""

    machine: Callable[[], machine.System]
    refusals: Callable[[float], tuple[list[adguard.DnsRecord], float]]
    store: Callable[[], sqlite3.Connection]
    samples: Callable[[float], list[walls.Sample]]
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

    def samples(since: float) -> list[walls.Sample]:
        prefixes = "|".join(walls.BY_KEY[key].prefix for key in ports.KIND.values())
        lines = ingest.journal_kernel_lines(f"@{int(since)}", f"({prefixes}): ")
        return walls.parse_samples(lines, since, float("inf"))

    return System(functools.cache(lambda: machine.live(s, prof)), refusals, store, samples)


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
        """The stay needs no second look: it was no quick exit and ended no trial, or what was behind it is
        taken back, taken down or allowed. False while the filter has not written its minutes down, for
        LOG_WAIT at most, and while something else holds the filter's rules."""
        standing = localrules.machine_entries(self.s.auto_rules)
        blocks = [e.rule for e in standing if not localrules.is_allow(e.rule)]
        trial = next((e for e in standing if e.trial == stay.app and e.made <= stay.start), None)
        if trial is not None and started(stay):
            return machine.keep(self.s, trial.rule, self.system.machine())
        if not (blocks or trial or self.repairs() or self.on_auto()) or not quick_exit(stay):
            return True
        shut = self.walls_behind(stay.start - didit.SLACK, stay.end + didit.SLACK, self.walls_up())
        if not (blocks or trial or self.repairs() or shut):
            return True
        path = os.path.join(self.s.state_dir, tvlive.EVENTS_FILE)
        first, times = episode(stay, stays(ln.decode("utf-8", "replace") for ln in read_lines(path, 0)))
        refusals, rules, over = [], [], True
        # with no block of its own that could answer for the start, a wall need not wait for the filter's log
        for left in reversed(range(LOG_TRIES if blocks or not shut else 0)):
            refusals, until = self.system.refusals(first - didit.SLACK)
            rules = behind(stay, refusals, blocks)
            over = until >= stay.end or self.system.now() - stay.end > LOG_WAIT
            if rules or over or not left:
                break
            self.system.machine().sleep(LOG_PAUSE)
        if not rules and not over:
            return False
        lo, hi = first - didit.SLACK, stay.end + didit.SLACK
        with contextlib.closing(self.system.store()) as conn:
            pictures = didit.evidence(conn, self.prof, stay.start, stay.end)
            if not didit.eligible(stay.app, pictures, stay.start):
                return True
            # the whole episode's refusals, as the record judges them: a name first refused at its first exit
            found = didit.of_records(refusals, lo, hi)
            causes = [] if rules or shut else didit.judge(conn, self.prof, found, lo, stay.app, pictures)
        if rules:
            return self.take_back(rules)
        if shut:
            self.take_down(shut)
            return True
        then = {r.name for r in found if r.t >= stay.start - didit.SLACK}
        seen = [
            (names.normalize(r.qname), r.filter_id)
            for r in refusals
            if r.blocked and r.filter_id and lo <= r.t <= hi
        ]
        return self.repair(stay.app, stay.start, causes, times, then, seen)

    def on_auto(self) -> bool:
        """(decision 161) A port wall is the gateway's to put up and take down."""
        return "auto" in (self.s.strict_ports, self.s.clock_port)

    def walls_up(self) -> dict[str, float]:
        """The walls the gateway put up by itself, each with the time it did."""
        return {w: d.since for w, d in ports.closed_by_itself(self.s).items()} if self.on_auto() else {}

    def walls_behind(self, lo: float, hi: float, up: Mapping[str, float]) -> list[str]:
        """Which of the walls `up` refused something from `lo` to `hi`. None when the kernel's log cannot be
        read, which is said."""
        if not up:
            return []
        try:
            return refusing(self.system.samples(lo), up, lo, hi)
        except (OSError, RuntimeError, subprocess.SubprocessError) as e:
            self.system.say(f"tvgw watch: what the port walls refused could not be read: {e}"[:300])
            return []

    def take_down(self, shut: Iterable[str]) -> None:
        """Write each wall down as taken down, and ask for the firewall to be built without it."""
        shut = list(shut)
        for wall in shut:
            ports.put_decided(self.s.state_dir, wall, ports.taken_down(wall, self.system.now()))
            self.system.say(OPENED[wall])
        durable.replace(beside(ports.REQUEST), "".join(f"{wall}\n" for wall in shut), mode=0o600)

    def repair(
        self,
        app: str,
        start: float,
        causes: list[didit.Cause],
        times: int,
        then: Collection[str],
        seen: Iterable[tuple[str, int]] = (),
    ) -> bool:
        """(decision 159) One failed start with no block or wall of the gateway's own behind it: the allow
        on trial for the app did not help and goes, and the first of the causes the gateway may allow is
        allowed. `times` is how often the app failed in the episode, `then` the names refused in this
        start's own minutes, `seen` the lists' refusals the store may not hold yet. False when something
        else holds the filter's rules."""
        allows = localrules.machine_allows(self.s.auto_rules)
        trial = next((e for e in allows if e.trial == app), None)
        if trial is not None:
            if start < trial.made or trial.name in then:  # it was not in force yet
                return True
            if not self.take_back([trial.rule], ledger.STILL_FAILED):
                return False
        elif self.answered(app, start, allows):
            return True
        likely = [c.name for c in causes if c.strong or (c.likely and times >= didit.REPEAT)]
        if not self.repairs() or not likely:
            return True
        self.settle()
        now = self.system.now()
        with contextlib.closing(self.system.store()) as conn:
            if not machine.allows_left(conn, self.s, now):
                return True
            may = (n for n in likely if not machine.may_allow(conn, self.s, self.prof, n, app, now, seen))
            name = next(may, None)
        if name is None:
            return True
        why = machine.allow(self.s, name, app, self.system.machine())
        self.system.say(f"{NO_ALLOW} ({why})" if why else ALLOWED)
        return why != machine.RULES_BUSY

    def repairs(self) -> bool:
        """A failed start is repaired: the setting says so, and there is a record to judge it by."""
        return self.s.auto_allow == "on" and os.path.exists(self.s.db_path)

    def answered(self, app: str, start: float, allows: list[localrules.MachineRule]) -> bool:
        """An allow was made, or taken back, for this start already: the record shows it again every hour
        until it is old. A kept allow names no app, so it counts for any."""
        dropped = localrules.dropped_allows(self.s.auto_rules, self.system.now())
        done = [(e.trial, e.made) for e in allows] + [(d.app, d.t) for d in dropped]
        return any(whose in ("", app) and t >= start for whose, t in done)

    def settled(self) -> None:
        """The same question to the record: every failed start since the last time, shown to the owner or not,
        takes back each block that refused something in its minutes, one with none behind it takes down a wall
        of the gateway's that did, and one with neither is repaired.
        The time is kept only once no block it found stands, so the same minutes are asked about again until
        then."""
        self.settle()
        now, standing = self.system.now(), localrules.machine_rules(self.s.auto_rules)
        if not standing and not self.repairs() and not self.walls_up():
            return
        kept = os.path.join(self.s.state_dir, ASKED)
        try:
            last = min(float(read_text(kept)), now)
        except ValueError:  # the first time
            last = now
        with contextlib.closing(self.system.store()) as conn:
            since = max(last - overlap(), now - LONGEST)
            found = didit.since(conn, self.prof, since, now, gw_ip=self.s.gw_ip)
        failed = [*found.failed, *found.unshown]
        refused_by = {c.rule for start in failed for c in start.causes}
        blocks = [rule for rule in standing if not localrules.is_allow(rule)]
        done = self.take_back([rule for rule in blocks if rule in refused_by])
        if self.trials(failed, found.working, blocks) and self.expired(now) and done:
            durable.replace(kept, f"{now:.0f}\n", mode=0o640)

    def trials(
        self, failed: list[didit.FailedStart], working: list[tuple[str, float]], blocks: list[str]
    ) -> bool:
        """(decision 159) What the record says of each app's starts, in the order they came: the first after
        an allow was made ends its trial. A block of the gateway's own, also one taken back on that day or
        since, answers for the starts behind it, and so does a wall (decision 161); an app that worked since
        needs no new allow."""
        back = localrules.machine_taken_back(self.s.auto_rules)
        done = True
        for t, app, start in sorted(
            [*((t, app, None) for app, t in working), *((f.start, f.app, f) for f in failed)],
            key=lambda x: x[:2],
        ):
            if start is None:
                for e in localrules.machine_allows(self.s.auto_rules):
                    if e.trial == app and e.made <= t:
                        done &= machine.keep(self.s, e.rule, self.system.machine())
                continue
            day = time.strftime("%Y-%m-%d", time.localtime(t))
            own = {*blocks, *(f"||{name}^" for name, when in back.items() if when >= day)}
            if not own & {c.rule for c in start.causes} and not self.walled(start.window, t):
                then = {c.name for c in start.causes}
                since = any(a == app and at > t for a, at in working)
                done &= self.repair(app, t, [] if since else start.causes, start.times, then)
        return done

    def walled(self, window: tuple[float, float], t: float) -> bool:
        """(decision 161) A wall of the gateway's refused something in `window`, and is taken down for it, or
        was taken down on the day of the start, `t`, or since, which the record goes on showing for hours."""
        if shut := self.walls_behind(*window, self.walls_up()):
            self.take_down(shut)
            return True
        if not self.on_auto():
            return False
        day, decided = ports.midnight(t), ports.read_decided(self.s.state_dir)
        # the port walls alone: the home-side wall's line says nothing of an app (design decision 163)
        gone = {
            w: day
            for w, d in decided.items()
            if w in ports.KIND and d.why == ports.TAKEN_DOWN and d.since >= day
        }
        return bool(self.walls_behind(*window, gone))

    def expired(self, now: float) -> bool:
        """(decision 159) The allows nothing proved in machine.UNPROVEN_DAYS go, and so do the kept ones no
        shared list refuses any more. Neither is remembered: the name may be tried again."""
        allows = localrules.machine_allows(self.s.auto_rules)
        old = [e.rule for e in allows if e.on_trial and now - e.made > machine.UNPROVEN_DAYS * machine.DAY]
        unlisted = machine.unlisted(self.s, self.prof, [e.name for e in allows if not e.on_trial])
        free = [e.rule for e in allows if not e.on_trial and e.name in unlisted]
        return self.take_back(old, ledger.UNPROVEN, False) and self.take_back(free, ledger.UNLISTED, False)

    def take_back(self, rules: list[str], why: str | None = None, remember: bool = True) -> bool:
        """Whether none of `rules` stands any more; `why` is ledger.FAILED_BEHIND when not given. A filter
        that could not be written is made good by the next `settle`; the rules lock held by something else
        leaves the rule for the next look."""
        if not rules:
            return True
        self.settle()
        for rule in rules:
            system = self.system.machine()
            done = machine.take_back(self.s, rule, why or ledger.FAILED_BEHIND, system, remember=remember)
            out = ALLOW_OUT if localrules.is_allow(rule) else TOOK_BACK
            for line in done.lines if done.code != localrules.OK else [out]:
                self.system.say(line)
        return not set(rules) & set(localrules.machine_rules(self.s.auto_rules))

    def settle(self) -> None:
        """What an earlier run took back and could not write to the filter goes first."""
        for line in machine.settle(self.s, self.prof, self.system.machine()).lines:
            self.system.say(line)


def main(s: Settings, prof: Profile) -> int:
    """`tvgw watch`: 0 whatever it found, and when the filter's rules are held by something else. REQUEST goes
    first, so that a run that stops part way is not asked for the same at every line until the next hour."""
    asked = os.path.exists(beside(REQUEST))
    if asked:
        os.unlink(beside(REQUEST))
    watch = Watch(s, prof, live(s, prof))
    watch.look()
    if asked:
        watch.settled()
    return 0
