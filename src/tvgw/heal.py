"""(decision 156) The gateway runs its own fixes: a failed check whose fix is one command is fixed here.

REMEDIES names, for a check, the command a person was told to type (the third sentence of `verify.PLAIN`) and
the words for what it did. A check has a remedy only when all of these hold:

- the fix is a command of tvgw's own, or a start or restart of a unit of tvgw's own, that `verify.PLAIN` tells
  a person to run;
- it is safe to run when nothing is wrong, and running it twice does what running it once does;
- it can only put protection back, never lower it: it allows no name, stops no wall, ends no check, changes no
  setting and no rule of the owner's;
  `home_wall`'s is the one exception (decision 163): `tvgw home refresh` takes the home-side wall down when it
  cannot let ssh in, and its `last` command does once no try is left, since a wall that stays wrong there is
  an owner locked out of the gateway;
- it needs nothing only a person has (a password, the TV's remote, a choice), installs no package, restarts no
  computer, and is not an update.

Three units that are not tvgw's count as its own in `services`: AdGuard Home, dnsmasq and nginx. The installer
sets them up, and the TV's path runs through them. They are started when they have stopped, never restarted.

Every other check is in PERSON with the reason, so a new check cannot be added without deciding
(tests/unit/test_heal.py).

The recorded 10-minute run ends in `after_run()`: when a check with a remedy fails and a try is due, it leaves
REQUEST, a file of check names, which `tvgw-heal.path` watches; while every check holds it writes nothing.
`tvgw-heal.service` then runs `tvgw heal`, which asks the checks again first, runs the remedies of those that
still fail (the firewall's, the filter's, the rest), each command once, and asks once more. A try that did
not help is made again after WAITS, and after the last of them the check waits for a person until it has held
once. A check whose fixes held HELD_A_DAY times in a day and fails again is being undone by something the fix
does not touch: it gets no fix until a day has passed since the last, and `tvgw status` says so. TRIES keeps
check names, times and exit codes, and nothing else. `tvgw status` reads NEXT for when the gateway tries
again.

The doctor (`tvgw doctor`) is the person's side: it explains every finding and asks before each fix. Every way
this module touches the machine is a field of Env, so the tests run nothing.
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import sqlite3
import sys
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace

from tvgw import (
    aghuser,
    config,
    doctor,
    durable,
    guard,
    homewall,
    ledger,
    listpause,
    localrules,
    setup,
    since,
    status,
    updates,
    verify,
)
from tvgw.config import Settings
from tvgw.profile import Profile

Argv = tuple[str, ...]
Steps = Callable[[verify.Check, Settings], tuple[Argv, ...]]

REQUEST = "heal.request"  # beside verify.STATUS: the checks to fix, one name a line, root's alone
NEXT = verify.HEAL_NEXT  # beside it: when the gateway next tries each failed check, for `tvgw status`
# in STATE_DIR: {check: [[epoch, exit code or null while it runs], ...]}; under HELD {check: [epoch, ...]},
# the gateway's last fixes that held; under TOLD the checks `tvgw status`'s log has said keep coming back
TRIES = "heal.json"
HELD, TOLD = "held", "told"
BY_REQUEST = "TVGW_HEAL_REQUEST"  # tvgw-heal.service sets it: fix what REQUEST names, not all that fails
# seconds after the try before it in which the next is not made; as many tries as it has entries
WAITS = (0, 3600, 6 * 3600)
DAY = 24 * 3600
HELD_A_DAY = 6  # fixes that held within a DAY; the check's next failure is then a person's (undone_until)

FIREWALL, FILTER, REST = "firewall", "filter", "rest"
STAGES = (FIREWALL, FILTER, REST)  # each starts from the checks as the stage before it left them

APPLY: Argv = (doctor.TVGW_APPLY,)
START_TVGW: Argv = ("systemctl", "start", "tvgw")  # does nothing to an active one; never a restart (TV dark)
START_LISTS: Argv = ("systemctl", "start", "tvgw-doh-update")
INGEST: Argv = ("systemctl", "start", "tvgw-analyze")
BACKUP: Argv = ("systemctl", "start", "tvgw-backup")
HOME_REFRESH: Argv = ("tvgw", "home", "refresh")
HOME_DOWN: Argv = (*HOME_REFRESH, "--down")
ADGUARD_USER: Argv = ("tvgw", "adguard", "user")

# Seconds a command may take before it is given up: what the doctor gives a fix, a unit's own start timeout
# where `systemctl start` waits for a job to end, and for any other unit longer than systemd's 90 seconds
LIMIT, UNIT_LIMIT = 600, 180
LIMITS = {START_LISTS: 330, BACKUP: 630, INGEST: 46 * 60}


@dataclass(frozen=True)
class Remedy:
    """`steps` gives the commands for what the check found: none when this finding is a person's to fix."""

    stage: str
    steps: Steps
    did: str  # follows "the gateway"
    # what the gateway's own run does in their place once no try is left, or the fix keeps being undone
    last: tuple[Argv, ...] = ()


def always(*argvs: Argv) -> Steps:
    return lambda c, s: argvs


def own_units(c: verify.Check, s: Settings) -> tuple[Argv, ...]:
    """The stopped units of tvgw's own and the three the TV's path runs through, started in one command.
    Started and not restarted: one that came back meanwhile is left alone. AdGuard Home without its settings
    file is a person's: started, it would serve its first-run page, with no password, to the whole home
    network (aghinstall leaves it stopped for that)."""
    # imported here, not at the head: it needs PyYAML, and tools/docgen.py reads REMEDIES without it
    from tvgw import aghinstall

    units = [
        u
        for u in doctor.down_units(c)
        if (u == "tvgw" or u.startswith("tvgw-") or u in config.NOT_CO_TENANTS)
        and (u != aghinstall.SERVICE or os.path.exists(s.adguard_yaml))
    ]
    return (("systemctl", "start", *units),) if units else ()


def capture(c: verify.Check, s: Settings) -> tuple[Argv, ...]:
    """tvgw-pcap's restart stops and starts both captures, and each asks CAPTURE_MODE whether it is the one
    (PartOf= and ExecCondition=). In headers mode the rule that feeds the capture is the apply's to load."""
    return (*((APPLY,) if s.capture_mode == "headers" else ()), ("systemctl", "restart", "tvgw-pcap"))


def lists(c: verify.Check, s: Settings) -> tuple[Argv, ...]:
    """No steps while refreshes are held back: whether the source meant its change is a person's to say."""
    return () if "held back" in c.detail else (START_LISTS,)


def cast(c: verify.Check, s: Settings) -> tuple[Argv, ...]:
    """No steps when avahi-daemon is down: it is not tvgw's own."""
    return () if "avahi-daemon" in c.detail else (("tvgw", "cast", "--refresh"),)


def home_wall(c: verify.Check, s: Settings) -> tuple[Argv, ...]:
    """Steps only for a wall that shuts out what it must let in (decision 163)."""
    return (HOME_REFRESH,) if c.detail in (homewall.SSH_SHUT, homewall.KEPT_SHUT) else ()


# after a home refresh that took the wall down, and after HOME_DOWN
_HOME_NO_SSH = "took the wall on its home side down, since it could not let ssh in"
_HOME_GIVEN_UP = "took the wall on its home side down, since rendering it again did not help"
# after a move of the filter to a user of its own that did not prove itself
_USER_TAKEN_BACK = "put the filter back to how it ran before, since it did not work without root"
_FIREWALL_BACK = "put its firewall rules back in force"
_FILTER_BACK = "wrote the filter's settings again"
_TV_SERVICE_BACK = "started a service the TV needs that had stopped"
_LIST_BACK = "fetched the list of encrypted-lookup servers again"
# in the order the commands of one stage run: what the TV's path needs first, the longest job last
REMEDIES: dict[str, Remedy] = {
    "ruleset": Remedy(FIREWALL, always(START_TVGW, APPLY), _FIREWALL_BACK),
    "forwarding": Remedy(
        FIREWALL, always(START_TVGW, APPLY), "switched the TV's way to the internet back on"
    ),
    "ruleset_unchanged": Remedy(FIREWALL, always(APPLY), _FIREWALL_BACK),
    "applied_current": Remedy(FIREWALL, always(APPLY), _FIREWALL_BACK),
    "ipv6_off": Remedy(FIREWALL, always(APPLY), _FIREWALL_BACK),
    "ipv6_guard": Remedy(FIREWALL, always(APPLY), _FIREWALL_BACK),
    "tv_route": Remedy(FIREWALL, always(APPLY), _FIREWALL_BACK),
    "gw_reply_route": Remedy(FIREWALL, always(APPLY), _FIREWALL_BACK),
    "policy_rule": Remedy(FIREWALL, always(APPLY), _FIREWALL_BACK),
    "dnsgate": Remedy(FIREWALL, always(APPLY), _FIREWALL_BACK),
    "guard_present": Remedy(
        FIREWALL, always(("systemctl", "reload-or-restart", "tvgw-guard")), "put the second wall back"
    ),
    "home_wall": Remedy(FIREWALL, home_wall, "rendered the wall on its home side again", last=(HOME_DOWN,)),
    # (decision 165) the filter's own files given back, with no restart; or, where a power cut ended its move
    # to a user of its own, the move proven now or undone. It comes before the filter's other fixes, which
    # need one that runs. Its tries never end (`last`): with the uplink down the proof waits for the
    # upstreams, and nobody else would make it
    "adguard_user": Remedy(
        FILTER, always(ADGUARD_USER), "set up the filter's own account again", last=(ADGUARD_USER,)
    ),
    "resolver_rewrite": Remedy(FILTER, always(("tvgw", "adguard", "apply")), _FILTER_BACK),
    "resolver_must_allow": Remedy(FILTER, always(("tvgw", "adguard", "apply")), _FILTER_BACK),
    "adguard_pinned": Remedy(
        FILTER, always(("tvgw", "adguard", "service")), "kept the filter from replacing itself again"
    ),
    "services": Remedy(REST, own_units, "restarted a service of its own that had stopped"),
    "capture": Remedy(REST, capture, "restarted the capture"),
    "flowlog_events": Remedy(
        REST,
        always(APPLY, ("systemctl", "start", "tvgw-flowlog")),
        "started its log of the TV's connections again",
    ),
    "web": Remedy(REST, always(("systemctl", "restart", "tvgw-web")), "restarted the page for your phone"),
    "cast": Remedy(REST, cast, "announced the TV on your home network again"),
    "doh4_loaded": Remedy(REST, lists, _LIST_BACK),
    "doh4_fresh": Remedy(REST, lists, _LIST_BACK),
    "store_backup": Remedy(REST, always(BACKUP), "made a new copy of its record"),
    "ingest_fresh": Remedy(REST, always(INGEST), "read its logs again"),
}
# the checks with no remedy, each with the reason; a warning never starts one, so a check that can only warn
# has none (verify.FAIL_AFTER)
_WARNS = "it can only warn"
PERSON: dict[str, str] = {
    "apply_held": "undone on purpose",
    "apply_confined": _WARNS,  # and the next version's install tries the sandbox again
    "vpn_dnat_idle": "its count outlasts the fix",
    "doh4_held": _WARNS,
    "tv_paths": "only the TV's menus",
    "adguard_version": "an update, not a fix",
    "list_sentinels": "no command; the filter retries",
    "machine_rules_live": _WARNS,  # and the watch settles it within the hour (machine.settle)
    "names_tap": _WARNS,
    "guard_quiet": _WARNS,
    "cotenants_denied": _WARNS,
    "listeners": _WARNS,
    "dnsmasq_caps": _WARNS,
    "tv_side_others": "a cable to look at",
    "store_version": "needs the newer tvgw",
    "jobs": _WARNS,
    "disk": "deleting records is a choice",
    "clock_synced": "sets itself once online",
    "uplink_ipv4": "the router's or the cable's",
    "uplink_router": "has its own rejoin",
    "wan_gateway": "the uplink's, like the rejoin",
    "forward_policy": "another program's firewall",
    "input_policy": "another program's firewall",
    "tv_port_neighbours": _WARNS,
    "uplink_quality": _WARNS,
    "updates": _WARNS,
    "gateway_health": _WARNS,
    "quic_fallback": _WARNS,
    "iptables_legacy": _WARNS,
    "tv_probe": "a test, fixes nothing",
}


def steps(c: verify.Check, s: Settings) -> tuple[Argv, ...]:
    """The commands that fix this finding; none for a check that passes, warns, or is a person's."""
    return () if c.ok or c.name not in REMEDIES else REMEDIES[c.name].steps(c, s)


def did(name: str, argvs: tuple[Argv, ...], codes: dict[Argv, int]) -> str:
    """What the gateway did for a check, in the words that follow "the gateway"; `codes` has each command's
    exit code."""
    if argvs == (HOME_DOWN,):
        return _HOME_GIVEN_UP
    if name == "home_wall" and codes[HOME_REFRESH] == homewall.TOOK_DOWN:
        return _HOME_NO_SSH
    if name == "adguard_user" and codes[ADGUARD_USER] == aghuser.TOOK_BACK:
        return _USER_TAKEN_BACK
    for_the_tv = name == "services" and any(unit in config.NOT_CO_TENANTS for argv in argvs for unit in argv)
    return _TV_SERVICE_BACK if for_the_tv else REMEDIES[name].did


def limit(argv: Argv) -> int:
    return LIMITS.get(argv, UNIT_LIMIT if argv[0] == "systemctl" else LIMIT)


# ---- the tries ------------------------------------------------------------------------------------------
Try = tuple[float, int | None]  # when it began, its exit code (None: it has not ended, or never did)
Tries = dict[str, list[Try]]


@dataclass
class Kept:
    """What TRIES holds."""

    tries: Tries = field(default_factory=dict)  # those made since each check last held
    held: dict[str, list[float]] = field(default_factory=dict)  # when the last HELD_A_DAY that held began
    told: frozenset[str] = frozenset()  # the checks of `held` already said to keep coming back


def read_kept(state_dir: str) -> Kept:
    """TRIES; a file or an entry that cannot be read is no try and no fix."""
    try:
        doc = json.loads(verify.read_file(os.path.join(state_dir, TRIES)) or "{}")
    except ValueError:
        return Kept()
    if not isinstance(doc, dict):
        return Kept()

    def try_(row) -> Try:
        t, rc = row
        return _time(t), None if rc is None else int(rc)

    held = _rows(doc.get(HELD), _time, HELD_A_DAY)
    told = doc.get(TOLD)
    return Kept(
        _rows(doc, try_, len(WAITS)), held, frozenset(held) & set(told if isinstance(told, list) else ())
    )


def _time(value) -> float:
    if not math.isfinite(t := float(value)):
        raise ValueError(value)
    return t


def _rows(doc, row: Callable, newest: int) -> dict[str, list]:
    """The `newest` rows of each check in `doc`, each read by `row`; a check with one it cannot read is left
    out."""
    out: dict[str, list] = {}
    for name in REMEDIES if isinstance(doc, dict) else ():
        with contextlib.suppress(KeyError, TypeError, ValueError, OverflowError):
            if rows := [row(r) for r in doc[name]]:
                out[name] = rows[-newest:]
    return out


def write_kept(state_dir: str, kept: Kept) -> None:
    doc = {
        **kept.tries,
        **({HELD: kept.held} if kept.held else {}),
        **({TOLD: sorted(kept.told)} if kept.told else {}),
    }
    durable.replace(os.path.join(state_dir, TRIES), json.dumps(doc) + "\n", mode=0o640)


def next_try(tries: list[Try], now: float) -> float | None:
    """When the next try may be made, `now` for at once, None when none is left. A last try later than `now`
    was made before the clock went back: it holds nothing off."""
    if len(tries) >= len(WAITS):
        return None
    last = tries[-1][0] if tries else -math.inf
    return now if last > now else max(now, last + WAITS[len(tries)])


def undone_until(held: list[float], now: float) -> float | None:
    """When a check that keeps coming back may be fixed again: DAY after the last of HELD_A_DAY fixes that
    held within a DAY. None when nothing holds its fix off, as when the last is later than `now`
    (next_try)."""
    if len(held) < HELD_A_DAY or held[-1] - held[0] >= DAY or not held[-1] <= now < held[-1] + DAY:
        return None
    return held[-1] + DAY


def spent(kept: Kept, name: str, now: float) -> bool:
    """No try is left for the check, or what fixes it keeps being undone."""
    return (
        next_try(kept.tries.get(name, []), now) is None
        or undone_until(kept.held.get(name, []), now) is not None
    )


def when(kept: Kept, failed: Iterable[str], now: float) -> dict[str, float]:
    """NEXT's line for each failed check: when its next try may be made, or under verify.HEAL_UNDONE when a
    check that keeps coming back may be fixed again. None for a check with no try left, unless its remedy has
    a `last` command, which is then due at once."""
    at = {}
    for name in failed:
        if REMEDIES[name].last and spent(kept, name, now):
            at[name] = now
        elif (until := undone_until(kept.held.get(name, []), now)) is not None:
            at[verify.HEAL_UNDONE + name] = until
        elif (due := next_try(kept.tries.get(name, []), now)) is not None:
            at[name] = due
    return at


# ---- the recorded run's side -----------------------------------------------------------------------------
def settled_at(read: Callable[[str], str], mtime: Callable[[str], float | None], now: float) -> float:
    """When a failure of a verify.SETTLING check is more than a start still under way: updates.SETTLE_WAIT
    after the later of the boot and the last apply, in which every install ends."""
    up, applied = verify._uptime(read), mtime(verify.APPLIED)
    started = [t for t in (None if up is None else now - up, applied) if t is not None]
    return max(started, default=-math.inf) + updates.SETTLE_WAIT


def after_run(
    s: Settings,
    r: verify.Result,
    run: verify.Runner,
    read: Callable[[str], str],
    mtime: Callable[[str], float | None],
) -> None:
    """The end of a recorded run. A check that held forgets its tries, and a check not fixed for a DAY the
    fixes that held. For each failed check with a remedy and a try left, NEXT says when that is; REQUEST names
    those due now. One that keeps coming back is said so in NEXT, and once in `tvgw status`'s log. Nothing is
    asked while `tvgw-heal.path` does not run (the owner switched it off, or the package is going) or before
    setup has found the TV: an apply would then let every address of the TV's network through
    (doctor.STARTS_FIREWALL). Raises OSError; verify.main says so and the run goes on as it would have."""
    was = read_kept(s.state_dir)
    passed = {c.name for c in r.checks if c.ok}
    held = {name: times for name, times in was.held.items() if r.t < times[-1] + DAY}
    tries = {name: kept for name, kept in was.tries.items() if name not in passed}
    kept = Kept(tries, held, was.told & held.keys())
    if kept != was:
        write_kept(s.state_dir, kept)
    failed = [c.name for c in r.checks if steps(c, s)]
    at: dict[str, float] = {}
    undone: set[str] = set()
    if (
        failed
        and doctor.tv_known(s)
        and run(["systemctl", "is-active", verify.HEAL_PATH]).strip() == "active"
    ):
        settled = settled_at(read, mtime, r.t)
        at = when(kept, failed, r.t)
        at |= {name: max(due, settled) for name, due in at.items() if name in verify.SETTLING}
        undone = {name for name in failed if verify.HEAL_UNDONE + name in at}
        if r.t < settled:  # it may only be starting, which nothing undid
            undone -= verify.SETTLING
    write_next(at)
    due_now = [name for name, t in at.items() if t <= r.t]
    if due_now:
        guard.write_atomic(verify.beside(REQUEST), "".join(f"{name}\n" for name in due_now), 0o600)
    if new := sorted(undone - kept.told):  # kept before it is said, so that it is said once
        write_kept(s.state_dir, replace(kept, told=kept.told.union(new)))
        since.add([since.Event(r.t, since.HEAL, name, COMES_BACK.format(name)) for name in new])


def write_next(at: dict[str, float]) -> None:
    """NEXT as `at`, whole; no file when nothing waits for a try."""
    if at:
        verify.write_notes(at, verify.beside(NEXT))
    else:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(verify.beside(NEXT))


# ---- tvgw heal -------------------------------------------------------------------------------------------
@dataclass
class Env:
    """Every way a heal touches the machine; live_env() is the real system."""

    check: Callable[[], verify.Result]  # every check but the probe's, which sends packets
    run: Callable[[Argv, float], int]  # a command and its time limit -> its exit code
    lock: Callable[[], contextlib.AbstractContextManager]  # the installer's; raises when it is held
    rules: Callable[[], contextlib.AbstractContextManager[bool]]  # localrules.exclusive
    paused: Callable[[], bool]  # a pause of the shared lists is in force
    say: Callable[[str], None] = print
    clock: Callable[[], float] = time.time
    sleep: Callable[[float], None] = time.sleep


def take_request() -> set[str]:
    """The checks REQUEST names, and the file gone. What it holds is only ever looked up in REMEDIES."""
    path = verify.beside(REQUEST)
    names = set(verify.read_file(path).split())
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)
    return names & REMEDIES.keys()


def heal(s: Settings, env: Env, requested: bool) -> None:
    """One heal. `requested` is the unit's: the checks REQUEST names whose next try is due. A person's fixes
    every check that fails now, at once. While an install holds the lock nothing is done and REQUEST stays:
    the next recorded run writes it again, which is what starts the unit."""
    with contextlib.ExitStack() as held:
        try:
            held.enter_context(env.lock())
        except (setup.SetupError, OSError) as e:
            env.say(f"tvgw heal: {e}; nothing was changed")
            return
        asked = take_request() if requested else set(REMEDIES)
        if not asked:
            return
        if not doctor.tv_known(s):
            env.say(f"tvgw heal: {doctor.NO_TV_YET}")
            return
        _Heal(s, env, requested, asked).go()


class _Heal:
    """One heal under the lock: what it was asked, what it ran and what it has to tell."""

    def __init__(self, s: Settings, env: Env, requested: bool, asked: set[str]) -> None:
        self.s, self.env, self.requested, self.asked = s, env, requested, asked
        self.kept = read_kept(s.state_dir)
        self.codes: dict[Argv, int] = {}  # each command run, once
        self.tried: dict[str, tuple[Argv, ...]] = {}  # each check a remedy was run for, and its commands

    def go(self) -> None:
        seen = first = self.env.check()
        for stage in STAGES:
            todo = self.todo(seen, stage)
            ran = self.fix_filter(todo) if stage == FILTER else self.fix(todo)
            if ran and stage != STAGES[-1]:
                seen = self.env.check()
        if self.tried:
            seen = self.settle()
            self.tell(seen)
        if not self.requested:
            self.answer(first, seen)

    def todo(self, seen: verify.Result, stage: str) -> dict[str, tuple[Argv, ...]]:
        """The checks of `stage` that still fail and may be tried now, in REMEDIES' order, with steps."""
        failed = {c.name: found for c in seen.checks if (found := steps(c, self.s))}
        now = self.env.clock()
        if self.requested:
            failed |= {n: REMEDIES[n].last for n in failed if REMEDIES[n].last and spent(self.kept, n, now)}
        return {
            name: failed[name]
            for name, remedy in REMEDIES.items()
            if remedy.stage == stage
            and name in failed
            and name in self.asked
            and name not in self.tried
            and (not self.requested or when(self.kept, [name], now).get(name) == now)
        }

    def fix_filter(self, todo: dict[str, tuple[Argv, ...]]) -> bool:
        """fix() under the rules lock, and not at all while a pause holds the shared lists off."""
        if not todo:
            return False
        if self.env.paused():
            self.env.say("tvgw heal: the shared lists are paused, so the filter is left as it is")
            return False
        with self.env.rules() as mine:
            if not mine:
                self.env.say("tvgw heal: another change to the filter is running, so it is left as it is")
            return mine and self.fix(todo)

    def fix(self, todo: dict[str, tuple[Argv, ...]]) -> bool:
        """Run the steps of `todo`, each command once in a heal; whether any was. Each try is kept before it
        starts, so one that is killed counts too. A try that cannot be kept is not made: it would be made
        every 10 minutes for ever."""
        if not todo:
            return False
        now = self.env.clock()
        tries = self.kept.tries
        begun = {name: [*tries.get(name, []), (now, None)][-len(WAITS) :] for name in todo}
        try:
            write_kept(self.s.state_dir, replace(self.kept, tries={**tries, **begun}))
        except OSError as e:
            print(f"tvgw heal: nothing was done, since a try could not be kept: {e}", file=sys.stderr)
            return False
        tries.update(begun)
        self.tried |= todo
        for argv in dict.fromkeys(argv for argvs in todo.values() for argv in argvs):
            if argv not in self.codes:
                self.codes[argv] = self.env.run(argv, limit(argv))
        return True

    def settle(self) -> verify.Result:
        """The checks once more, and again for updates.SETTLE_WAIT while all that still fail may only be
        starting (verify.SETTLING)."""
        last: list[verify.Result] = []

        def ask() -> dict:
            last.append(self.env.check())
            return {"checks": [c.as_dict() for c in last[-1].checks if c.name in self.tried]}

        updates.settled_failures(ask, verify.SETTLING, self.env.sleep)
        return last[-1]

    def tell(self, seen: verify.Result) -> None:
        """What each try did: its line in the change ledger and in `tvgw status`'s log, and the tries, NEXT
        and the status file as they are now. A person's fix that held is not counted to HELD_A_DAY."""
        now = self.env.clock()
        holds = {c.name for c in seen.checks if c.ok}
        tries = self.kept.tries
        events = []
        for name, argvs in self.tried.items():
            # the command that failed, or the last: a remedy's exit code is the first that is not 0
            argv = next((a for a in argvs if self.codes[a]), argvs[-1])
            code, held = self.codes[argv], name in holds
            began = tries[name].pop()[0]
            if held:
                del tries[name]
                if self.requested:
                    self.kept.held[name] = [*self.kept.held.get(name, []), began][-HELD_A_DAY:]
            else:
                tries[name].append((began, code))
            left = next_try(tries.get(name, []), now) is not None or bool(REMEDIES[name].last)
            done = did(name, argvs, self.codes)
            events.append(since.Event(now, since.HEAL, name, words(name, done, held, left)))
            row = ["heal", name, command(argv), str(code), ledger.HEALED[0 if held else 1]]
            with _said("note a fix in the change ledger"):
                ledger.append_spool(ledger.spool_path(self.s), row, now)
        with _said("keep what was tried"):
            write_kept(self.s.state_dir, self.kept)
        with _said("keep what changed for tvgw status"):
            since.add(events)
        if self.requested:  # a person's run says nothing of when: the unit may be switched off
            with _said("say when it tries again"):
                write_next(when(self.kept, [c.name for c in seen.checks if steps(c, self.s)], now))
        before = status.parse(status.read_status(verify.STATUS) or "")
        if before is None or "tv_probe" not in before.failed:  # a heal does not run the probe (Env.check)
            verify.write_status(seen, verify.STATUS)

    def answer(self, first: verify.Result, seen: verify.Result) -> None:
        """A person's answer: one line for each check that failed when the heal began."""
        holds = {c.name for c in seen.checks if c.ok}
        failed = [c.name for c in first.checks if not c.ok]
        for name in failed:
            if name in self.tried:
                done = did(name, self.tried[name], self.codes)
                self.env.say(f"{name}: the gateway {done}; {held_words(name in holds)}")
            elif name in holds:
                self.env.say(f"{name}: {held_words(True)}")
            else:
                self.env.say(f"{name}: {NO_FIX}")
        if not failed:
            self.env.say(NOTHING)


NOTHING = "No check fails: there is nothing to fix."
COMES_BACK = f"the gateway fixed {{}} {HELD_A_DAY} times in a day and it keeps coming back: it needs you"
NO_FIX = "no fix was run for this one. Run: sudo tvgw doctor"


def held_words(held: bool) -> str:
    return "it holds again" if held else "it still fails"


def words(name: str, done: str, held: bool, tries_left: bool) -> str:
    """One try in `tvgw status`'s list of what changed; `done` is did()'s."""
    if held:
        return f"a check failed ({name}) and the gateway {done}; it holds again"
    if tries_left:
        return f"a check failed ({name}); the gateway {done}, and it still fails"
    return f"the gateway tried three times to fix {name} and could not: it needs you"


def command(argv: Argv) -> str:
    """A command's name as one spool field: `tvgw-apply`, `systemctl-start-tvgw-pcap`."""
    return "-".join([os.path.basename(argv[0]), *argv[1:]])[:64]


@contextlib.contextmanager
def _said(what: str) -> Iterator[None]:
    """A record that cannot be written is a line on stderr: the fix itself is done."""
    try:
        yield
    except OSError as e:
        print(f"tvgw heal: could not {what}: {e}", file=sys.stderr)


def plan(s: Settings, checks: Iterable[verify.Check]) -> list[str]:
    """`tvgw heal --dry-run`: a line for each check that fails, and nothing run."""
    out = []
    for c in checks:
        if not c.ok:
            argvs = steps(c, s)
            would = f"would run {', then '.join(' '.join(argv) for argv in argvs)}"
            out.append(f"{c.name}: {would if argvs else NO_FIX}")
    return out or [NOTHING]


def main(s: Settings, profile: Profile, conf: str, dry_run: bool = False) -> int:
    """0 whatever it could fix: a unit that failed would itself read as a job to look at, and TRIES and `tvgw
    status` already say what still fails."""
    env = live_env(s, profile, conf)
    if dry_run:
        for line in plan(s, env.check().checks):
            env.say(line)
    else:
        heal(s, env, requested=BY_REQUEST in os.environ)
    return 0


@contextlib.contextmanager
def handing_lock() -> Iterator[None]:
    """The installer's lock, and the word to the commands run under it that they hold it too, as setup gives
    install.sh: `tvgw home refresh` would wait for it otherwise."""
    with setup.install_lock(wait=0):
        os.environ[setup.LOCKED] = "1"
        try:
            yield
        finally:
            del os.environ[setup.LOCKED]


def live_env(s: Settings, profile: Profile, conf: str) -> Env:
    def run(argv: Argv, seconds: float) -> int:
        if argv[0] == "tvgw":  # this tvgw, with the same settings file
            argv = (sys.executable, "-m", "tvgw", "--conf", conf, *argv[1:])
        code, _ = verify.run_for(list(argv), seconds)
        return 124 if code is None else code  # as timeout(1) says it: stopped at its limit, or never began

    def paused() -> bool:
        try:
            p = listpause.read(s.db_path)
        except sqlite3.Error:  # as listpause.paused_urls: a row that cannot be read is no pause
            return False
        return p is not None and p.in_force(time.time())

    return Env(
        check=lambda: verify.check(s, profile),
        run=run,
        lock=handing_lock,
        rules=lambda: localrules.exclusive(s.state_dir),
        paused=paused,
    )
