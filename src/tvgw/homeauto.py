"""(home) The home-side wall with HOME_WALL=auto (design decision 162): the gateway counts what the home
network uses on this computer, and then closes itself to everything else, with no one asked.

homewall.py is the wall a person tries and confirms. Here the same rendering, install.sh's /etc/tvgw/home.nft,
is loaded in one of two forms:

- **counting** (`counting`): where the wall's last rule would drop, it accepts, after a rule that remembers
  the protocol and the port in the kernel's set `asked`, for COUNT_DAYS from the last attempt. Nothing is
  refused, so nothing can be locked out, and no address is kept, in the set, in a line or in a file.
- **closing** (`closing`): the wall as `on` has it, with a rule for each program that was used (`keep`): the
  ports it listens on, and, where the kernel can tell programs apart, whatever port it listens on.

`tvgw-walls.service`'s night (`night`) keeps the set in `home.used` with the program that listens on each
port, decides (`decide`), and puts the wall up inside the deploy window; `tvgw-home.service` (`boot`) brings
back at a start what was decided. A rendering is loaded only when nft takes it and when every port sshd
listens on is accepted before the last rule (`_close`). That is as much as this computer can show of itself:
whether ssh gets in from another one takes that other one. So where a step fails before the wall is up, it
stays open and the count goes on.

A rule names a program by its control group, which the kernel knows by a number that a restart of the program
changes. So each night renders the wall again, and until then a program that restarted is reached on the ports
it had.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass

from tvgw import durable, guard, homewall, ports
from tvgw.config import Settings
from tvgw.homewall import ASKED, TABLE, Home

COUNT_DAYS = 14  # how long the count runs, and how long the kernel remembers an attempt
UP_DAYS = 7  # of those days, the ones this computer must have been on for the count to say anything
DAY = 86400
FINAL = (  # the template's last rule, the one the two forms differ in
    f'add rule inet {TABLE} input counter drop comment "home: nothing else from outside the TV\'s side"'
)
ADD_ASKED = (  # one entry each protocol and port, so the set can never be full
    f"add set inet {TABLE} {ASKED} {{ type inet_proto . inet_service; flags dynamic,timeout;"
    f" timeout {COUNT_DAYS}d; size 131072; }}"
)
COUNT_RULES = (
    f"add rule inet {TABLE} input meta l4proto {{ tcp, udp }} update @{ASKED} {{ meta l4proto . th dport }}"
    ' comment "home: asked for"',
    f'add rule inet {TABLE} input counter accept comment "home: let through while the gateway counts"',
)
SYSTEM = "the system itself"  # who listens when no program can be named: the kernel, or systemd for a program
SSH_UNITS = ("ssh.service", "sshd.service")
COMMENT = 100  # characters of a program's name in a rule's comment, which the kernel holds to 128 bytes
# a control group's path as systemd names units: nft reads it between quotes, without escapes
_PROGRAM = r"[A-Za-z0-9_@:.\\/-]+"
_LINE = re.compile(rf"(tcp|udp) (\d{{1,5}}) (\d{{1,11}}) (-|{_PROGRAM})")

NO_SSH = "no ssh server was found listening, and the wall goes up only where ssh can be seen to stay open"
NOT_TRIED = (
    "tvgw home: HOME_WALL is auto, so there is nothing to try or to confirm: the gateway puts the wall up by"
    " itself. sudo tvgw home says where it stands."
)
NOT_LOADED = (
    "auto, but nothing is loaded. Run the installer again (sudo /usr/lib/tvgw/deploy/install.sh), then this"
    " again."
)
NOT_APART = (
    "This computer's kernel cannot tell programs apart, so a program that changes its port is reachable again"
    " only after the next night."
)


@dataclass(frozen=True, order=True)
class Used:
    """One port the home network asked for, and the program that listened on it: a line of home.used."""

    proto: str
    port: str
    program: str  # its control group, without the leading slash; "" when none can be named
    day: float = 0.0  # the local midnight of the day it was last asked for; 0 once forgotten, or never asked


@dataclass(frozen=True)
class Count:
    """home.used: since when the gateway counts, and what it found."""

    since: float
    used: tuple[Used, ...] = ()


@dataclass(frozen=True)
class Kept:
    """A program the wall stays open for, and the (protocol, port) pairs it listens on."""

    program: str
    ports: frozenset[tuple[str, str]] = frozenset()


# ---- what listens, and what was asked for ----------------------------------------------------------------


def program_of(cgroup: str) -> str:
    """What a process's control group says of whose program it is: a service, whatever it splits itself into;
    for a program a login started, its user's slice, since a login's own groups end with it; "" for the kernel
    and for systemd, which listens for a program it has yet to start."""
    path = cgroup.strip("/")
    user = re.match(r"user\.slice/user-\d+\.slice(?=/|$)", path)
    unit = re.match(r".*?\.(?:service|scope)(?=/|$)", path)
    path = (user or unit)[0] if user or unit else path
    return path if path != "init.scope" and re.fullmatch(_PROGRAM, path) else ""


def listeners(s: Settings, home: Home) -> list[guard.Heard]:
    """What listens on the home network now: the reading `tvgw home try` makes, less the TV's side."""
    heard = guard.home_listeners(home.look, lambda path: homewall._read(path) or "", s.gw_ip, home.proc)
    return [h for h in heard if h.device != s.tv_if]


def ssh_ports(home: Home, heard: Iterable[guard.Heard], starting: bool = False) -> set[str]:
    """Every port that ssh needs: those sshd listens on now, and those `sshd -T` names, which it takes at its
    next start. Empty when none of them is listened on now, unless this computer is `starting`, and sshd with
    it."""
    named = set(re.findall(r"^port (\d+)$", home.look(["sshd", "-T"]), re.MULTILINE))
    now = {
        h.port for h in heard if h.proto == "tcp" and (h.program.startswith(homewall.SSHD) or h.port in named)
    }
    return now | named if now or starting else set()


def asked(home: Home, now: float) -> dict[tuple[str, str], float] | None:
    """The kernel's set: when each protocol and port was last asked for. None when there is no such set, so
    the table that is loaded, if any, is not counting."""
    try:
        listed = json.loads(home.look(["nft", "-j", "list", "set", "inet", TABLE, ASKED]))["nftables"]
    except (ValueError, KeyError):
        return None
    found = {}
    for item in listed:
        for entry in item.get("set", {}).get("elem", []):
            (proto, port), left = entry["elem"]["val"]["concat"], entry["elem"]["expires"]
            found[str(proto), str(port)] = now - (COUNT_DAYS * DAY - left)
    return found


# ---- home.used -------------------------------------------------------------------------------------------


def read_used(home: Home) -> Count | None:
    """home.used, or None without one. A line that cannot be read is left out."""
    first, *lines = (homewall._read(home.used) or "").splitlines() or [""]
    since = re.fullmatch(r"since (\d{1,11})", first)
    if since is None:
        return None
    rows = filter(None, map(_LINE.fullmatch, lines))
    return Count(float(since[1]), tuple(Used(m[1], m[2], m[4].strip("-"), float(m[3])) for m in rows))


def write_used(home: Home, count: Count) -> None:
    """home.used, whole. Root's alone: it says which programs this home uses."""
    rows = "".join(f"{u.proto} {u.port} {u.day:.0f} {u.program or '-'}\n" for u in sorted(count.used))
    durable.replace(home.used, f"since {count.since:.0f}\n{rows}", mode=0o600)


def remember(
    count: Count, found: Mapping[tuple[str, str], float], heard: Collection[guard.Heard], now: float
) -> Count:
    """`count` with what the set holds, each port under the program that listens on it now; one that nothing
    listens on any more stays under the program it had, and one that never had any is left out. A port is
    forgotten COUNT_DAYS after its last attempt, as in the set, unless `tvgw forget` took its day."""
    days = {(u.proto, u.port, u.program): u.day for u in count.used}
    for (proto, port), last in found.items():
        programs = {program_of(h.cgroup) for h in heard if (h.proto, h.port) == (proto, port)}
        for program in programs or {u.program for u in count.used if (u.proto, u.port) == (proto, port)}:
            key = (proto, port, program)
            days[key] = max(days.get(key, 0.0), ports.midnight(last))
    oldest = ports.midnight(now - COUNT_DAYS * DAY)
    return Count(count.since, tuple(Used(*key, day) for key, day in days.items() if not day or day >= oldest))


def forget(s: Settings, home: Home) -> None:
    """`tvgw forget`: the days go, from the file and from the kernel's set, whose entries say when each was
    last asked for. The ports and the programs stay, since the wall is built from them."""
    count, now = read_used(home), home.clock()
    if count is None:
        return
    found = asked(home, now)
    if found:
        # the set is read into the file first: a port asked for since last night is kept too
        count = remember(count, found, listeners(s, home), now)
    write_used(home, Count(count.since, tuple(Used(u.proto, u.port, u.program) for u in count.used)))
    if found:
        home.run(["nft", "flush", "set", "inet", TABLE, ASKED], None)


# ---- the decision ----------------------------------------------------------------------------------------


def decide(since: float, days_up: int, was: ports.Decided | None, now: float) -> ports.Decided | None:
    """What walls.decided should say of the wall, from what it says now (`was`): up once the count has run
    COUNT_DAYS and this computer was on for UP_DAYS of the last of them, and never while the wall is held off,
    as the port walls are."""
    if (was and was.value == ports.HOME_UP) or now < ports.held_off_until(was):
        return was
    if now - since < COUNT_DAYS * DAY or days_up < UP_DAYS:
        return was
    return ports.Decided(ports.HOME_UP, now, ports.COUNTED)


def keep(count: Count, heard: Iterable[guard.Heard]) -> list[Kept]:
    """What the wall stays open for: each program that was used, with the ports it listens on now, whichever
    they were then; a port that no program could be named for, while anything listens on it; and sshd, used or
    not. A program that listens on nothing now is kept with no port."""
    found: dict[str, set[tuple[str, str]]] = {u.program: set() for u in count.used if u.program}
    alone = {(u.proto, u.port) for u in count.used if not u.program}
    for h in heard:
        program, pair = program_of(h.cgroup), (h.proto, h.port)
        if h.program.startswith(homewall.SSHD) and program and not program.startswith("user.slice"):
            found.setdefault(program, set())
        if program in found:
            found[program].add(pair)
        elif pair in alone:
            found.setdefault("", set()).add(pair)
    return [Kept(program, frozenset(pairs)) for program, pairs in sorted(found.items())]


def last_kept(count: Count) -> list[Kept]:
    """The same from home.used alone, at a start, when the programs have yet to listen."""
    return [
        Kept(program, frozenset((u.proto, u.port) for u in count.used if u.program == program))
        for program in sorted({u.program for u in count.used})
    ]


def built_from(count: Count, kept: Iterable[Kept]) -> Count:
    """home.used once the wall is up: the ports each program had when it was built, and the lines of those
    that listened on nothing, which the next night looks at again."""
    days = {(u.proto, u.port, u.program): u.day for u in count.used}
    here = {
        Used(proto, port, k.program, days.get((proto, port, k.program), 0.0))
        for k in kept
        for proto, port in k.ports
    }
    moved = {k.program for k in kept if k.program and k.ports}
    return Count(count.since, tuple(here | {u for u in count.used if u.program not in moved}))


# ---- the two forms ---------------------------------------------------------------------------------------


def _head(base: str) -> str:
    """install.sh's rendering up to its last rule; ValueError when that is not how it ends."""
    head, final, after = base.partition(FINAL)
    if not final or after.strip():
        raise ValueError(f"{homewall.RULES} does not end with the wall's last rule")
    return head


def counting(base: str, used: Iterable[Used] = (), now: float = 0.0) -> str:
    """The form that refuses nothing and remembers what is asked for; `used` puts back what the set held
    before a restart, as far as its days say."""
    rules = [ADD_ASKED, *COUNT_RULES]
    last: dict[str, float] = {}
    for u in used:
        if u.day:  # noon, or now: a day read back from the set is then the same day, whatever it rounds to
            pair = f"{u.proto} . {u.port}"
            last[pair] = max(last.get(pair, 0.0), min(u.day + DAY / 2, now))
    left = {pair: COUNT_DAYS * DAY - int(now - t) for pair, t in last.items()}
    held = [f"{pair} timeout {COUNT_DAYS}d expires {n}s" for pair, n in sorted(left.items()) if n > 0]
    if held:
        rules.append(f"add element inet {TABLE} {ASKED} {{ {', '.join(held)} }}")
    return _head(base) + "\n".join(rules) + "\n"


def _name(program: str) -> str:
    """A program as a rule's comment and `tvgw home` name it."""
    unit = program.rsplit("/", 1)[-1]
    return SYSTEM if not unit else "ssh" if unit in SSH_UNITS else unit[:COMMENT]


def closing(base: str, kept: Iterable[Kept], ssh: Collection[str], apart: Collection[str] = ()) -> str:
    """The form that refuses: the rendering with ssh's ports and what is kept before its last rule, and the
    counting form's set gone. A port the rendering accepts already gets no second rule. `apart` names the
    programs to keep open whatever port they listen on."""
    open_already = homewall.admitted(base)
    rules = [ADD_ASKED, f"delete set inet {TABLE} {ASKED}"]  # added first, or there may be none to delete
    for k in [Kept(SSH_UNITS[0], frozenset(("tcp", port) for port in ssh)), *kept]:
        end = f'accept comment "home: {_name(k.program)}"'
        for proto in ("tcp", "udp"):
            pairs = sorted(int(port) for p, port in k.ports - open_already if p == proto)
            if pairs:
                listed = ", ".join(map(str, pairs))
                rules.append(f"add rule inet {TABLE} input {proto} dport {{ {listed} }} {end}")
        if k.program in apart:
            level = k.program.count("/") + 1
            rules.append(f'add rule inet {TABLE} input socket cgroupv2 level {level} "{k.program}" {end}')
        open_already |= k.ports
    return _head(base) + "\n".join([*rules, FINAL]) + "\n"


def shuts_ssh(text: str, ssh: Iterable[str]) -> list[str]:
    """The ssh ports that no rule before the last one of `text` accepts."""
    return sorted({port for port in ssh if ("tcp", port) not in homewall.admitted(_head(text))}, key=int)


def _running(home: Home, kept: Iterable[Kept]) -> list[str]:
    """The kept programs that run now: nft refuses a control group that is not there."""
    return [k.program for k in kept if k.program and os.path.isdir(os.path.join(home.cgroups, k.program))]


def _close(home: Home, base: str, kept: Collection[Kept], ssh: Collection[str]) -> str:
    """Render the closing form, check it twice and load it: "", or why nothing was loaded."""
    if not ssh:
        return NO_SSH
    running = _running(home, kept)
    try:
        text = closing(base, kept, ssh, running)
        rc, err = home.run(["nft", "-c", "-f", "-"], text)
        if rc != 0 and running:  # this kernel cannot tell programs apart, or one has just ended
            text = closing(base, kept, ssh)
            rc, err = home.run(["nft", "-c", "-f", "-"], text)
        shut = shuts_ssh(text, ssh)
    except ValueError as e:
        return str(e)
    if rc != 0:
        return f"nft refused its rules: {err}"
    if shut:
        return f"it would close ssh's port {', '.join(shut)}"
    return _load(home, text)


def _load(home: Home, text: str) -> str:
    rc, err = home.run(["nft", "-f", "-"], text)
    if rc != 0:
        return f"nft did not load its rules: {err}"
    homewall.keep_listing(home, "-t")
    return ""


def _open(home: Home, base: str, count: Count, now: float) -> str:
    """Load the counting form: "", or why it was not."""
    used = () if asked(home, now) else count.used  # a set that holds something knows more than the file
    try:
        return _load(home, counting(base, used, now))
    except ValueError as e:
        return str(e)


# ---- the night, a start, and a person --------------------------------------------------------------------


def standing(s: Settings, home: Home) -> tuple[ports.Decided | None, Count | None]:
    """What was decided and what was counted. Without home.used nothing was: a wall that was decided up on
    another count says nothing of this one."""
    was, count = ports.read_decided(s.state_dir).get(ports.HOME), read_used(home)
    return (None if count is None and was and was.value == ports.HOME_UP else was), count


def _begin(s: Settings, home: Home, now: float) -> Count:
    """A count that begins now. The decision of an older one goes first, or the next night would read it as
    this one's, and close what nobody has counted yet."""
    was = ports.read_decided(s.state_dir).get(ports.HOME)
    if was and was.value == ports.HOME_UP:
        ports.put_decided(s.state_dir, ports.HOME, None)
    write_used(home, Count(now))
    return Count(now)


def night(
    s: Settings,
    home: Home,
    in_window: bool,
    days_up: Callable[[float], int],
    say: Callable[[str], None] = print,
) -> tuple[int, bool]:
    """tvgw-walls.service's part: keep what the set holds, decide, and inside the window put the wall up, or
    renew it with the programs' ports of tonight. Its exit code, and whether the wall went up tonight."""
    now, found = home.clock(), homewall.rendering(home)
    if found is None:
        say(homewall.NOT_RENDERED)
        return 0, False  # `tvgw verify` says so
    base, (was, count) = found[0], standing(s, home)
    up = was is not None and was.value == ports.HOME_UP
    heard, held = listeners(s, home), asked(home, now)
    try:
        count = count or _begin(s, home, now)
        if not up:
            count = remember(count, held or {}, heard, now)
            write_used(home, count)
            was = decide(count.since, days_up(now - COUNT_DAYS * DAY), was, now)
        if in_window and was and was.value == ports.HOME_UP:
            kept = keep(count, heard)
            why = _close(home, base, kept, ssh_ports(home, heard))
            if not why:
                try:
                    write_used(home, built_from(count, kept))
                    ports.put_decided(s.state_dir, ports.HOME, was)
                except OSError:
                    _open(home, base, count, now)  # a wall no file tells of is one nobody can explain
                    raise
                return 0, not up
            say(f"tvgw home: the home-side wall was not {'renewed' if up else 'put up'}: {why}")
            if up:
                return 1, False
    except (OSError, sqlite3.Error) as e:
        say(f"tvgw home: the night's count was not finished: {e}")
        return 1, False
    why = _open(home, base, count, now) if not up and held is None else ""
    if why:
        say(f"tvgw home: the count was not loaded: {why}")
    return int(bool(why)), False


def boot(s: Settings, home: Home) -> int:
    """tvgw-home.service's command on auto, at a start and after an install: the wall as it was decided, or
    the count."""
    now, found = home.clock(), homewall.rendering(home)
    if found is None:
        print(f"tvgw home: {home.rules} is not there, so nothing is loaded")
        return 0
    was, count = standing(s, home)
    if was and count and was.value == ports.HOME_UP:
        why = _close(home, found[0], last_kept(count), ssh_ports(home, listeners(s, home), starting=True))
        if not why:
            return 0
        print(f"tvgw home: the home-side wall stays open until the next night: {why}")
    if count is None:
        count = Count(now)
        try:
            _begin(s, home, now)
        except OSError as e:
            print(f"tvgw home: the count's start was not kept, so it begins tonight: {e}")
    why = _open(home, found[0], count, now)
    return homewall._say(f"tvgw home: the count was not loaded: {why}") if why else 0


def off(s: Settings, home: Home) -> int:
    """`tvgw home off` on auto: open at once, and for ports.HELD_OFF_DAYS, as `tvgw ports --open` opens a port
    wall; the count goes on. The table goes whole when the count cannot be loaded."""
    now, found = home.clock(), homewall.rendering(home)
    d = ports.taken_down(ports.HOME, now, ports.BY_HAND)
    ports.put_decided(s.state_dir, ports.HOME, d)
    if found is None or _open(home, found[0], read_used(home) or Count(now), now):
        return homewall.off(home)
    homewall._note(home, "off")
    print(f"{homewall.DOWN} The gateway leaves it down until {_date(ports.held_off_until(d))}.")
    return 0


# ---- `tvgw home` -----------------------------------------------------------------------------------------


def _date(t: float) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(t))


def opened(listing: str) -> list[str]:
    """`  <program> (<tcp|udp> <port>, ...)` for each rule of nft's listing that lets the home network in, by
    its comment."""
    found: dict[str, list[str]] = {}
    rule = re.compile(
        r'(?:(tcp|udp) dport (\{[^}]*\}|\d+)|(socket) cgroupv2 .*) accept comment "home: (.+)"$'
    )
    for m in filter(None, map(rule.search, listing.splitlines())):
        found.setdefault(m[4], []).extend(
            ["any port it listens on"] if m[3] else [f"{m[1]} {port}" for port in re.findall(r"\d+", m[2])]
        )
    return [f"  {name} ({', '.join(what)})" for name, what in found.items()]


def state(s: Settings, home: Home, days_up: Callable[[float], int]) -> list[str]:
    """`tvgw home` on auto: where the wall stands, since when, and what it keeps open."""
    now, found = home.clock(), homewall.rendering(home)
    listing = home.look(["nft", "-s", "-t", "list", "table", "inet", TABLE])
    was, count = standing(s, home)
    if found is None or count is None or not listing.strip():
        return [NOT_LOADED]
    counts = f"set {ASKED} " in listing
    if was and was.value == ports.HOME_UP:
        if counts:
            return [
                "open for now: the wall did not come back when this computer started. The gateway puts it up"
                " again tonight."
            ]
        lines = [f"up since {_date(was.since)}: closed to your home network, but for:", *opened(listing)]
        running = _running(home, last_kept(count))[:1]
        probe = closing(found[0], map(Kept, running), (), running)
        if running and home.run(["nft", "-c", "-f", "-"], probe)[0] != 0:
            lines.append(NOT_APART)
        return lines
    if now < ports.held_off_until(was):
        who = "You" if was.why == ports.BY_HAND else "The gateway"
        return [
            f"open: {who} took the wall down on {_date(was.since)}, and the gateway leaves it down until"
            f" {_date(ports.held_off_until(was))}."
        ]
    lines = [
        f"counting since {_date(count.since)} what your home network uses on this computer, and refusing"
        f" nothing. After {COUNT_DAYS} days, at night, the gateway closes everything else by itself."
    ]
    if now - count.since >= COUNT_DAYS * DAY:
        lines.append(
            f"The {COUNT_DAYS} days are over, and the wall is not up yet: {_waits(s, home, days_up)}."
        )
    return lines


def _waits(s: Settings, home: Home, days_up: Callable[[float], int]) -> str:
    """What keeps a wall down whose days are counted: asked again now, so it is true now."""
    now, heard = home.clock(), listeners(s, home)
    days = days_up(now - COUNT_DAYS * DAY)
    if days < UP_DAYS:
        return f"this computer was on for only {days} of the last {COUNT_DAYS}"
    found, count, ssh = homewall.rendering(home), read_used(home), ssh_ports(home, heard)
    if not ssh:
        return NO_SSH
    try:
        text = closing(found[0], keep(count, heard), ssh)
    except ValueError as e:
        return str(e)
    rc, err = home.run(["nft", "-c", "-f", "-"], text)
    return f"nft refuses its rules: {err}" if rc != 0 else "it goes up in the next night"


def days_up(conn: sqlite3.Connection, since: float) -> int:
    """The local days from `since` on with a check of the gateway's own in the record, which it makes every
    ten minutes that it is on."""
    sql = "SELECT COUNT(DISTINCT date(t, 'unixepoch', 'localtime')) FROM verify WHERE t >= ?"
    return int(conn.execute(sql, (since,)).fetchone()[0])
