"""(web) `tvgw act`: the one way from the page on the home network to an action, and only to two of them:
pause the shared tracker lists for `PAGE_MINUTES`, and allow one name those lists refused (design decision
149) or the gateway blocked on its own (158).

Both need root, and the page's process (`tvgw-web.service`, user `tvgw-web`) gets none of it. It writes one
line to a UNIX socket. systemd accepts the connection (tvgw-act.socket) and starts `tvgw act` as root with
the connection as its standard input and output (tvgw-act@.service), and that program decides, on what it
reads itself:

- who asks: the kernel's word for the peer (`SO_PEERCRED`) must be the user `tvgw-web`, root included in
  the refusal;
- what is asked: the whole grammar is `pause` or `allow <name>` and a newline (`GRAMMAR`);
- whether the name may be allowed from the page: it must be one the store offers (`offers()`), no rule of
  the profile's or the owner's own may block it, the list of encrypted-DNS servers may hold no name at,
  above or under it (`_on_bypass_list()`), and it may not be a whole domain (`only_a_person()`, which the
  gateway's own allow of a name an app needed asks too, design decision 159);
- how often: `LIMIT` of each in 24 hours, counted in the store, and `ALLOWS_IN_FORCE` names at one time,
  counted in the owner's rules file.

It reads the settings, the profile, the owner's rules, AdGuard Home's lists and the store, none of which the
page's user can write, and nothing the page says but that line. The actions are `listpause.start` and
`localrules.allow`, as the two commands run them; nothing of either is written again here. The page's side is
`ask()`, which needs no privilege and never raises; `offers()` and `left()` are the one code both sides run,
and write nothing.
"""

from __future__ import annotations

import contextlib
import json
import os
import pwd
import re
import signal
import socket
import sqlite3
import struct
import sys
import time
import traceback
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from tvgw import db
from tvgw.config import Settings
from tvgw.profile import Profile

if TYPE_CHECKING:
    from tvgw.localrules import Entry

SOCKET = "/run/tvgw-act/sock"  # tvgw-act.socket's ListenStream=
USER = "tvgw-web"  # the one user the helper answers
PAUSE, ALLOW = "pause", "allow"
GRAMMAR = re.compile(rb"(pause)\n|(allow) ([a-z0-9_.-]{1,253})\n")
PAGE_MINUTES = 15  # a pause from the page; the length is never the caller's
REASON = "from the page"  # what the owner's rules file says above a name allowed here
LIMIT = 3  # of each verb in DAY
ALLOWS_IN_FORCE = 10  # names allowed from the page that the owner's rules file may hold at one time
DAY = 86400.0
OFFER_DAYS = 7  # how far back a list's refusal still offers its name
META_KEY = "page_actions"  # the row in the store's meta table: [[time, verb], ...]
OK, REFUSED, FAILED, DEFERRED = "ok", "refused", "failed", "deferred"  # a reply's first line
WORDS = (OK, REFUSED, FAILED, DEFERRED)
LINE_MAX = 300  # bytes read of a request
READ_WAIT = 10.0  # seconds a caller has to send its line: it holds the only connection meanwhile
REPLY_MAX = 64 * 1024  # bytes of a reply
SO_PEERCRED = getattr(socket, "SO_PEERCRED", 17)  # Linux's; the tests also run where it is missing
UCRED = struct.Struct("iII")  # struct ucred: pid, uid, gid

BY_PAUSE = "The TV reached it during the last pause, and a shared list blocks it again."
BY_LIST = f"A shared list refused it to the TV in the last {OFFER_DAYS} days."
BY_MACHINE = "The gateway blocked it on its own{when}."  # `when`: " on DATE", where its file says since when
NO_HELPER = "The gateway's helper could not be reached, so nothing was changed."
TOO_SLOW = "The gateway took too long to answer and may still be at work: look again in a few minutes."
NO_ANSWER = "The gateway gave no answer: it may be busy with another request. Look again in a few minutes."


@dataclass(frozen=True)
class Reply:
    """What the helper answered: one of WORDS, and the lines the owner reads."""

    word: str
    lines: tuple[str, ...]


@dataclass(frozen=True)
class Offer:
    """A name the page may allow, and why, in one plain sentence."""

    name: str
    why: str


# ---- what both sides read ------------------------------------------------------------------------------
def enabled(s: Settings) -> bool:
    """Whether the page may act at all: the page is on, and so are its actions."""
    return s.web == "on" and s.web_actions == "on"


def _list_ids(conn: sqlite3.Connection, prof: Profile) -> tuple[set[int], set[int]]:
    """AdGuard's ids of the profile's tracker lists, and of every other list it holds: the list of
    encrypted-DNS servers, and any the owner added. From the hourly scan's record (`listguard.run`), which
    leaves out a list that was off at the time."""
    from tvgw import listguard

    urls = {url for _, url in prof.tracking_filters()}
    tracking, other = set(), set()
    for entry in listguard.load_state(conn).get("lists") or []:
        (tracking if entry["url"] in urls else other).add(entry["id"])
    return tracking, other


def _blocked_by(name: str, prof: Profile, own: list[Entry]) -> str | None:
    """Whose rule in force blocks the name, one above it or one under it, all of which an allow of the name
    would lift: the profile's or the owner's, in words, or None."""
    from tvgw import localrules
    from tvgw.profile import covers

    if localrules.held_blocks(name, prof, every=True):
        return "the TV's profile"
    blocks = [e.rule.host for e in own if e.rule is not None and e.rule.kind == localrules.BLOCK]
    return "your own rules" if any(covers(b, name) or covers(name, b) for b in blocks) else None


def offers(
    conn: sqlite3.Connection, now: float, s: Settings, prof: Profile, seen: Iterable[tuple[str, int]] = ()
) -> tuple[Offer, ...]:
    """The names the page may allow: those the gateway blocks on its own (design decision 158), then those the
    last pause that is over named in its report, in its order, then those a tracker list refused the TV in the
    last OFFER_DAYS, the newest first. A refusal by a list
    `_list_ids` does not know offers nothing. A name any other list refused is left out whatever else
    refused it, and so is one above it, since an allow reaches every name under it, and one under it, which
    the same rule blocks. So is one the profile or the owner blocks now, and every name while the owner's
    rules cannot be read. A name the store holds only as a tag (NAME_HMAC) stands for no name a rule could
    hold. The helper asks the list of encrypted-DNS servers itself as well (`_on_bypass_list()`), which the
    page's user cannot read. An allow of a name the gateway blocks takes that block out for good, as `sudo
    tvgw allow` does. `seen` is refusals the store does not hold yet, each a name and the list's id."""
    from tvgw import listpause, localrules, minimize, names  # here: the page's client needs none of them
    from tvgw.profile import covers, rule_target

    try:
        own = localrules.entries(s.local_rules)
        blocks = [(rule_target(e.rule), e.since) for e in localrules.machine_entries(s.auto_rules)]
    except (OSError, ValueError):
        return ()
    found = {
        name: BY_MACHINE.format(when=f" on {day}" if day else "")
        for (kind, name), day in blocks
        if kind == "block"
    }
    pause = listpause.Pause.from_json(db.get_meta(conn, listpause.META_KEY))
    for name in pause.reached if pause is not None else ():
        found.setdefault(name, BY_PAUSE)
    tracking, other = _list_ids(conn, prof)
    rows = conn.execute(
        "SELECT qname, filter_id FROM dns WHERE t >= ? AND blocked = 1 AND filter_id > 0"
        " GROUP BY qname, filter_id ORDER BY MAX(t) DESC, qname",
        (now - OFFER_DAYS * DAY,),
    ).fetchall()
    rows = [*seen, *rows]
    for name, list_id in rows:
        if list_id in tracking:
            found.setdefault(name, BY_LIST)
    barred = {name for name, list_id in rows if list_id in other}
    return tuple(
        Offer(name, why)
        for name, why in found.items()
        if names.is_public_name(name)
        and not minimize.is_tagged(name)
        and not any(covers(name, b) or covers(b, name) for b in barred)
        and _blocked_by(name, prof, own) is None
    )


def _taken(conn: sqlite3.Connection, now: float) -> list[tuple[float, str]]:
    """The page's actions of the last 24 hours. A row that cannot be read counts as none: only root writes
    it, and the next action writes it whole again."""
    try:
        rows = [(float(t), str(verb)) for t, verb in json.loads(db.get_meta(conn, META_KEY) or "[]")]
    except (ValueError, TypeError):
        return []
    return [(t, verb) for t, verb in rows if t > now - DAY]


def left(conn: sqlite3.Connection, now: float) -> dict[str, int]:
    """How many pauses and how many allows the page may still ask for in these 24 hours."""
    used = [verb for _, verb in _taken(conn, now)]
    return {verb: max(0, LIMIT - used.count(verb)) for verb in (PAUSE, ALLOW)}


def none_left(conn: sqlite3.Connection, verb: str, now: float) -> str | None:
    """Why the page may not ask for this verb again yet, with when it may, or None while one is left."""
    from tvgw.refused import clock

    if left(conn, now)[verb] > 0:
        return None
    # the oldest of the last LIMIT is the one whose end makes room
    frees = sorted(t for t, v in _taken(conn, now) if v == verb)[-LIMIT] + DAY
    what = "pauses the lists" if verb == PAUSE else "allows a name"
    return (
        f"The page {what} at most {LIMIT} times in 24 hours; the next is possible at"
        f" {clock(frees, now)}. On the gateway, sudo tvgw {verb} has no such limit."
    )


# ---- the page's side -----------------------------------------------------------------------------------
def ask(line: str, timeout: float = 150.0, path: str = SOCKET) -> Reply:
    """Send `line` to the helper and read its whole answer, within `timeout` seconds. It never raises: a
    helper that is not there, does not answer in time or ends without a word is a `failed` that says so."""
    deadline = time.monotonic() + timeout
    data = b""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(timeout)
            conn.connect(path)
            # a helper that ended before it read the line, or whose line is left unread, resets the
            # connection; whatever it answered first is still read, and counts
            with contextlib.suppress(BrokenPipeError):
                conn.sendall(line.encode("utf-8", "replace") + b"\n")
            with contextlib.suppress(ConnectionResetError):
                while len(data) <= REPLY_MAX:
                    conn.settimeout(max(0.001, deadline - time.monotonic()))
                    chunk = conn.recv(REPLY_MAX)
                    if not chunk:
                        break
                    data += chunk
    except TimeoutError:
        return Reply(FAILED, (TOO_SLOW,))
    except OSError:
        return Reply(FAILED, (NO_HELPER,))
    word, *lines = data.decode("utf-8", "replace").removesuffix("\n").split("\n")
    return Reply(word, tuple(lines)) if word in WORDS else Reply(FAILED, (NO_ANSWER,))


# ---- the helper ----------------------------------------------------------------------------------------
def peer_uid(conn: socket.socket) -> int:
    """The user at the other end, as the kernel recorded it when it connected."""
    return UCRED.unpack(conn.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, UCRED.size))[1]


def _from_the_page(conn: socket.socket) -> bool:
    """Whether the page's user asks. No such user, or no word from the kernel, is no."""
    try:
        return peer_uid(conn) == pwd.getpwnam(USER).pw_uid
    except (KeyError, OSError):
        return False


def _read_line(conn: socket.socket) -> bytes:
    """What the caller sent: up to a newline, LINE_MAX bytes, its end or READ_WAIT seconds."""
    data, deadline = b"", time.monotonic() + READ_WAIT
    with contextlib.suppress(OSError):  # a caller that waits or goes away has sent what it has sent
        while b"\n" not in data and len(data) < LINE_MAX:
            conn.settimeout(max(0.001, deadline - time.monotonic()))
            chunk = conn.recv(LINE_MAX - len(data))
            if not chunk:
                break
            data += chunk
    return data


def _on_bypass_list(name: str, s: Settings, prof: Profile) -> bool | None:
    """Whether the list of encrypted-DNS servers, which closes a way around the filter, blocks this name, one
    above it or one under it, from the file AdGuard Home keeps it in. The store alone cannot say: it holds
    one list for each refusal, and only of the names the TV asked for. None when a list the profile
    subscribes for it is not on, or cannot be read or judged."""
    from tvgw import listguard
    from tvgw.profile import BYPASS

    wanted = {url for _, url in prof.adguard_filters if prof.filter_role(url) == BYPASS}
    try:
        held = [x for x in listguard.subscribed(s) or () if prof.filter_role(x.url) == BYPASS]
        near = [listguard.blocks_near(x.path, name) for x in held]
    except (OSError, ValueError):
        return None
    if True in near:
        return True
    return None if None in near or not wanted <= {x.url for x in held} else False


def only_a_person(
    conn: sqlite3.Connection,
    s: Settings,
    prof: Profile,
    name: str,
    now: float,
    seen: Iterable[tuple[str, int]] = (),
) -> str | None:
    """Why only a person at the gateway may allow this name, with the command that does it, or None: the line
    neither the page nor the gateway's own repair (design decision 159) crosses. The owner's rules file is
    read here too, and one that cannot be read fails the request before anything is done. `seen` is as in
    `offers`."""
    from tvgw import localrules

    own = localrules.entries(s.local_rules)
    force = " --force" if localrules.needs_force(name, prof) else ""
    command = f"On the gateway, sudo tvgw allow {name}{force} does it."
    whose = _blocked_by(name, prof, own)
    if whose is not None:
        return f"{name}, or a name under it, is blocked by {whose}, which the page never lifts. {command}"
    if name not in {offer.name for offer in offers(conn, now, s, prof, seen)}:
        return (
            f"{name} is not a name the page may allow: the gateway does not block it on its own, the last"
            " pause did not name it, and no shared list of trackers refused it to the TV in the last"
            f" {OFFER_DAYS} days. {command}"
        )
    if localrules.whole_domain(name):
        return f"{name} is a whole domain, which the page never allows. {command}"
    listed = _on_bypass_list(name, s, prof)
    if listed is None:
        return (
            "The shared list of encrypted lookup services could not be checked, so the page allows no name"
            f" now. {command}"
        )
    if listed:
        return (
            f"{name}, or a name above or under it, is on the shared list of encrypted lookup services, which"
            f" the page never lifts. {command}"
        )
    return None


def _name_refusal(conn: sqlite3.Connection, s: Settings, prof: Profile, name: str, now: float) -> str | None:
    """Why the page may not allow this name now, or None: `only_a_person`, then how many it holds allowed."""
    from tvgw import localrules

    if (why := only_a_person(conn, s, prof, name, now)) is not None:
        return why
    own = localrules.entries(s.local_rules)
    ours = f" tvgw {ALLOW}: {REASON}"  # how localrules.note() ends for an allow of the page's
    held = sum(e.rule is not None and e.rule.kind == ALLOW and e.note.endswith(ours) for e in own)
    if held >= ALLOWS_IN_FORCE:
        return (
            f"{held} names the page allowed are still allowed, and it may hold {ALLOWS_IN_FORCE} at most. On"
            " the gateway, sudo tvgw rules --local lists them, and sudo tvgw unallow NAME takes one out."
        )
    return None


def _refusal(
    conn: sqlite3.Connection, s: Settings, prof: Profile, verb: str, name: str, now: float
) -> str | None:
    """Why the helper does not do this now, or None. The limit is asked last, so a request refused for what
    it is never says to come back later."""
    from tvgw import listpause

    if verb == PAUSE:
        done = listpause.refusal(prof, listpause.Pause.from_json(db.get_meta(conn, listpause.META_KEY)), now)
        if done is not None:
            return done.lines[0]
    elif (why := _name_refusal(conn, s, prof, name, now)) is not None:
        return why
    return none_left(conn, verb, now)


def _act(s: Settings, prof: Profile, verb: str, name: str, end_argv: list[str], now: float) -> Reply:
    """Decide, count and do one request. It is counted before it is done, so a helper stopped part way, or
    an action AdGuard Home did not take, has used its turn: each may have restarted the TV's resolver. The
    unit's stop and the other two signals an apply holds off wait for the whole action: one that arrived
    between an allow's apply and its ledger line left a rule in force that no record named."""
    from tvgw import listpause, localrules

    # the setting counts from the moment it is written, before install.sh has closed the socket
    if not enabled(s):
        return Reply(REFUSED, ("The page's actions are off (WEB_ACTIONS and WEB in tvgw.conf).",))
    conn = db.connect(s.db_path)
    try:
        why = _refusal(conn, s, prof, verb, name, now)
        if why is not None:
            return Reply(REFUSED, (why,))
        db.set_meta(conn, META_KEY, json.dumps([*_taken(conn, now), (now, verb)]))
        conn.commit()
    finally:
        conn.close()
    held = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGHUP, signal.SIGINT})
    try:
        if verb == PAUSE:
            done = listpause.start(s, prof, PAGE_MINUTES, argv=end_argv)
        else:
            done = localrules.allow(s, prof, name, REASON)
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, held)
    word = {listpause.OK: OK, listpause.DEFERRED: DEFERRED}.get(done.code, FAILED)
    return Reply(word, tuple(done.lines))


def _encoded(reply: Reply) -> bytes:
    """The reply as sent: each line through clean(), which leaves no newline in it, and whole lines only up
    to REPLY_MAX bytes."""
    from tvgw.cli import clean

    out = reply.word.encode() + b"\n"
    for line in reply.lines:
        more = clean(line).encode() + b"\n"
        if len(out) + len(more) > REPLY_MAX:
            break
        out += more
    return out


def serve(conn: socket.socket, s: Settings, prof: Profile, end_argv: list[str]) -> Reply:
    """Answer the one request of a connection, and say in one line on standard error (the unit's journal)
    what was asked and the word it got."""
    from tvgw.cli import clean

    if not _from_the_page(conn):
        asked = f"a caller that is not {USER}"
        reply = Reply(REFUSED, (f"Only the gateway's page ({USER}) may ask this.",))
    else:
        line = _read_line(conn)
        asked = clean(line.decode("utf-8", "replace").removesuffix("\n"))
        m = GRAMMAR.fullmatch(line)
        if m is None:
            asked = f"not a request: {asked}"
            reply = Reply(REFUSED, ("The gateway takes `pause` or `allow <name>`, and nothing else.",))
        else:
            verb, name = (m[1] or m[2]).decode(), (m[3] or b"").decode()
            try:
                reply = _act(s, prof, verb, name, end_argv, time.time())
            except Exception:  # said in the journal; the page learns that it failed, never a lost connection
                traceback.print_exc()
                reply = Reply(FAILED, ("It failed. On the gateway, journalctl -u 'tvgw-act@*' says why.",))
    print(f"tvgw act: {asked}: {reply.word}", file=sys.stderr, flush=True)
    with contextlib.suppress(OSError):  # the page may have given up waiting; what was done is done
        conn.settimeout(READ_WAIT)
        conn.sendall(_encoded(reply))
        conn.shutdown(socket.SHUT_WR)  # the end of the reply now: systemd holds the connection until we exit
        # Linux resets a connection closed on unread bytes, and a caller refused unread lost the reply. Shut,
        # it takes nothing more, so this reads what did arrive, a socket's buffer at most, and never waits
        conn.shutdown(socket.SHUT_RD)
        while conn.recv(LINE_MAX):
            pass
    return reply


def _connection() -> socket.socket | None:
    """Standard input as the connected UNIX stream socket the unit starts this with, or None."""
    try:
        conn = socket.socket(fileno=os.dup(0))
        conn.getpeername()  # raises for a socket that is not connected
    except OSError:
        return None
    return conn if (conn.family, conn.type) == (socket.AF_UNIX, socket.SOCK_STREAM) else None


def main(s: Settings, prof: Profile, end_argv: list[str]) -> int:
    """`tvgw act`, as tvgw-act@.service runs it: 1 for a request that failed or no connection to answer, and
    0 otherwise, a refusal included, since refusing is this program working."""
    conn = _connection()
    if conn is None:
        print(f"{REFUSED}\ntvgw act answers the gateway's page over its socket, and nothing else.")
        print("tvgw act: not started by its socket: refused", file=sys.stderr)
        return 1
    # the reply is the only thing the caller reads: whatever else is printed, by this process or by a
    # command it starts, goes to the journal
    with open(os.devnull, encoding="utf-8") as nothing:
        os.dup2(nothing.fileno(), 0)
    os.dup2(2, 1)
    with conn:
        return 1 if serve(conn, s, prof, end_argv).word == FAILED else 0
