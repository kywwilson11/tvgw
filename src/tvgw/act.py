"""(web) `tvgw act`: the one way from the page on the home network to an action, and only to two of them:
pause the shared tracker lists for `PAGE_MINUTES`, and allow one name those lists refused (design decision
149).

Both need root, and the page's process (`tvgw-web.service`, user `tvgw-web`) gets none of it. It writes one
line to a UNIX socket. systemd accepts the connection (tvgw-act.socket) and starts `tvgw act` as root with
the connection as its standard input and output (tvgw-act@.service), and that program decides, on what it
reads itself:

- who asks: the kernel's word for the peer (`SO_PEERCRED`) must be the user `tvgw-web`, root included in
  the refusal;
- what is asked: the whole grammar is `pause` or `allow <name>` and a newline (`GRAMMAR`);
- whether the name may be allowed from the page: it must be one the store offers (`offers()`), and one
  `tvgw allow` takes without `--force`;
- how often: `LIMIT` of each in 24 hours, counted in the store.

It reads the settings, the profile and the store, none of which the page's user can write, and nothing the
page says but that line. The actions are `listpause.start` and `localrules.allow`, as the two commands run
them; nothing of either is written again here. The page's side is `ask()`, which needs no privilege and
never raises; `offers()` and `left()` are the one code both sides run, and write nothing.
"""

from __future__ import annotations

import contextlib
import json
import os
import pwd
import re
import socket
import sqlite3
import struct
import sys
import time
import traceback
from dataclasses import dataclass

from tvgw import db
from tvgw.config import Settings
from tvgw.profile import Profile

SOCKET = "/run/tvgw-act/sock"  # tvgw-act.socket's ListenStream=
USER = "tvgw-web"  # the one user the helper answers
PAUSE, ALLOW = "pause", "allow"
GRAMMAR = re.compile(rb"(pause)\n|(allow) ([a-z0-9_.-]{1,253})\n")
PAGE_MINUTES = 15  # a pause from the page; the length is never the caller's
REASON = "from the page"  # what the owner's rules file says above a name allowed here
LIMIT = 3  # of each verb in DAY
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


def offers(conn: sqlite3.Connection, now: float) -> tuple[Offer, ...]:
    """The names the page may allow: those the last pause that is over named in its report, in its order,
    then those a shared list refused the TV in the last OFFER_DAYS, the newest first. A list's rule carries
    the list's id, above 0; the profile's, the owner's and the machine's rules carry 0, and are never
    offered. A name the store holds only as a tag (NAME_HMAC) stands for no name a rule could hold."""
    from tvgw import listpause, minimize, names  # here: the page's client needs none of them

    pause = listpause.Pause.from_json(db.get_meta(conn, listpause.META_KEY))
    found = dict.fromkeys(pause.reached, BY_PAUSE) if pause is not None else {}
    rows = conn.execute(
        "SELECT qname FROM dns WHERE t >= ? AND blocked = 1 AND filter_id > 0"
        " GROUP BY qname ORDER BY MAX(t) DESC, qname",
        (now - OFFER_DAYS * DAY,),
    )
    for (name,) in rows:
        found.setdefault(name, BY_LIST)
    return tuple(
        Offer(name, why)
        for name, why in found.items()
        if names.is_public_name(name) and not minimize.is_tagged(name)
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


def _refusal(conn: sqlite3.Connection, prof: Profile, verb: str, name: str, now: float) -> str | None:
    """Why the helper does not do this now, or None. The limit is asked last, so a request refused for what
    it is never says to come back later."""
    from tvgw import listpause, localrules
    from tvgw.refused import clock

    if verb == PAUSE:
        done = listpause.refusal(prof, listpause.Pause.from_json(db.get_meta(conn, listpause.META_KEY)), now)
        if done is not None:
            return done.lines[0]
    elif name not in {offer.name for offer in offers(conn, now)}:
        return (
            f"{name} is not a name the page may allow: the last pause did not name it, and no shared list"
            f" refused it to the TV in the last {OFFER_DAYS} days. On the gateway, sudo tvgw allow {name}"
            " does it."
        )
    elif localrules.needs_force(name, prof):
        return (
            f"{name} is a whole domain of known tracking, which the page never allows. On the gateway, sudo"
            f" tvgw allow {name} --force does it."
        )
    if left(conn, now)[verb] == 0:
        # the oldest of the last LIMIT is the one whose end makes room
        frees = sorted(t for t, v in _taken(conn, now) if v == verb)[-LIMIT] + DAY
        what = "pauses the lists" if verb == PAUSE else "allows a name"
        return (
            f"The page {what} at most {LIMIT} times in 24 hours; the next is possible at"
            f" {clock(frees, now)}. On the gateway, sudo tvgw {verb} has no such limit."
        )
    return None


def _act(s: Settings, prof: Profile, verb: str, name: str, end_argv: list[str], now: float) -> Reply:
    """Decide, count and do one request. It is counted before it is done, so a helper stopped part way, or
    an action AdGuard Home did not take, has used its turn: each may have restarted the TV's resolver."""
    from tvgw import listpause, localrules

    # the setting counts from the moment it is written, before install.sh has closed the socket
    if not enabled(s):
        return Reply(REFUSED, ("The page's actions are off (WEB_ACTIONS and WEB in tvgw.conf).",))
    conn = db.connect(s.db_path)
    try:
        why = _refusal(conn, prof, verb, name, now)
        if why is not None:
            return Reply(REFUSED, (why,))
        db.set_meta(conn, META_KEY, json.dumps([*_taken(conn, now), (now, verb)]))
        conn.commit()
    finally:
        conn.close()
    if verb == PAUSE:
        done = listpause.start(s, prof, PAGE_MINUTES, argv=end_argv)
    else:
        done = localrules.allow(s, prof, name, REASON)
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
