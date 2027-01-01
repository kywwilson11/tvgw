"""`tvgw status`: is it working now, and do I need to do anything? Three lines, then what changed.

It reads files and nothing else, not the settings file, not the store: `/run/tvgw/status.txt`, which
every `tvgw verify` run replaces with its verdict by check name (verify.write_status). So it needs no root
and no `adm` group, and it works when the settings file cannot be read. The first line says whether the
protection held at the last check, the second how old that check is, the third what to do.
(decision 114) A note the last recorded run left in `notes.txt` beside the status takes the third line's
place: a router that has stopped answering the gateway, or has given it no address, is said in plain words,
with what to do. (decision 163) So are the programs on this computer that the home-side wall refused a device
at home, each with the command that opens it. (decision 120) The notes of the updates follow it, or take its
place when it says nothing needs your attention: a put-back of the update guard, a restart held back, security
updates that have waited too long. (decision 156) While the gateway has a try left at a failed check it can
fix itself, the third line says when, from `heal.next` beside the status; for one whose fixes something keeps
undoing, it says that. (decision 130) Last, when `/var/lib/tvgw/status-events.log` can be read: what changed
since the account running it last looked, or in the last 7 days, or in `--since`'s period (tvgw.since);
nothing at all, and the exit status as it was, when the log cannot be read.

The exit status is the tier of what needs doing (design 4.3): 0 nothing, 1 the gateway itself (run
`sudo tvgw doctor`), 2 something on the TV (ACT_CHECKS: a check whose fix is at the TV's own menus).
(decision 92) A finding the run holds back as a warning while its check is new, but which is of the
level of a failure, needs the same look: the first line names it and the status is the same.
"""

from __future__ import annotations

import contextlib
import os
import time
from collections.abc import Callable
from datetime import datetime
from typing import NamedTuple

from tvgw import homewall, since, updates, uplink, verify

STALE = 30 * 60  # tvgw-verify.timer runs every 10 minutes: three missed runs are a stopped check
ACT_CHECKS = frozenset({"tv_paths"})  # failed checks whose fix is on the TV, not on the gateway
FINE = "Nothing needs your attention."
DOCTOR = "Run: sudo tvgw doctor"
ACT = "On the TV: switch Wi-Fi and Wi-Fi Direct off and forget every saved network."
FINE_EXIT, DOCTOR_EXIT, ACT_EXIT = 0, 1, 2
OWN_CHECKS_PASS = (
    "The gateway's own checks pass."  # (decision 114) said only when no check but the router's failed
)


class Verdict(NamedTuple):
    """The last check's verdict, as verify.status_line wrote it."""

    word: str  # ok | fail
    t: float
    failed: list[str]  # the checks that failed, by name
    checks: int  # how many ran, for an `ok`
    held: list[str]  # (decision 92) the checks of a passing run that hold a FAIL-level finding back


def _names(words: list[str]) -> bool:
    return bool(words) and all(w.replace("_", "").isalnum() and w.islower() for w in words)


def parse(text: str) -> Verdict | None:
    """The verdict in the status line, or None when it is not one verify writes: `ok <epoch> <n>`,
    `ok <epoch> <n> held <name> ...` or `fail <epoch> <name> ...`."""
    parts = text.split()
    if len(parts) < 3 or parts[0] not in ("ok", "fail"):
        return None
    try:
        t = float(int(parts[1]))
    except ValueError:
        return None
    if parts[0] == "fail":
        return Verdict("fail", t, parts[2:], 0, []) if _names(parts[2:]) else None
    if not parts[2].isdigit() or (parts[3:] and not (parts[3] == "held" and _names(parts[4:]))):
        return None
    return Verdict("ok", t, [], int(parts[2]), parts[4:])


def _when(t: float, now: float) -> str:
    fmt = "%H:%M" if now - t < 86400 else "%Y-%m-%d %H:%M"
    return datetime.fromtimestamp(t).strftime(fmt)


def _age(seconds: float) -> str:
    seconds = max(seconds, 0)
    if seconds < 90:
        return "under a minute"
    if seconds < 2 * 3600:
        return f"{seconds / 60:.0f} minutes"
    if seconds < 2 * 86400:
        return f"{seconds / 3600:.0f} hours"
    return f"{seconds / 86400:.0f} days"


def lines(text: str | None, now: float) -> tuple[list[str], int]:
    """The three lines and the exit status for a status file's text (None: no file)."""
    if text is None:
        return [
            "tvgw: no check has run since this computer started.",
            "The first one runs a few minutes after it starts, then one every 10 minutes.",
            f"If it has been longer than that: {DOCTOR}",
        ], DOCTOR_EXIT
    got = parse(text)
    if got is None:
        return [
            "tvgw: the last check's verdict could not be read.",
            f"It is kept in {verify.STATUS}.",
            DOCTOR,
        ], DOCTOR_EXIT
    t, failed, needs_a_look = got.t, got.failed, [*got.failed, *got.held]
    if failed:
        k = len(failed)
        first = f"tvgw: {k} check{'s' if k > 1 else ''} failed at {_when(t, now)}: {', '.join(failed)}."
    elif got.held:  # (decision 92) a passing run that holds back what would be a failure once promoted
        first = (
            f"tvgw: the protection held at {_when(t, now)}, but {len(got.held)} of the {got.checks} checks"
            f" found something that needs a look: {', '.join(got.held)}."
        )
    else:
        first = f"tvgw: the protection held at {_when(t, now)} ({got.checks} checks passed)."
    stale = now - t > STALE
    second = (
        f"The checks have not run for {_age(now - t)}: they may have stopped."
        if stale
        else f"The checks run every 10 minutes; this one is {_age(now - t)} old."
    )
    act = any(n in ACT_CHECKS for n in needs_a_look)
    gateway = stale or any(n not in ACT_CHECKS for n in needs_a_look)
    if act:
        return [first, second, ACT + (" Then run: sudo tvgw doctor" if gateway else "")], ACT_EXIT
    if gateway:
        return [first, second, DOCTOR], DOCTOR_EXIT
    return [first, second, FINE], FINE_EXIT


def read_status(path: str) -> str | None:
    """The file's text, None when there is none. A file that is there but cannot be read reads as text
    no verdict can be parsed from, which says so."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except FileNotFoundError:
        return None
    except OSError:
        return ""


def _file_age(path: str, now: float) -> float | None:
    """Seconds since the file was last written, or None when it cannot be told."""
    try:
        return now - os.stat(path).st_mtime
    except OSError:
        return None


def read_notes(path: str, now: float) -> dict[str, float]:
    """(decision 114) The notes a recorded run left (verify.write_notes): `<key> <epoch>` a line. None from a
    file that is missing, cannot be read or is older than STALE; a line that is not one is skipped."""
    age, text = _file_age(path, now), read_status(path)
    if age is None or age > STALE or not text:
        return {}
    notes = {}
    for line in text.splitlines():
        key, _, t = line.partition(" ")
        try:
            notes[key] = float(int(t))
        except ValueError:
            continue
    return notes


FIXING = "The gateway is fixing this itself; it tries again at {}."
COMES_BACK = (
    "{} keeps coming back: the gateway fixed it 6 times in a day and something undoes it each time. " + DOCTOR
)


def fixing_lines(third: list[str], got: Verdict, tries: dict[str, float], now: float) -> list[str]:
    """(decision 156) `third` with what the gateway is fixing itself, and what it no longer fixes because
    something keeps undoing it: in its place when that is every check that needs a look, else after it with
    the checks named."""
    undone = [name for name in got.failed if verify.HEAL_UNDONE + name in tries]
    fixing = [name for name in got.failed if name in tries]
    said = [COMES_BACK.format(name) for name in undone]
    if fixing:
        line = FIXING.format(_when(min(tries[name] for name in fixing), now))
        said.append(line if len(fixing) == len(got.failed) else f"{', '.join(fixing)}: {line}")
    return said if said and len(fixing) + len(undone) == len(got.failed) else [*third, *said]


# (decision 114) the notes this version reads, each with its silence's cause, the first that holds alone said:
# with no address there is no route to ask the router by, so that note is the one that says what is wrong
NOTES = {"uplink_no_address": "no address", "uplink_router": "silent"}
# the failed checks those notes stand for: the router's doing, not the gateway's, so a run that failed only
# these still has "own checks pass" to say (they fail since decision 137, and said nothing of the gateway)
ROUTER_CHECKS = frozenset({"uplink_router", "uplink_ipv4"})


def router_lines(since: float, now: float, other_failed: bool, why: str = "silent") -> list[str]:
    """(decision 114) What takes the third line's place while the home router does not answer the gateway or
    has given it no address."""
    said = [uplink.SINCE[why].format(_when(since, now))]
    return [*said, *([] if other_failed else [OWN_CHECKS_PASS]), uplink.RESTART_ROUTER]


# (decision 120) the updates' notes, in the order they are said; a put-back's (a drill's, one that did not
# finish) needs a look, as a held finding does, without the doctor's line; the other two leave the exit
# status as it is. No sentence says more than a put-back's record can: what went back is for tvgw updates
UPDATE_NOTES = {
    updates.NOTE_PUT_BACK: (
        "After an update on {} the gateway could not reach your router. It put back what came before and"
        " restarted.",
        "sudo tvgw updates says what was put back, and how to take the update again.",
    ),
    updates.NOTE_DRILL: (
        "After a drill of the update guard on {} the gateway put back what came before and restarted.",
        "sudo tvgw updates says what was put back, and how to take it again.",
    ),
    updates.NOTE_PUT_BACK_FAILED: (
        "After an update on {} the gateway could not reach your router, and could not put back what came"
        " before.",
        "sudo tvgw updates says why.",
    ),
    updates.NOTE_HELD: (
        "A restart to finish an update has been held back since {}. sudo tvgw updates says why.",
    ),
    updates.NOTE_WAITING: ("Security updates have waited since {}. sudo tvgw updates lists them.",),
}
NEEDS_A_LOOK = frozenset({updates.NOTE_PUT_BACK, updates.NOTE_DRILL, updates.NOTE_PUT_BACK_FAILED})


def update_lines(notes: dict[str, float]) -> tuple[list[str], int]:
    """(decision 120) The lines of the updates' notes that hold, and the exit status they call for."""
    said = [
        line.format(updates.day(notes[key]))
        for key, lines in UPDATE_NOTES.items()
        if key in notes
        for line in lines
    ]
    return said, DOCTOR_EXIT if NEEDS_A_LOOK & notes.keys() else FINE_EXIT


def refused_lines(notes: dict[str, float]) -> list[str]:
    """(decision 163) Each program the home-side wall refused a device at home. For the owner to judge, so the
    exit status is as it was."""
    prefix = homewall.REFUSED_NOTE
    names = [key.removeprefix(prefix) for key in notes if key.startswith(prefix)]
    return [homewall.TRIED_TO_REACH.format(name) for name in names]


def main(
    path: str | None = None,
    now: float | None = None,
    out: Callable[[str], None] = print,
    period: since.Period | None = None,
    mark: bool | None = None,
) -> int:
    """`period`: `--since`'s, instead of since the last look; `mark`: whether to mark this look (None: when
    standard output is a terminal; `--no-mark` is False)."""
    path = path or verify.STATUS
    now = time.time() if now is None else now
    text = read_status(path)
    shown, code = lines(text, now)
    # (decision 114) a key this version does not know is not read
    notes = read_notes(os.path.join(os.path.dirname(path), verify.NOTES), now)
    held = next(((notes[key], why) for key, why in NOTES.items() if key in notes), None)
    got = parse(text or "")
    if got is not None:  # (decision 156) when the gateway next tries each failed check it can fix itself
        tries = read_notes(os.path.join(os.path.dirname(path), verify.HEAL_NEXT), now)
        shown = [*shown[:2], *fixing_lines(shown[2:], got, tries, now)]
    if held is not None and got is not None:
        said = router_lines(held[0], now, not ROUTER_CHECKS.issuperset(got.failed), held[1])
        shown, code = [*shown[:2], *said], max(code, DOCTOR_EXIT)
    said, needs = update_lines(notes) if got is not None else ([], FINE_EXIT)
    said += refused_lines(notes) if got is not None else []
    if said:  # (decision 120) after the third line, or in its place when that says nothing needs doing
        shown, code = [*(shown[:2] if shown[2:] == [FINE] else shown), *said], max(code, needs)
    # (decision 130) what changed since you last looked: never a reason for this command to fail, so anything
    # that goes wrong in it leaves the output and the exit status as they were
    with contextlib.suppress(Exception):
        shown += since.status_lines(now, period, mark)
    for line in shown:
        out(line)
    return code
