"""(home) The home-side wall, `inet tvgw_home` (design decision 140): `tvgw home` and its four actions.

Everything else tvgw loads faces the TV. This table closes the gateway to the home network but for ssh,
the page with `WEB=on`, the cast door's announcements with `CAST=airplay`, and the owner's `HOME_PORTS`.
It is the first table that can lock the owner out of the gateway, so nothing loads it but the owner, and
it stays only once the owner has shown that ssh still gets in:

- `install.sh` renders `/etc/tvgw/home.nft` with `HOME_WALL=on` and loads nothing.
- `try` arms the way back first, a transient timer that runs `tvgw home off --timer` after `WINDOW`
  seconds, and loads the table only once that is armed; it keeps the moment it loaded it, on the boot
  clock, and the SHA-256 of what it loaded in `TRIED`.
- `confirm` is the proof: it must run under an ssh connection opened after the try, found by walking this
  process's parents in /proc to the nearest whose name begins `sshd`. A connection that was already open
  shows nothing, since the kernel keeps an established connection through any new drop. Then it stops the
  timer, keeps the SHA-256 in `CONFIRMED` and enables tvgw-home.service.
- `boot`, the unit's command, loads the file at each start only when its SHA-256 is the confirmed one, so
  a rendering that changed since (a new ssh port, a setting) never comes up unproved.
- `off` takes it all down, and never fails on a table that is not there.

Each loads the bytes it hashed, through nft's standard input, so the SHA-256 kept is that of exactly what
the kernel was given.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from tvgw import durable, ledger, seal
from tvgw.config import Settings

TABLE = "tvgw_home"
RULES = "/etc/tvgw/home.nft"  # install.sh's rendering
TRIED = "/run/tvgw/home.tried"  # `<boot clock> <sha256>`: in /run, so a restart ends a try
CONFIRMED = "/var/lib/tvgw/home.confirmed"  # `<sha256> <epoch>`, 0600
UNIT = "tvgw-home.service"
REVERT = "tvgw-home-revert"  # the transient timer and service `try` arms
WINDOW = 180  # seconds the wall stands after a try unless confirmed
TVGW = "/usr/local/bin/tvgw"
SSHD = "sshd"  # the start of the name of the process that holds an ssh connection (sshd, sshd-session)

# the sentences `tvgw home` says; a refusal goes to stderr with status 1
OFF = (
    "tvgw home: HOME_WALL is off in /etc/tvgw/tvgw.conf. Set HOME_WALL=on, run the installer again"
    " (sudo /usr/lib/tvgw/deploy/install.sh), then this again."
)
NOT_RENDERED = (
    f"tvgw home: {RULES} is not there. Run the installer again (sudo /usr/lib/tvgw/deploy/install.sh),"
    " then this again."
)
NOTHING = "tvgw home: there is nothing to confirm: sudo tvgw home try"
NO_SSH = (
    "tvgw home: run this from a new ssh connection. A keyboard on the gateway does not show that ssh still"
    " gets in."
)
OLD_SSH = (
    "tvgw home: this connection was open before the wall went up, so it proves nothing. Open a new one and"
    " run this again."
)
KEPT = "The home-side wall stays up, and comes back at every start."
DOWN = "The home-side wall is down."
TRY = "sudo tvgw home try"
CHANGED = f"on, but its rules changed since they were confirmed: {TRY}"

Runner = Callable[[list[str], str | None], tuple[int, str]]


@dataclass(frozen=True)
class Home:
    """Where the wall's files are and how its actions reach the system; a test moves each one."""

    spool: str  # the change ledger's spool (ledger.spool_path)
    rules: str = RULES
    tried: str = TRIED
    confirmed: str = CONFIRMED
    proc: str = "/proc"
    run: Runner = seal.run_nft  # any command, with its standard input
    boot_clock: Callable[[], float] = seal.boot_clock
    clock: Callable[[], float] = time.time
    pid: int = field(default_factory=os.getpid)
    hz: int = field(default_factory=lambda: os.sysconf("SC_CLK_TCK"))  # /proc's start times are in ticks


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except FileNotFoundError:
        return None


def _remove(path: str) -> None:
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)


def _say(text: str) -> int:
    print(text, file=sys.stderr)
    return 1


def _note(home: Home, event: str) -> None:
    """One line in the change ledger's spool (ledger.HOME_WALL_EVENTS); a failed write changes nothing."""
    with contextlib.suppress(OSError):
        ledger.append_spool(home.spool, ["home", "wall", event], home.clock())


def _hhmm(t: float) -> str:
    return time.strftime("%H:%M", time.localtime(t))


def tried(home: Home) -> tuple[float, str] | None:
    """The try that stands: when it loaded the wall, on the boot clock, and the SHA-256 it loaded."""
    text = _read(home.tried)
    if text is None:
        return None
    at, digest = text.split()
    return float(at), digest


def confirmed(home: Home) -> tuple[str, float] | None:
    """The confirmed SHA-256 and when it was confirmed, on the wall clock."""
    text = _read(home.confirmed)
    if text is None:
        return None
    digest, at = text.split()
    return digest, float(at)


def rendering(home: Home) -> tuple[str, str] | None:
    """install.sh's rendering and its SHA-256, read once, so what is hashed is what is loaded."""
    text = _read(home.rules)
    return None if text is None else (text, hashlib.sha256(text.encode("utf-8")).hexdigest())


def ssh_start(home: Home) -> float | None:
    """When the ssh connection this process runs under began, on the boot clock: the start of the nearest
    parent whose name begins with sshd (/proc/<pid>/stat's 22nd field, in ticks since boot). None when no
    parent is sshd: a console, a serial line, a desktop session."""
    pid, seen = home.pid, set()
    while pid > 0 and pid not in seen:
        seen.add(pid)
        text = _read(f"{home.proc}/{pid}/stat")
        if text is None:
            return None
        head, _, tail = text.rpartition(")")  # a name may hold spaces and parentheses itself
        name, fields = head.partition("(")[2], tail.split()
        if pid != home.pid and name.startswith(SSHD):
            return int(fields[19]) / home.hz
        pid = int(fields[1])
    return None


def try_(s: Settings, home: Home) -> int:
    """`tvgw home try`: check, arm the way back, and only then load."""
    if s.home_wall != "on":
        return _say(OFF)
    found = rendering(home)
    if found is None:
        return _say(NOT_RENDERED)
    text, digest = found
    rc, err = home.run(["nft", "-c", "-f", "-"], text)
    if rc != 0:
        return _say(f"tvgw home: nft refused {home.rules}, so nothing was loaded: {err}")
    # the way back first: with no timer standing, a wall that locked the owner out would stay up
    arm = ["systemd-run", "--quiet", "--collect", f"--unit={REVERT}", f"--on-active={WINDOW}"]
    rc, err = home.run([*arm, TVGW, "home", "off", "--timer"], None)
    if rc != 0:
        return _say(
            f"tvgw home: the timer that takes the wall down again was not set, so nothing was loaded: {err}"
        )
    rc, err = home.run(["nft", "-f", "-"], text)
    if rc != 0:
        return _say(f"tvgw home: nft did not load {home.rules}: {err}")
    # after the load: a connection opened between the load and this moment is refused, never one opened
    # before the wall went up taken for proof
    os.makedirs(os.path.dirname(home.tried), mode=0o755, exist_ok=True)
    durable.replace(home.tried, f"{home.boot_clock()} {digest}\n", mode=0o600)
    print(f"The home-side wall is up for {WINDOW // 60} minutes.")
    print("Now open a NEW ssh connection to the gateway and run: sudo tvgw home confirm")
    print(f"If you cannot get in, wait: the wall comes down by itself at {_hhmm(home.clock() + WINDOW)}.")
    return 0


def confirm(home: Home) -> int:
    """`tvgw home confirm`: the proof that ssh still gets in, then the wall kept."""
    standing = tried(home)
    if standing is None:
        return _say(NOTHING)
    at, digest = standing
    began = ssh_start(home)
    if began is None:
        return _say(NO_SSH)
    if began <= at:
        return _say(OLD_SSH)
    rc, err = home.run(["systemctl", "stop", f"{REVERT}.timer"], None)
    if rc != 0:
        return _say(f"tvgw home: the timer did not stop, so the wall still comes down by itself: {err}")
    durable.replace(home.confirmed, f"{digest} {home.clock():.0f}\n", mode=0o600)
    _remove(home.tried)
    rc, err = home.run(["systemctl", "enable", "--quiet", UNIT], None)
    if rc != 0:
        return _say(
            f"tvgw home: {UNIT} was not enabled, so the wall does not come back at the next start: {err}"
        )
    _note(home, "confirmed")
    print(KEPT)
    return 0


def off(home: Home, timer: bool = False) -> int:
    """`tvgw home off`, and from the timer `--timer`: the table, the try and the confirmation all go."""
    if home.run(["nft", "list", "table", "inet", TABLE], None)[0] == 0:
        rc, err = home.run(["nft", "delete", "table", "inet", TABLE], None)
        if rc != 0:
            return _say(f"tvgw home: nft did not delete inet {TABLE}: {err}")
    _remove(home.tried)
    _remove(home.confirmed)
    # best effort: with no confirmation left, the unit loads nothing at the next start, enabled or not
    home.run(["systemctl", "disable", "--quiet", UNIT], None)
    if not timer:  # by hand during a try: its timer would only find nothing to take down
        home.run(["systemctl", "stop", f"{REVERT}.timer"], None)
    _note(home, "unconfirmed" if timer else "off")
    print(DOWN)
    return 0


def boot(home: Home) -> int:
    """`tvgw home boot`, tvgw-home.service's command: the confirmed rendering, or nothing and why."""
    kept, found = confirmed(home), rendering(home)
    if kept is None:
        print("tvgw home: the wall was never confirmed, so nothing is loaded")
        return 0
    if found is None:
        print(f"tvgw home: {home.rules} is not there, so nothing is loaded")
        return 0
    text, digest = found
    if digest != kept[0]:
        print(f"tvgw home: {home.rules} changed since it was confirmed, so nothing is loaded:", TRY)
        return 0
    rc, err = home.run(["nft", "-f", "-"], text)
    if rc != 0:
        return _say(f"tvgw home: nft did not load {home.rules}: {err}")
    return 0


def state(s: Settings, home: Home) -> str:
    """`tvgw home`'s one line."""
    if s.home_wall != "on":
        return "off"
    standing = tried(home)
    if standing is not None:
        return f"up until {_hhmm(home.clock() + standing[0] + WINDOW - home.boot_clock())} unless confirmed"
    kept = confirmed(home)
    if kept is None:
        return "on, not tried"
    found = rendering(home)
    if found is None or found[1] != kept[0]:
        return CHANGED
    return f"up, confirmed {time.strftime('%Y-%m-%d', time.localtime(kept[1]))}"
