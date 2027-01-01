"""AdGuard Home without root: a user of its own, one capability, and the way back (design decision 165).

AdGuard's own unit runs it as root with the whole system in reach. `ensure()` (`tvgw adguard user`, which
install.sh runs after each apply) writes tvgw's third drop-in, which gives the unit the user USER, the one
capability its port 53 needs and a sandbox (`dropin_text`), and restarts it. AdGuard Home is the TV's only
resolver, so the move is proven in the same run: the process runs as USER, a must-allow name resolves through
it and a name the profile blocks is refused. What does not prove itself within PROOF_WAIT seconds is undone in
the same run, and the reason is kept (RECORD), so the next try is the next version's, not the next install's.
RECORD says that a move is under way before anything changes, so one that a power cut ends before its proof is
found by the next install or by `tvgw verify`, whose fix is this same command: it is proven then, or undone.

Who owns what in AdGuard Home's directory is one table (`_wanted`), and `own()` is the one function that puts
it right: the move, the way back, `tvgw adguard install` and the gateway's own fix all call it. `wrong()`
reads the same table for `tvgw verify`. tvgw's other writers there keep the owner of the settings file they
replace (`adguardcfg._keep_owner`).

AdGuard Home may write in that directory, so nothing here follows a link in it, and the sticky bit keeps
root's files, AdGuard Home's own binary among them, out of its reach.
"""

from __future__ import annotations

import contextlib
import json
import os
import pwd
import signal
import stat
import subprocess
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from typing import NamedTuple

from tvgw import __version__, dnsq, durable
from tvgw.config import Settings
from tvgw.profile import Profile

USER = "tvgw-agh"
UNIT = "AdGuardHome"
DROPIN = "/etc/systemd/system/AdGuardHome.service.d/30-tvgw-user.conf"
# in STATE_DIR: {"at": epoch, "why": ..., "tried": [[tvgw, AdGuard Home], ...], "moving": bool}
RECORD = "adguard-user.json"
CAPABILITIES = 1 << 10  # CAP_NET_BIND_SERVICE alone, as /proc/<pid>/status shows a set
PROOF_WAIT = 30.0  # seconds a restarted AdGuard Home has to prove itself, as adguardcfg.dns_ready gives it
MOVE_TIME = 180.0  # seconds in which a move ends, its way back too: one under way for longer was cut short
TOOK_BACK = 5  # `tvgw adguard user`'s exit status when the move failed and AdGuard Home runs as before

BINARY, SETTINGS, DATA = "AdGuardHome", "AdGuardHome.yaml", "data"
OTHERS = 0o005  # what the directory lets every other account do stays as it is: this is about AdGuard Home's


class MoveError(RuntimeError):
    """A step of the move to a user of its own failed."""


class TookBack(MoveError):
    """The move failed: AdGuard Home runs as before, and the reason is on record."""


def dropin_text(home: str) -> str:
    """The drop-in that runs AdGuard Home as USER under its sandbox, for an AdGuard Home in `home`."""
    return f"""\
# written by tvgw (tvgw adguard user): AdGuard Home runs as a user of its own, not as root (decision 165).
# tvgw proves each change of this file, and takes it back where AdGuard Home does not work under it
[Service]
User={USER}
Group={USER}
# port 53, and nothing else of root's
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
# settings put back by hand, or by a tvgw from before this file, are root's, and AdGuard Home could not start
ExecStartPre=-+/usr/bin/chown -h {USER}:{USER} {home}/{SETTINGS}
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
ProtectSystem=strict
# its settings, query log, statistics and lists; never its own binary, which root runs too. systemd 257
# leaves /run writable under ProtectSystem=strict beside ProtectControlGroups=, so /run is named
ReadWritePaths={home}
ReadOnlyPaths={home}/{BINARY} /run
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
# no ProcSubset=pid: AdGuard Home reads /proc/net/arp
ProtectProc=invisible
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
# netlink: it lists this computer's network interfaces
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
# no SystemCallArchitectures=: its binary may be of another architecture than systemd's. No IPAddressDeny=:
# its upstreams and its lists are on the internet
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
UMask=0077
"""


# ---- who owns what ---------------------------------------------------------------------------------------


class Ids(NamedTuple):
    uid: int
    gid: int


class Was(NamedTuple):
    """The owner, group and mode a path had, or should have; a mode of None is left as it is."""

    uid: int
    gid: int
    mode: int | None


ROOT = Ids(0, 0)


def user_ids(getpwnam: Callable[[str], pwd.struct_passwd] = pwd.getpwnam) -> Ids | None:
    """USER's numbers, or None when this computer has no such user."""
    try:
        found = getpwnam(USER)
    except KeyError:
        return None
    return Ids(found.pw_uid, found.pw_gid)


def _wanted(rel: str, st: os.stat_result, ids: Ids) -> Was | None:
    """The table: what the path `rel` of AdGuard Home's directory must be for an AdGuard Home that runs as
    `ids`; None for a path no rule names (a license, a backup of the settings, tvgw's lock)."""
    if rel == "":  # it makes files here and renames its settings; the sticky bit keeps it off root's files
        others = st.st_mode & OTHERS  # and root's own group gets as much as they do, when it is root's again
        return Was(0, ids.gid, (0o700 | others << 3 if ids == ROOT else 0o1770) | others)
    if rel == BINARY:  # root's, always: root runs it to check a configuration
        return Was(0, 0, 0o755)
    if rel == SETTINGS:  # 0600 exactly, or AdGuard Home sets out at each start to mend every mode it finds
        return Was(*ids, 0o600)
    if rel == DATA:
        return Was(*ids, 0o700)
    return Was(*ids, None) if rel.startswith(DATA + "/") else None


def _paths(home: str) -> Iterator[tuple[int, str, str, os.stat_result]]:
    """Each path the table may name: the directory it is in (an open descriptor), its name there, its path
    from `home` and its stat. No link is followed: os.fwalk opens each directory and checks it is the one it
    saw. A file with a second name is left out, since the other name may be anyone's."""
    for folder, dirs, files, fd in os.fwalk(home):
        names, here = [*dirs, *files], os.path.relpath(folder, home)
        if here == ".":
            yield fd, ".", "", os.fstat(fd)
            here, names = "", [n for n in (BINARY, SETTINGS, DATA) if n in names]
            dirs[:] = [DATA] if DATA in dirs else []  # what fwalk goes into next
        for name in names:
            with contextlib.suppress(FileNotFoundError):  # AdGuard Home runs, and renames what it writes
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode) or st.st_nlink == 1:
                    yield fd, name, os.path.join(here, name), st


def _differs(st: os.stat_result, want: Was) -> bool:
    mode = stat.S_IMODE(st.st_mode)
    return (st.st_uid, st.st_gid) != want[:2] or want.mode not in (None, mode)


def _put(fd: int, name: str, st: os.stat_result, want: Was) -> None:
    """One path given its owner, and then its mode where the table has one. Root sets a mode while the file is
    its own, which takes no capability beyond CAP_CHOWN: the gateway's own fix holds no CAP_FOWNER."""
    if want.mode is not None and stat.S_IMODE(st.st_mode) != want.mode:
        os.chown(name, 0, 0, dir_fd=fd, follow_symlinks=False)  # from here on nobody else can change the name
        if stat.S_ISLNK(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
            raise OSError(f"{name} is a link")
        os.chmod(name, want.mode, dir_fd=fd)
    os.chown(name, want.uid, want.gid, dir_fd=fd, follow_symlinks=False)


def _as_they_are(home: str) -> dict[str, Was]:
    """What each path the table names is now, for own() to give back. Raises OSError."""
    return {
        rel: Was(st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode))
        for _fd, _name, rel, st in _paths(home)
        if _wanted(rel, st, ROOT) is not None
    }


def own(home: str, ids: Ids, was: dict[str, Was] | None = None) -> list[str]:
    """Put ownership and modes in `home` right for an AdGuard Home that runs as `ids`, and return the paths
    it changed, as wrong() names them. A path in `was` gets that back instead: the way back of a move. Safe
    to run twice, and while AdGuard Home runs. Raises OSError."""
    changed = []
    for fd, name, rel, st in _paths(home):
        want = (was or {}).get(rel) or _wanted(rel, st, ids)
        if want is not None and _differs(st, want):
            _put(fd, name, st, want)
            changed.append(rel or ".")
    return changed


def wrong(home: str, ids: Ids) -> list[str]:
    """The paths of `home`, from there, that own() would change. Raises OSError, as for a reader that is not
    root."""
    found = []
    for _fd, _name, rel, st in _paths(home):
        want = _wanted(rel, st, ids)
        if want is not None and _differs(st, want):
            found.append(rel or ".")
    return found


# ---- what was tried ---------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Record:
    """The last move that failed: when, why, and each pair of versions a move failed with. While `moving`, a
    move is under way, and `at` is when it began."""

    at: float = 0.0
    why: str = ""
    tried: tuple[tuple[str, str], ...] = ()
    moving: bool = False

    def cut_short(self, now: float, booted: float) -> bool:
        """Whether a move began and never ended, on a computer that started at `booted`. One that began later
        than `now` did so before the clock went back, as it does where a power cut stops a computer that keeps
        no time."""
        return self.moving and not max(booted, now - MOVE_TIME) < self.at <= now

    def holds(self, tvgw: str, adguard: str) -> bool:
        """Whether another try waits: a move has failed with this tvgw and with this AdGuard Home, so neither
        version is new."""
        return tvgw in {t for t, _ in self.tried} and adguard in {a for _, a in self.tried}


def read_record(state_dir: str) -> Record:
    """The record, or an empty one when there is none or it cannot be read: the move is then tried."""
    try:
        with open(os.path.join(state_dir, RECORD), encoding="utf-8") as fh:
            doc = json.load(fh)
        tried = tuple((str(t), str(a)) for t, a in doc["tried"])
        return Record(float(doc["at"]), str(doc["why"]), tried, doc.get("moving") is True)
    except (OSError, ValueError, KeyError, TypeError):
        return Record()


def write_record(state_dir: str, record: Record) -> None:
    doc = {"at": int(record.at), "why": record.why, "tried": record.tried, "moving": record.moving}
    durable.replace(os.path.join(state_dir, RECORD), json.dumps(doc) + "\n", mode=0o640)


# ---- the process -------------------------------------------------------------------------------------------


def process(show: Callable[[str], str], read: Callable[[str], str]) -> tuple[int, int] | None:
    """(the user's number, the capabilities it may ever hold) of the unit's main process, or None when none
    runs. `show` gives one property of the unit, `read` a file's text, '' when it cannot be read."""
    pid = show("MainPID").strip()
    if not pid.isdigit() or pid == "0":
        return None
    fields = dict(line.split(":", 1) for line in read(f"/proc/{pid}/status").splitlines() if ":" in line)
    try:
        return int(fields["Uid"].split()[0]), int(fields["CapBnd"], 16)
    except (KeyError, ValueError, IndexError):
        return None


def needs_root(cfg: dict, home: str) -> str:
    """Why this AdGuard Home's own settings cannot work without root or from `home` alone, or ''. A log it
    writes elsewhere would stop without a word, so the move is not made rather than found out. tvgw writes
    none of these keys; an AdGuard Home set up by hand may have them."""

    def at(*keys: str) -> object:
        value: object = cfg
        for key in keys:
            value = value.get(key) if isinstance(value, dict) else None
        return value

    if at("dhcp", "enabled"):
        return "it serves DHCP"
    if at("os", "user") or at("os", "group"):
        return "its settings name a user of their own (os.user)"
    if at("dns", "ipset") or at("dns", "ipset_file"):
        return "it fills firewall sets (dns.ipset)"
    for keys in (
        ("querylog", "dir_path"),
        ("statistics", "dir_path"),
        ("tls", "certificate_path"),
        ("tls", "private_key_path"),
    ):
        path = at(*keys)
        if isinstance(path, str) and path and not _inside(os.path.join(home, path), home):
            return f"its settings name a path outside {home} ({'.'.join(keys)})"
    if os.path.islink(home) or not _inside(os.path.join(home, DATA), home):
        return f"{home} or its {DATA} is a link to another place"
    return ""


def _inside(path: str, home: str) -> bool:
    return os.path.commonpath([os.path.realpath(path), os.path.realpath(home)]) == os.path.realpath(home)


# ---- the move ----------------------------------------------------------------------------------------------


def _run(argv: list[str]) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(argv, 127, "", str(e))


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


Runner = Callable[[list[str]], subprocess.CompletedProcess]


def _must(run: Runner, *argv: str) -> None:
    out = run(list(argv))
    if out.returncode != 0:
        first = (out.stderr or out.stdout or "").strip().splitlines()[:1]  # systemctl's next is where to look
        raise MoveError(f"{' '.join(argv[:2])} failed: {first[0] if first else f'exit {out.returncode}'}")


@dataclass
class Host:
    """What the move does to the computer beyond AdGuard Home's directory; the unit tests pass fakes.
    `resolves` and `refuses` ask AdGuard Home once: a must-allow name, and a name the profile blocks."""

    resolves: Callable[[], bool]
    refuses: Callable[[], bool]
    guard: Callable[[], None]  # raises adguardcfg.Deferred while the upstreams are down
    adguard: str  # the version of the binary in place, for the record
    run: Runner = _run
    read: Callable[[str], str] = _read
    ids: Callable[[], Ids | None] = user_ids
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    now: Callable[[], float] = time.time
    version: str = __version__

    def show(self, prop: str) -> str:
        return self.run(["systemctl", "show", "-P", prop, UNIT]).stdout.strip()

    def control(self, *args: str) -> None:
        _must(self.run, "systemctl", *args)


def live_host(s: Settings, prof: Profile) -> Host:
    """The running gateway: AdGuard Home asked on loopback, as every other readiness wait asks it."""
    from tvgw import adguardcfg  # here, not at the head: it needs PyYAML, and verify is read without it

    allowed, blocked = adguardcfg.probe_targets(prof, s)
    exe = os.path.join(os.path.dirname(os.path.abspath(s.adguard_yaml)), BINARY)
    version = adguardcfg.binary_version(exe)
    return Host(
        resolves=lambda: adguardcfg.dns_ready(name=allowed, timeout=1.0),
        refuses=lambda: blocked is None or dnsq.a_records(blocked, timeout=1.0) == ["0.0.0.0"],
        guard=lambda: adguardcfg.restart_guard(
            allowed, local=blocked, wait=adguardcfg.upstream_wait(adguardcfg.load_yaml(s.adguard_yaml))
        ),
        adguard=".".join(map(str, version)) if version else "unknown",
    )


def _ensure_user(run: Runner, ids: Callable[[], Ids | None]) -> Ids:
    """USER's numbers, the user made first where this computer has none: a system user with a group of its
    own, no login and no home, as install.sh makes tvgw-web."""
    if ids() is None:
        how = ("--system", "--no-create-home", "--shell", "/usr/sbin/nologin", "--user-group")
        _must(run, "useradd", *how, USER)
    found = ids()
    if found is None:
        raise MoveError(f"the user {USER} could not be made")
    return found


def _proven(host: Host, uid: int | None) -> str:
    """'' once AdGuard Home runs (as `uid`, with the one capability, when one is given), resolves and refuses;
    else, after PROOF_WAIT seconds or as soon as systemd says it stopped again, what it did not do."""
    deadline = host.clock() + PROOF_WAIT
    while True:
        if host.show("SubState").startswith(("auto-restart", "failed")):
            return f"it stopped as soon as it started ({host.show('Result') or 'no reason given'})"
        if uid is not None and process(host.show, host.read) != (uid, CAPABILITIES):
            missing = f"it did not run as {USER}"
        elif not host.resolves():
            missing = "it answered no lookup"
        elif not host.refuses():
            missing = "it refused no blocked name"
        else:
            return ""
        if host.clock() >= deadline:
            return f"{missing} within {PROOF_WAIT:.0f} seconds"
        host.sleep(0.5)


def _place(dropin: str, text: str | None) -> None:
    """The drop-in with `text`, or none."""
    if text is None:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(dropin)
    else:
        os.makedirs(os.path.dirname(dropin), mode=0o755, exist_ok=True)
        durable.replace(dropin, text, mode=0o644)


def mend(home: str, run: Runner = _run, ids: Callable[[], Ids | None] = user_ids) -> list[str]:
    """Where the unit names USER, give AdGuard Home's files in `home` back to it, and return the paths that
    changed: `tvgw adguard install` too, before it starts a service that an earlier AdGuard Home left the
    drop-in of. Nothing where there is no drop-in. Raises OSError or MoveError."""
    if not os.path.exists(DROPIN):
        return []
    return sorted(own(home, _ensure_user(run, ids)))


def manages(s: Settings, prof: Profile) -> bool:
    """Whether the AdGuard Home on this computer is set up and tvgw's (`aghinstall.state`, which then names it
    `old`, since its version is not asked)."""
    from tvgw import aghinstall  # here, not at the head: it needs PyYAML

    return aghinstall.state(s.adguard_yaml, aghinstall.MARKER, prof, s, version=lambda exe: None) == "old"


def ensure(s: Settings, prof: Profile, host: Host | None = None) -> str:
    """`tvgw adguard user`: AdGuard Home runs as USER, or as it did before with the reason on record.

    Where the drop-in is there, its files are given back to USER first, and when any had to be, that is all:
    this is the gateway's own fix, and it restarts nothing. Otherwise, unless the drop-in and the process
    already say so, or this version's try has failed before, the move is made (`_move`). An AdGuard Home that
    does not answer as it is now is left alone and nothing is recorded: the next install tries.

    A move that the record says is under way was cut short, since the lock is free: it is made again whatever
    was tried before. With its drop-in in place, AdGuard Home need not answer first, as it may be unable to.

    Returns a one-line account. Raises TookBack when the move failed and was undone, adguardcfg.Deferred
    while the upstreams are down and adguardcfg.Busy while another change runs, nothing changed."""
    from tvgw import adguardcfg  # here, not at the head: it needs PyYAML

    path = os.path.abspath(s.adguard_yaml)
    home = os.path.dirname(path)
    if not manages(s, prof):
        return "tvgw does not manage the AdGuard Home on this computer; nothing changed"
    host = host or live_host(s, prof)
    with adguardcfg._locked(home, "another tvgw adguard apply or upgrade is running"):
        have, want = _read(DROPIN) or None, dropin_text(home)
        record = read_record(s.state_dir)
        unproven = have == want and record.moving
        if have is not None and not record.moving:
            mended = mend(home, host.run, host.ids)
            if mended:
                return f"gave {USER} its own files back: {', '.join(mended)}"
        if have == want:
            if not unproven:
                as_user = (_ensure_user(host.run, host.ids).uid, CAPABILITIES)
                if process(host.show, host.read) in (None, as_user):
                    return f"{DROPIN} is in place"
            have = None  # written by a move that never proved it: the way back is root
        as_it_is = f"as {USER}" if have else "as root"
        if record.holds(host.version, host.adguard) and not record.moving:
            return f"{UNIT} stays {as_it_is}: this version's change failed before ({record.why})"
        why = ""
        if not unproven:
            unready = _proven(host, None)
            if unready:
                return f"{UNIT} stays {as_it_is} for now: {unready}, before any change"
            why = needs_root(adguardcfg.load_yaml(path), home)
        if not why:
            host.guard()
            try:
                write_record(s.state_dir, replace(record, at=host.now(), moving=True))
            except OSError as e:
                if not unproven:  # a power cut would leave it so, and nothing would say it
                    why = f"that it is under way could not be recorded ({e.strerror or e})"
        why = why or _move(home, have, want, host, again=record.moving)
        before = "the change was cut short before its proof, and was made again" if record.moving else ""
        if why:
            why = f"{before}: {why}" if before else why
            tried = (*record.tried, (host.version, host.adguard))
            try:
                write_record(s.state_dir, Record(host.now(), why, tried))
            except OSError as e:
                why += f"; the reason could not be recorded ({e.strerror or e})"
            raise TookBack(f"{UNIT} runs {as_it_is}, as before: {why}")
        with contextlib.suppress(FileNotFoundError):
            os.unlink(os.path.join(s.state_dir, RECORD))
    done = f"{UNIT} restarted as {USER}, and answers and refuses as before ({DROPIN})"
    return f"{done}; {before}" if before else done


def _move(home: str, have: str | None, want: str, host: Host, again: bool = False) -> str:
    """The move itself: '' once it is proven, else why it failed, with everything as it was before. `again`:
    one before it was cut short, and may have given files away already.

    The files are given to USER before the drop-in is written, since root can use them whoever owns them: a
    power cut between any two steps leaves an AdGuard Home that starts. The way back takes the drop-in out
    first, for the same reason. SIGTERM, SIGHUP and SIGINT are held off throughout, as in adguardcfg.apply."""
    was: dict[str, Was] = {}
    restarted = again  # the one before may have restarted it, or a boot started it under the new drop-in
    held = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGHUP, signal.SIGINT})
    try:
        try:
            # with a drop-in, or after a move cut short, the files may be USER's: the table then says whose
            if not again and not os.path.exists(DROPIN):
                was = _as_they_are(home)
            ids = _ensure_user(host.run, host.ids)
            own(home, ids)
            _place(DROPIN, want)
            host.control("daemon-reload")
            restarted = True
            host.control("restart", UNIT)
            why = _proven(host, ids.uid)
        except Exception as e:  # whatever it was, the TV's resolver goes back to what worked
            why = str(e) or type(e).__name__
        if why and have is not None:  # the drop-in before this one, which was proven in its day
            problem = _take_back(home, have, was, restarted, host)
            if not problem:
                return why
            why += f"; the drop-in before it: {problem}"
            have, was = None, {}
        if why:
            problem = _take_back(home, None, was, restarted, host)
            why += f"; as root again: {problem}" if problem else ""
        return why
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, held)


def _take_back(home: str, have: str | None, was: dict[str, Was], restarted: bool, host: Host) -> str:
    """AdGuard Home as it ran before the move: the drop-in `have` (or none), the owners `was`, and, when it
    had been restarted, a second start that must prove itself too. Returns what of it failed, or '': each
    step is made whatever became of the one before it."""
    ids = ROOT if have is None else host.ids() or ROOT
    steps: list[Callable[[], object]] = [
        lambda: _place(DROPIN, have),
        lambda: host.control("daemon-reload"),
        # a file AdGuard Home made meanwhile is not in `was`: it goes with the rest
        lambda: own(home, ids, was),
    ]
    if restarted:  # otherwise AdGuard Home never stopped, and keeps its cache
        # stopped before its files go, since it writes the last lookups to its log as it stops
        steps.insert(2, lambda: host.control("stop", UNIT))
        steps.append(lambda: host.control("start", UNIT))
    problems = []
    for step in steps:
        try:
            step()
        except Exception as e:
            problems.append(str(e) or type(e).__name__)
    if restarted:
        problems.append(_proven(host, None))
    return "; ".join(p for p in problems if p)
