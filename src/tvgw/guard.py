"""The guard's Python half (design decision 42): the co-tenant drop-ins, avahi's interface deny, and
the reads `tvgw verify` makes of the guard and of dnsmasq.

The firewall half is `deploy/nftables/guard.nft.template`, loaded by `tvgw-guard.service` and never
unloaded. It only holds while nftables does, so the Pi's other services get a second wall that does
not depend on it: systemd's `IPAddressDeny=`, a cgroup BPF filter on every socket of the unit, which
checks ingress by source and egress by destination. None of those services ever talks to the TV, so
denying the TV subnet costs them nothing. The functions here are pure where they can be (a plan of
which files to write, a conf text in and out); the CLI and install.sh do the writing and the
`systemctl daemon-reload`, and every system call is a parameter, so the logic is tested away from a Pi.
"""

from __future__ import annotations

import contextlib
import ipaddress
import os
import re
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

Runner = Callable[[list[str]], str]

UNIT_DIR = "/etc/systemd/system"
DROPIN = "10-tvgw-not-from-tv.conf"
# units matched whenever they are installed, whatever CO_TENANT_UNITS says: a torrent client's web page
# listens on every address by default. qBittorrent comes in both forms, the template whose instances are
# named after the user who runs them and a plain service, and Transmission as a plain service
ALWAYS = ("qbittorrent-nox@", "qbittorrent-nox", "transmission-daemon")
# (decision 129) the second drop-in, beside the first: the co-tenant cannot see what tvgw keeps
KEPT_OUT = "20-tvgw-kept-out.conf"
KEPT_OUT_PATHS = ("/var/lib/tvgw", "/etc/tvgw", "/var/log/tvgw", "/opt/AdGuardHome")
# services that start people's sessions pass their view of the files on to them, and the owner must
# still read the record from a login: they keep the first drop-in and never get the second
SESSIONS = ("ssh", "sshd", "xrdp", "xrdp-sesman", "jupyterhub", "lightdm", "gdm", "sddm")
ROOT = ("", "root", "0")  # a User= that leaves the service root: unset, or root by name or number
AVAHI_CONF = "/etc/avahi/avahi-daemon.conf"
AVAHI_BACKUP_SUFFIX = ".tvgw-backup"
AVAHI_MARK = "# tvgw: avahi neither answers nor announces on the TV port (deploy/install.sh)"
# the comment of the guard's last input rule: it counts only what inet tvgw let through (guard_quiet)
FINAL_DROP = "guard: TV may not reach other Pi services"
# rules whose absence means the guard does not hold the line it exists for (guard_present)
KEY_RULES = (
    FINAL_DROP,
    "guard: spoofed source",
    "guard: the gateway address only (weak host)",
    "guard: TV never to the LAN",
    "guard: TV API from root only",
)
CHAINS = ("input", "forward", "output")
# Linux's capability numbers (include/uapi/linux/capability.h), for reading /proc/PID/status
CAP_NAMES = [
    "chown",
    "dac_override",
    "dac_read_search",
    "fowner",
    "fsetid",
    "kill",
    "setgid",
    "setuid",
    "setpcap",
    "linux_immutable",
    "net_bind_service",
    "net_broadcast",
    "net_admin",
    "net_raw",
    "ipc_lock",
    "ipc_owner",
    "sys_module",
    "sys_rawio",
    "sys_chroot",
    "sys_ptrace",
    "sys_pacct",
    "sys_admin",
    "sys_boot",
    "sys_nice",
    "sys_resource",
    "sys_time",
    "sys_tty_config",
    "mknod",
    "lease",
    "audit_write",
    "audit_control",
    "setfcap",
    "mac_override",
    "mac_admin",
    "syslog",
    "wake_alarm",
    "block_suspend",
    "audit_read",
    "perfmon",
    "bpf",
    "checkpoint_restore",
]


def run_cmd(cmd: list[str]) -> str:
    """stdout of a command, '' when it fails or is missing (verify's run_cmd too: one copy)."""
    try:
        return subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


# ---- the co-tenant drop-ins ---------------------------------------------------------------------


def dropin(tv_net: str, gw_ip: str, section: str = "Service") -> str:
    """The drop-in for one unit. GW_IP stays allowed: the kernel drops a packet arriving on the TV
    port with one of the Pi's own addresses as its source (a martian), so only the Pi itself can use
    that address, and a co-tenant that resolves through the resolver on GW_IP keeps working."""
    return (
        "# tvgw (design decision 42): this service never talks to the TV subnet, so it may neither be\n"
        "# reached from it nor send to it, whatever nftables holds. Written by deploy/install.sh from\n"
        "# CO_TENANT_UNITS in /etc/tvgw/tvgw.conf; edits here are replaced on the next install.\n"
        f"[{section}]\n"
        f"IPAddressDeny={tv_net}\n"
        f"IPAddressAllow={gw_ip}/32\n"
    )


def kept_out(no_new_privileges: bool) -> str:
    """(decision 129) The second drop-in for one service: tvgw's record, settings, logs and filter are
    not there for it. A leading `-` makes a path that does not exist harmless (systemd.exec(5)), and
    both lines take effect only when the service next starts. With `no_new_privileges` (gets_no_root())
    the service also loses every way to root: sudo and a setuid program gain it nothing."""
    text = (
        "# tvgw (design decision 129): this service has no business with the gateway's record, settings or\n"
        "# keys, so it cannot see them. Written by deploy/install.sh; edits here are replaced on the next\n"
        "# install. It takes effect when the service next starts.\n"
        "[Service]\n"
        f"InaccessiblePaths={' '.join(f'-{p}' for p in KEPT_OUT_PATHS)}\n"
    )
    if no_new_privileges:
        text += (
            "# it runs as an ordinary user: it may never become root (sudo, a setuid program)\n"
            "NoNewPrivileges=yes\n"
        )
    return text


def gets_no_root(name: str, user: str) -> bool:
    """(decision 129) Does the kept-out drop-in also set NoNewPrivileges? Only for a torrent client
    (ALWAYS), a program that talks to strangers all day and often runs as the owner's login user, and only
    when it runs as a user other than root: a template has no User= to ask, and each instance runs as the
    user it is named for. No other co-tenant gets it: NoNewPrivileges also drops the capabilities a
    program file carries (setcap), so a clock or audio helper that runs as its own user and binds its
    port that way would stop working at its next restart, and tvgw would have done that to it."""
    return name in ALWAYS and (name.endswith("@") or user not in ROOT)


def unit_name(unit: str) -> str:
    """The name CO_TENANT_UNITS gives a service unit: `smbd.service` is `smbd`, and an instance such as
    `qbittorrent-nox@<user>.service` is its template, `qbittorrent-nox@`."""
    name = unit.removesuffix(".service")
    return name.split("@", 1)[0] + "@" if "@" in name else name


def wanted_units(units: Iterable[str]) -> tuple[str, ...]:
    """CO_TENANT_UNITS plus the units always matched, in order and once each."""
    return tuple(dict.fromkeys((*units, *ALWAYS)))


def parse_unit_files(listing: str) -> set[str]:
    """`systemctl list-unit-files --no-legend --plain NAMES...` -> the unit files that exist and are
    not masked (a masked unit cannot run, so it needs no filter)."""
    found = set()
    for line in listing.splitlines():
        parts = line.split()
        if parts and not (len(parts) > 1 and parts[1].startswith("masked")):
            found.add(parts[0])
    return found


def parse_active_units(listing: str) -> set[str]:
    """`systemctl list-units --no-legend --plain --state=active ...` -> the unit names."""
    return {line.split()[0] for line in listing.splitlines() if line.split()}


@dataclass
class Plan:
    """What `tvgw guard cotenants` would change: the drop-ins to write (path -> text) and the ones to
    remove (a unit taken out of CO_TENANT_UNITS, or no longer installed)."""

    writes: dict[str, str] = field(default_factory=dict)
    removes: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return bool(self.writes or self.removes)

    def lines(self, dry_run: bool = False) -> list[str]:
        wrote, removed = ("would write", "would remove") if dry_run else ("wrote", "removed")
        return [f"{wrote} {p}" for p in sorted(self.writes)] + [f"{removed} {p}" for p in self.removes]


def plan(
    units: Iterable[str],
    unit_files: set[str],
    active_sockets: set[str],
    present: dict[str, str],
    tv_net: str,
    gw_ip: str,
    unit_dir: str = UNIT_DIR,
    users: dict[str, str] | None = None,
) -> Plan:
    """The drop-ins the settings ask for against the ones on disk. A unit that is not installed is
    skipped without a word (the default list names software a given Pi may not run). A listed unit
    whose socket unit is active gets the [Socket] variant too: a socket unit's filter does not cover
    the sockets its service opens, and the service's does not cover the socket systemd listens on.
    (decision 129) Each service but the SESSIONS gets kept_out() beside its first drop-in, with
    NoNewPrivileges where gets_no_root() says so from `users` (each plain torrent unit's User=, from
    users()); a socket never does, since what it starts is the service."""
    want: dict[str, str] = {}
    for name in wanted_units(units):
        if f"{name}.service" in unit_files:
            want[os.path.join(unit_dir, f"{name}.service.d", DROPIN)] = dropin(tv_net, gw_ip)
            if name not in SESSIONS:
                user = (users or {}).get(name, "")
                want[os.path.join(unit_dir, f"{name}.service.d", KEPT_OUT)] = kept_out(
                    gets_no_root(name, user)
                )
        if not name.endswith("@") and f"{name}.socket" in active_sockets:
            want[os.path.join(unit_dir, f"{name}.socket.d", DROPIN)] = dropin(tv_net, gw_ip, "Socket")
    return Plan(
        writes={p: text for p, text in want.items() if present.get(p) != text},
        removes=sorted(p for p in present if p not in want),
    )


def present_dropins(unit_dir: str = UNIT_DIR) -> dict[str, str]:
    """Every drop-in of ours on disk, of both kinds, by path."""
    out = {}
    try:
        entries = sorted(os.listdir(unit_dir))
    except OSError:
        return out
    for entry in (e for e in entries if e.endswith((".service.d", ".socket.d"))):
        for path in (os.path.join(unit_dir, entry, name) for name in (DROPIN, KEPT_OUT)):
            if os.path.isfile(path):
                with open(path, encoding="utf-8", errors="replace") as fh:
                    out[path] = fh.read()
    return out


def gather(units: Iterable[str], run: Runner | None = None) -> tuple[set[str], set[str]]:
    """(unit files installed, socket units active) for the units the settings name."""
    run = run or run_cmd  # looked up now, so tests can patch the module's run_cmd
    names = wanted_units(units)
    if not names:
        return set(), set()
    files = parse_unit_files(
        run(
            [
                "systemctl",
                "list-unit-files",
                "--no-legend",
                "--plain",
                "--full",
                *(f"{n}.service" for n in names),
            ]
        )
    )
    # with no name at all, list-units would list every active unit on the box
    patterns = [f"{n}.socket" for n in names if not n.endswith("@")]
    cmd = ["systemctl", "list-units", "--no-legend", "--plain", "--full", "--state=active", *patterns]
    sockets = parse_active_units(run(cmd)) if patterns else set()
    return files, sockets


def users(unit_files: set[str], run: Runner | None = None) -> dict[str, str]:
    """(decision 129) The User= of each installed plain torrent unit, the only ones gets_no_root() asks
    about, one question a unit: with `--value`, the answers for several units cannot be told apart when
    one is empty."""
    run = run or run_cmd  # looked up now, as in gather()
    return {
        name: run(["systemctl", "show", "-p", "User", "--value", f"{name}.service"]).strip()
        for name in ALWAYS
        if not name.endswith("@") and f"{name}.service" in unit_files
    }


def write_atomic(path: str, text: str, mode: int = 0o644) -> None:
    """A new file beside the old one, fsynced and renamed over it, so a power cut leaves either."""
    directory = os.path.dirname(path)
    os.makedirs(directory, mode=0o755, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tvgw-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


def apply(p: Plan) -> None:
    for path, text in p.writes.items():
        write_atomic(path, text)
    for path in p.removes:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
        with contextlib.suppress(OSError):  # the directory goes only when nothing else is in it
            os.rmdir(os.path.dirname(path))


# ---- avahi ----------------------------------------------------------------------------------------


def _owned(lines: list[str]) -> int | None:
    """The index of the deny-interfaces line tvgw wrote itself (the one right under AVAHI_MARK)."""
    for i in range(len(lines) - 1):
        if lines[i].rstrip("\r\n") == AVAHI_MARK and re.match(r"^\s*deny-interfaces\s*=", lines[i + 1]):
            return i + 1
    return None


def avahi_deny(text: str, tv_if: str | None) -> str | None:
    """avahi-daemon.conf with TV_IF in [server]'s deny-interfaces, or None when it is there already.
    deny-interfaces "takes precedence over allow-interfaces" (avahi-daemon.conf(5)), so avahi neither
    answers on the TV port nor announces the Pi's name and services there. An existing list keeps its
    entries; a commented-out example line is left alone. The line tvgw added itself (under
    AVAHI_MARK) is tvgw's: it names exactly TV_IF, so a TV_IF change replaces the old port, and
    tv_if None (avahi-daemon no longer in CO_TENANT_UNITS) takes it and its mark out again. A name
    tvgw appended to the owner's own list stays there; the .tvgw-backup is the file before tvgw."""
    lines = text.splitlines(keepends=True)
    own = _owned(lines)
    if tv_if is None:
        if own is None:
            return None
        del lines[own - 1 : own + 1]
        return "".join(lines)
    if own is not None:
        newline = lines[own][len(lines[own].rstrip("\r\n")) :] or "\n"
        want = f"deny-interfaces={tv_if}{newline}"
        if lines[own] == want:
            return None
        lines[own] = want
        return "".join(lines)
    server = next((i for i, ln in enumerate(lines) if ln.strip().lower() == "[server]"), None)
    if server is None:
        tail = "" if not text or text.endswith("\n") else "\n"
        return f"{text}{tail}\n[server]\n{AVAHI_MARK}\ndeny-interfaces={tv_if}\n"
    end = next((i for i in range(server + 1, len(lines)) if lines[i].lstrip().startswith("[")), len(lines))
    for i in range(server + 1, end):
        m = re.match(r"^(\s*deny-interfaces\s*=\s*)(.*?)(\s*)$", lines[i].rstrip("\r\n"))
        if m:
            items = [x.strip() for x in m.group(2).split(",") if x.strip()]
            if tv_if in items:
                return None
            newline = lines[i][len(lines[i].rstrip("\r\n")) :] or "\n"
            lines[i] = m.group(1) + ", ".join([*items, tv_if]) + newline
            return "".join(lines)
    lines.insert(server + 1, f"{AVAHI_MARK}\ndeny-interfaces={tv_if}\n")
    return "".join(lines)


def edit_avahi(path: str, tv_if: str | None) -> bool:
    """Apply avahi_deny to the file at `path`, keeping its mode and owner, with a one-time backup of
    the file as it was before tvgw first touched it. False when there is no file or nothing to do."""
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        st = os.stat(path)
    except FileNotFoundError:
        return False
    new = avahi_deny(text, tv_if)
    if new is None:
        return False
    backup = path + AVAHI_BACKUP_SUFFIX
    if not os.path.exists(backup):
        shutil.copy2(path, backup)
    write_atomic(path, new, stat.S_IMODE(st.st_mode))
    with contextlib.suppress(PermissionError):
        os.chown(path, st.st_uid, st.st_gid)
    return True


# ---- what verify reads ----------------------------------------------------------------------------


def chains_hooked(listing: str) -> list[str]:
    """The guard's base chains in `nft -s list table inet tvgw_guard`, each at filter + 10 on its own
    hook (nft prints the priority by name: `priority filter + 10`)."""
    return [
        chain
        for chain in CHAINS
        if re.search(rf"chain {chain} \{{\s*type filter hook {chain} priority filter \+ 10;", listing, re.S)
    ]


def show_blocks(text: str) -> list[dict[str, str]]:
    """`systemctl show -p A -p B UNIT...`: one {property: value} per unit, blocks split by blank lines."""
    blocks, cur = [], {}
    for line in [*text.splitlines(), ""]:
        if not line.strip():
            if cur:
                blocks.append(cur)
            cur = {}
            continue
        key, _, value = line.partition("=")
        cur[key] = value
    return blocks


def denies(value: str, tv_net: str) -> bool:
    """Does an IPAddressDeny value (space-separated prefixes, or `any`) cover the whole TV subnet?"""
    net = ipaddress.ip_network(tv_net)
    for word in value.split():
        if word == "any":
            return True
        with contextlib.suppress(ValueError):
            got = ipaddress.ip_network(word, strict=False)
            if got.version == net.version and net.subnet_of(got):  # type: ignore[arg-type]
                return True
    return False


def opens(allow: str, tv_net: str, gw_ip: str) -> bool:
    """(web) Does an IPAddressAllow value let any of the TV subnet through again, beyond GW_IP? systemd
    lets an allowed address through whatever IPAddressDeny says, so an allowed range that overlaps the TV
    subnet undoes the deny there. GW_IP itself is the co-tenants' own exception (dropin)."""
    net = ipaddress.ip_network(tv_net)
    gw = ipaddress.ip_network(f"{gw_ip}/32")
    for word in allow.split():
        if word in ("any", "localhost", "link-local", "multicast"):
            if word == "any":
                return True
            continue
        with contextlib.suppress(ValueError):
            got = ipaddress.ip_network(word, strict=False)
            if got.version == net.version and got.overlaps(net) and not got.subnet_of(gw):  # type: ignore[arg-type]
                return True
    return False


# ---- what listens on the home network (decision 129; decision 140) ---------------------------------------


@dataclass(frozen=True)
class Heard:
    """One process's socket listening on the home network, as `ss -H -tulpn` and /proc show it."""

    unit: str | None  # the system service that holds it; None for a login's program, a scope, the kernel's
    proto: str  # tcp or udp
    port: str
    device: str  # the interface it is bound to (`0.0.0.0%eth0:67`), "" for none
    program: str = ""  # the process's own name (`sshd`); "" when ss names none
    cgroup: str = ""  # the control group it runs in (`/system.slice/ssh.service`); "" when none is read


def _home_side(local: str, gw_ip: str) -> bool:
    """Does a socket bound to `ss`'s local column (`[::]:22`, `0.0.0.0%eth0:67`, `*:8080`) listen on an
    address that is neither loopback nor GW_IP? The wildcard does; an address that cannot be read is
    not judged."""
    host = local.rpartition(":")[0].split("%", 1)[0].strip("[]")
    if host == gw_ip:
        return False
    try:
        return not ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "*"


def _cgroup_of(text: str) -> str:
    """The control group `/proc/PID/cgroup` puts a process in: the unified hierarchy's line, or the systemd
    one of the legacy layout."""
    for line in text.splitlines():
        hierarchy, _, path = line.partition(":")[2].partition(":")
        if hierarchy in ("", "name=systemd"):
            return path
    return ""


def _service_of(cgroup: str) -> str | None:
    """The system service of a control group, None for a user's process, a scope or the kernel's."""
    last = cgroup.rsplit("/", 1)[-1]
    return last if last.endswith(".service") and not cgroup.startswith("/user.slice") else None


def home_listeners(run: Runner, read: Callable[[str], str], gw_ip: str, proc: str = "/proc") -> list[Heard]:
    """Every socket listening on an address that is neither loopback nor GW_IP (`ss -H -tulpn`), once for
    each process that holds it, with the service `<proc>/<pid>/cgroup` puts that process in. verify's
    `listeners` judges the services (decision 129), `tvgw home try` names those the home-side wall would
    refuse (decision 140), and the wall on auto keeps those that were used (decision 162): one reading for
    all. A socket ss names no process of, one of the kernel's own (a file share's) or any that this process
    may not look into, is heard once with no service."""
    heard: list[Heard] = []
    for line in run(["ss", "-H", "-tulpn"]).splitlines():
        fields = line.split()
        if len(fields) < 5 or not _home_side(fields[4], gw_ip):
            continue
        address, _, port = fields[4].rpartition(":")
        device = address.partition("%")[2].rstrip("]")
        for program, pid in re.findall(r'\("([^"]*)",pid=(\d+)', line) or [("", "")]:
            cgroup = _cgroup_of(read(f"{proc}/{pid}/cgroup")) if pid else ""
            heard.append(Heard(_service_of(cgroup), fields[0], port, device, program, cgroup))
    return heard


def cap_mask(status: str, field: str) -> int | None:
    """A capability mask (CapEff, CapBnd, ...) from /proc/PID/status, or None when there is none."""
    m = re.search(rf"^{field}:\s*([0-9a-fA-F]+)\s*$", status, re.M)
    return int(m.group(1), 16) if m else None


def cap_eff(status: str) -> int | None:
    """The effective capability mask from /proc/PID/status, or None when there is none."""
    return cap_mask(status, "CapEff")


def cap_names(mask: int) -> list[str]:
    """The capabilities in a mask, by their capsh names without the cap_ prefix."""
    return [CAP_NAMES[i] if i < len(CAP_NAMES) else f"cap{i}" for i in range(64) if mask >> i & 1]
