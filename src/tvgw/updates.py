"""(updates) What the gateway keeps current on its own, and what it tells the owner (design decision 77).

Three things on a gateway grow old: tvgw itself, AdGuard Home, and the computer's own system. A typical
owner never runs apt, and a gateway on the home network that goes years without its system's security
fixes is worse than none. So, with `UPDATE_INSTALL`:

- `security` installs the system's security updates (Debian's and Ubuntu's security archives, and
  Raspberry Pi's own archive, where a Pi's kernel and firmware fixes come with no security suite of
  their own) through the system's own unattended-upgrades, with a configuration tvgw writes
  (`APT_CONF`), and AdGuard Home's newer patch releases of the minor version it runs, checked against
  the release's own checksums and GitHub's digest, through the upgrade path that already rolls back;
- `all` adds the system's other updates from its release (Debian's point releases and `-updates`) and,
  on a gateway installed from the package, tvgw's own newer releases, published immutable and checked
  against their SHA256SUMS, with the running version's package kept to go back to;
- `off`, which a settings file without the key means, installs nothing, as before.

Nothing is installed outside the deploy window while the TV is quiet (`quiet.decide`, design decision
63), except by the owner's own `tvgw updates --now`. A restart that an update needs waits for the same
window and is followed by `tvgw verify` once the gateway is back; it comes only on proof that the next
boot is sound (`may_reboot`, design decision 109), and a tvgw that is put back takes the store back with it
when the new one had changed its format (`put_store_back`). Never a minor or major version of AdGuard
Home without the owner, never a pre-release, never unattended-upgrades' own reboot, mail or removal of
packages. Every install, rollback and restart is a line in the change ledger and in the store's
`update_runs`, which the brief and `tvgw updates` read; nothing else is told, and nothing is sent anywhere
beyond the requests listed in docs/how-it-works/privacy-and-retention.md. (decision 120) A night's restart
after which the home router cannot be reached is undone once by the update guard: the firmware's files and
a kernel the night installed go back, and the gateway restarts again (guard_save, guard_boot).

`UPDATE_CHECK=weekly` is the notice alone: one request a week for tvgw's latest release, stored in `meta`
as `update_check` (the version, its publication date and the time of the check) for the brief's New line.
The system's own state is read locally from apt (`apt-get -s`), never by a request of its own, and kept
as `system_updates` with the time each security update waiting was first seen, and the oldest of them.

Everything that touches the system is a parameter (`Env`), so every decision is tested without one.
"""

from __future__ import annotations

import contextlib
import fcntl
import glob
import hashlib
import itertools
import json
import os
import re
import shutil
import sqlite3
import ssl
import stat
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import BinaryIO

from tvgw import __version__, backup, db, ledger, quiet
from tvgw.config import Settings

# ---- the requests -------------------------------------------------------------------------------------
API = "https://api.github.com/repos/{repo}/releases/{which}"  # which: latest, or tags/v<version>
ADGUARD_REPO = "AdguardTeam/AdGuardHome"
# the headers every request to GitHub's API carries, and nothing else: no account, no token, no cookie
API_HEADERS = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
USER_AGENT = f"tvgw/{__version__}"
TIMEOUT = 20.0  # seconds for one answer of the API
DOWNLOAD_TIMEOUT = 120.0
MAX_RELEASE = 1 << 20  # bytes: a release's JSON, notes included, is tens of kilobytes
MAX_SUMS = 64 << 10  # a checksums file
MAX_PACKAGE = 64 << 20  # a .deb or AdGuard's tarball (about 12 MB)
WEEK = 7 * 86400
CHECK_SLACK = 3600  # a daily timer at a random minute of the window: a week less this is a week
FAILED_CHECKS_WARN = 4  # weekly checks failed in a row before verify warns
_SHA256 = re.compile(r"[0-9a-f]{64}")
_PUBLISHED = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_VERSION = re.compile(r"v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})([-+.~]?[0-9A-Za-z.~+-]*)")

Version = tuple[int, int, int]


class CheckError(Exception):
    """A request that did not give a release: its reason in a few fixed words, never the server's text."""


def parse_version(text: str) -> tuple[Version, bool] | None:
    """`v0.4.0` or `0.4.0` as ((0, 4, 0), False); a suffix (`-rc.1`, `b2`) marks a pre-release, True;
    anything else None. Numbers compare as numbers, so 0.10.0 is newer than 0.9.9."""
    m = _VERSION.fullmatch(text.strip()) if isinstance(text, str) else None
    if not m:
        return None
    nums = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return nums, bool(m.group(4))


def dotted(v: Version | None) -> str:
    return ".".join(map(str, v)) if v else "unknown"


def upstream(deb_version: str) -> str:
    """The upstream part of a Debian version: `0.3.2-1` is `0.3.2`."""
    return deb_version.rsplit("-", 1)[0] if "-" in deb_version else deb_version


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    """A release asset answers with a redirect to GitHub's download host; only to https."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise urllib.error.HTTPError(newurl, code, "redirect away from https", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(
    _HttpsOnly(), urllib.request.HTTPSHandler(context=ssl.create_default_context())
)
Http = Callable[[str, float], BinaryIO]


def open_url(url: str, timeout: float) -> BinaryIO:
    """One HTTPS GET with the system's certificates: the User-Agent with tvgw's version, and for the API
    its two documented headers. Nothing that names the household goes with it."""
    if not url.startswith("https://"):
        raise CheckError("not an https address")
    headers = {"User-Agent": USER_AGENT, **(API_HEADERS if url.startswith("https://api.github.com/") else {})}
    return _OPENER.open(urllib.request.Request(url, headers=headers), timeout=timeout)


def read_capped(resp: BinaryIO, cap: int) -> bytes:
    data = resp.read(cap + 1)
    if len(data) > cap:
        raise CheckError(f"the answer is over {cap >> 10} KB")
    return data


def _get(http: Http, url: str, cap: int, timeout: float = TIMEOUT) -> bytes:
    try:
        with http(url, timeout) as resp:
            return read_capped(resp, cap)
    except CheckError:
        raise
    except urllib.error.HTTPError as e:
        raise CheckError(f"GitHub answered HTTP {e.code}") from None
    except TimeoutError:
        raise CheckError("GitHub did not answer in time") from None
    except (OSError, ValueError) as e:  # URLError, a reset, a TLS failure
        reason = getattr(e, "reason", None)
        if isinstance(reason, TimeoutError) or "timed out" in str(e):
            raise CheckError("GitHub did not answer in time") from None
        raise CheckError("GitHub could not be reached") from None


# ---- a release, as GitHub's API describes it ------------------------------------------------------------
@dataclass(frozen=True)
class Asset:
    name: str
    url: str
    digest: str | None  # the SHA-256 GitHub reports for it, hex, when it reports one


@dataclass(frozen=True)
class Release:
    tag: str
    version: Version
    prerelease: bool
    published: str
    immutable: bool  # GitHub says the release can no longer be changed (immutable releases)
    assets: dict[str, Asset] = field(default_factory=dict)


def parse_release(raw: bytes, repo: str) -> Release:
    """GitHub's release JSON, checked: a tag that is a version, a publication time, and assets whose
    addresses are this repository's own release downloads. A draft is no release; a pre-release is
    marked, by GitHub's flag or by its version, and is never installed."""
    try:
        o = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise CheckError("the answer is not JSON") from None
    if not isinstance(o, dict) or not isinstance(o.get("tag_name"), str):
        raise CheckError("the answer is not a release")
    parsed = parse_version(o["tag_name"])
    if parsed is None:
        raise CheckError("the release's tag is not a version")
    if o.get("draft") is True:
        raise CheckError("the release is a draft")
    published = o.get("published_at")
    if not isinstance(published, str) or not _PUBLISHED.fullmatch(published):
        raise CheckError("the release has no publication time")
    prefix = f"https://github.com/{repo}/releases/download/"
    assets: dict[str, Asset] = {}
    for a in o.get("assets") or []:
        if not isinstance(a, dict):
            continue
        name, url, digest = a.get("name"), a.get("browser_download_url"), a.get("digest")
        if not (isinstance(name, str) and isinstance(url, str) and url.startswith(prefix)):
            continue
        hexd = None
        if isinstance(digest, str) and digest.startswith("sha256:") and _SHA256.fullmatch(digest[7:]):
            hexd = digest[7:]
        assets[name] = Asset(name, url, hexd)
    return Release(
        tag=o["tag_name"],
        version=parsed[0],
        prerelease=parsed[1] or o.get("prerelease") is True,
        published=published,
        immutable=o.get("immutable") is True,
        assets=assets,
    )


def fetch_release(repo: str, http: Http = open_url, which: str = "latest") -> Release:
    """One GET of the repository's latest release (or `tags/v<version>`): CheckError when there is none."""
    return parse_release(_get(http, API.format(repo=repo, which=which), MAX_RELEASE), repo)


def parse_sums(text: str) -> dict[str, str]:
    """`<sha256>  <name>` lines (sha256sum's format, `*name` for binary mode too) as {name: sha256}."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and _SHA256.fullmatch(parts[0].lower()):
            out[parts[1].lstrip("*").removeprefix("./")] = parts[0].lower()
    return out


def expected_hash(rel: Release, asset: str, sums_name: str, http: Http) -> str:
    """The SHA-256 a download must have: the release's own checksums file's line for it, which GitHub's
    digest of the asset, where GitHub reports one, must equal. CheckError when either is missing or they
    disagree: then nothing is downloaded."""
    if asset not in rel.assets:
        raise CheckError(f"the release has no {asset}")
    if sums_name not in rel.assets:
        raise CheckError(f"the release has no {sums_name}")
    raw = _get(http, rel.assets[sums_name].url, MAX_SUMS, DOWNLOAD_TIMEOUT)
    want = parse_sums(raw.decode("utf-8", "replace")).get(asset)
    if want is None:
        raise CheckError(f"{sums_name} has no line for {asset}")
    digest = rel.assets[asset].digest
    if digest is not None and digest != want:
        raise CheckError(f"{sums_name} and GitHub's digest of {asset} disagree")
    return want


def download_checked(http: Http, url: str, want: str, path: Path, cap: int = MAX_PACKAGE) -> Path:
    """The file at `url` saved as `path`, hashed as it arrives and capped; anything but `want` is deleted
    and refused (CheckError)."""
    part = path.with_name(path.name + ".part")
    digest, size = hashlib.sha256(), 0
    try:
        with http(url, DOWNLOAD_TIMEOUT) as resp, open(part, "wb") as out:
            while chunk := resp.read(1 << 16):
                size += len(chunk)
                if size > cap:
                    raise CheckError(f"the download is over {cap >> 20} MB")
                digest.update(chunk)
                out.write(chunk)
    except CheckError:
        part.unlink(missing_ok=True)
        raise
    except (OSError, ValueError):
        part.unlink(missing_ok=True)
        raise CheckError("the download was cut short") from None
    if digest.hexdigest() != want:
        part.unlink(missing_ok=True)
        raise CheckError("the download does not match its checksum")
    os.replace(part, path)
    return path


# ---- the weekly check: the latest tvgw, in meta --------------------------------------------------------
META_CHECK = "update_check"
META_SYSTEM = "system_updates"
META_RUNS = "update_runs"
RUNS_KEPT = 60  # nights with something done or waiting: two months


def _load(conn: sqlite3.Connection, key: str):
    try:
        raw = db.get_meta(conn, key)
    except sqlite3.Error:
        return None
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        return None


def load_check(conn: sqlite3.Connection) -> dict | None:
    got = _load(conn, META_CHECK)
    return got if isinstance(got, dict) else None


def check_state(prev: dict | None, now: float, rel: Release | None, why: str | None) -> dict:
    """The new `update_check` row: the latest version, its publication date, when the check ran and when
    it first saw this version; a failed check keeps what the last good one found and counts the failures
    in a row. Nothing else is kept."""
    prev = prev or {}
    if rel is not None:
        latest = dotted(rel.version)
        seen = prev.get("seen_t") if prev.get("latest") == latest else now
        return {
            "t": now,
            "ok": True,
            "latest": latest,
            "published": rel.published,
            "seen_t": seen,
            "failures": 0,
        }
    kept = {k: prev[k] for k in ("latest", "published", "seen_t") if k in prev}
    return {"t": now, "ok": False, "why": why, "failures": int(prev.get("failures") or 0) + 1, **kept}


def check_due(prev: dict | None, now: float) -> bool:
    """A week since the last attempt, good or failed: a failure waits its week, never retried sooner."""
    t = (prev or {}).get("t")
    return not isinstance(t, (int, float)) or now - t >= WEEK - CHECK_SLACK


def weekly_check(s: Settings, conn: sqlite3.Connection, now: float, http: Http, force: bool = False) -> dict:
    """The one request of UPDATE_CHECK=weekly (or `--check-now`), recorded; with the setting off, none
    (the caller says so). Returns the stored row."""
    prev = load_check(conn)
    if not force and not check_due(prev, now):
        return prev or {}
    try:
        rel = fetch_release(s.update_repo, http)
        if rel.prerelease:  # GitHub's latest is never one; a tag that reads as one is not news
            raise CheckError("the latest release is a pre-release")
        row = check_state(prev, now, rel, None)
    except CheckError as e:
        row = check_state(prev, now, None, str(e))
    db.set_meta(conn, META_CHECK, json.dumps(row))
    conn.commit()
    return row


# ---- the system's own updates, read locally ------------------------------------------------------------
# apt's simulation with the lists it has: no lock (a running apt is never waited on or disturbed), and no
# cache file written (apt builds it in memory), so the reading changes nothing on the system
# The words are apt's own in English (LC_ALL=C through env, so any runner can carry it): a run without its
# summary line read lists apt was rewriting, or failed, and is no reading
APT_SIM = (
    "env", "LC_ALL=C", "apt-get", "-s", "-q", "-o", "Debug::NoLocking=1", "-o", "Dir::Cache::pkgcache=",
    "-o", "Dir::Cache::srcpkgcache=", "dist-upgrade",
)  # fmt: skip
_SUMMARY = re.compile(r"^\d+ upgraded, \d+ newly installed, \d+ to remove and \d+ not upgraded\.$", re.M)
LISTS = "/var/lib/apt/lists"
DPKG_STATUS = "/var/lib/dpkg/status"
UPDATE_STAMP = "/var/lib/apt/periodic/update-success-stamp"
READING_MAX_AGE = 86400  # a stored reading older than this is read again
LISTS_STALE = 14 * 86400  # "the gateway has not looked for system updates since ..."
LISTS_WARN = 30 * 86400
SECURITY_WARN = 14 * 86400  # verify warns on security updates waiting longer
SECURITY_NEW = 7 * 86400  # the brief's New line names them after this
_INST = re.compile(r"^Inst (\S+)(?: \[[^\]]*\])? \(([^)]*)\)")
# (updates) Raspberry Pi's own archive has no security suite: a Pi's kernel and firmware fixes come in it,
# beside a browser, a media player and the desktop. Of that archive only a package whose name begins with
# one of these counts as security: a kernel, the boot firmware, the bootloader or the radios' firmware
# (design decision 109). Only the count's word changed: UPDATE_INSTALL=security still installs the whole
# archive, since unattended-upgrades chooses by origin (SECURITY_ORIGINS)
MAKER_SECURITY = ("linux-image-", "firmware-", "raspi-firmware", "rpi-eeprom", "bluez-firmware")


def _is_security(release: str, name: str) -> bool:
    """One `Label:Version/Archive` of apt's simulation for the package `name`: from a security archive, or
    a kernel or firmware (MAKER_SECURITY) from Raspberry Pi's own archive."""
    label, _, rest = release.strip().partition(":")
    archive = rest.rpartition("/")[2]
    return (
        archive.endswith("-security")
        or label.endswith("-Security")
        or label.startswith("UbuntuESM")
        or (label == "Raspberry Pi Foundation" and name.startswith(MAKER_SECURITY))
    )


def parse_apt_sim(text: str) -> tuple[list[str], list[str]]:
    """(every package the simulation would install or upgrade, those of them for security)."""
    every, security = [], []
    for line in text.splitlines():
        m = _INST.match(line.strip())
        if not m:
            continue
        name, inside = m.group(1), m.group(2)
        body = re.sub(r" \[[^\]]*\]$", "", inside)  # the architecture
        releases = body.split(" ", 1)[1] if " " in body else ""
        every.append(name)
        if any(_is_security(r, name) for r in releases.split(", ") if r):
            security.append(name)
    return every, security


def file_mtime(path: str) -> float | None:
    try:
        return os.stat(path).st_mtime
    except OSError:
        return None


def lists_time(
    mtime: Callable[[str], float | None] = file_mtime, globber: Callable[[str], list[str]] = glob.glob
) -> float | None:
    """When the system last fetched its package lists, as near as the files say: the newest of the lists'
    directory, its Release files and apt's own success stamp."""
    paths = [LISTS, UPDATE_STAMP, *globber(f"{LISTS}/*Release")]
    times = [t for t in (mtime(p) for p in paths) if t is not None]
    return max(times) if times else None


def fold(prev: dict | None, cur: dict, security: list[str]) -> dict:
    """The reading with `seen`, the time each security update waiting now (`security`, by package name) was
    first seen waiting, and `since`, the oldest of them, None when none waits: a package installed leaves
    `seen`, and `since` moves on to the oldest still waiting (design decision 109). A stored reading from
    before `seen` dates each package by its own `since`, the day the first of them was seen."""
    prev = prev or {}
    seen = prev.get("seen")
    if not isinstance(seen, dict):  # a reading from before 109: its since stands for what it cannot date
        seen = dict.fromkeys(security, prev.get("since"))
    dated = {name: t if isinstance(t := seen.get(name), (int, float)) else cur["t"] for name in security}
    return {**cur, "seen": dated, "since": min(dated.values(), default=None)}


def load_system(conn: sqlite3.Connection | None) -> dict | None:
    got = _load(conn, META_SYSTEM) if conn is not None else None
    return got if isinstance(got, dict) else None


def read_system(
    run: Callable[[list[str]], str],
    now: float,
    prev: dict | None = None,
    mtime: Callable[[str], float | None] = file_mtime,
    globber: Callable[[str], list[str]] = glob.glob,
) -> dict | None:
    """The system's waiting updates from apt's simulation, or None where apt does not finish its summary
    (no apt-get, a run that failed, or lists another apt was rewriting): a reading of nothing waiting
    from such a run would wipe the day security updates were first seen waiting."""
    out = run(list(APT_SIM))
    if not _SUMMARY.search(out):  # no apt, a failed run, or lists half rewritten: keep what was known
        return None
    every, security = parse_apt_sim(out)
    cur = {"t": now, "waiting": len(every), "security": len(security), "lists_t": lists_time(mtime, globber)}
    return fold(prev, cur, security)


def system_state(
    stored: dict | None,
    run: Callable[[list[str]], str],
    now: float,
    mtime: Callable[[str], float | None] = file_mtime,
    globber: Callable[[str], list[str]] = glob.glob,
) -> tuple[dict | None, bool]:
    """(the reading, whether it is new): the stored one while it is under a day old and neither the lists
    nor dpkg's status changed after it, else a new one folded onto it. Running apt's simulation once a day
    or after a change keeps the 10-minute verify cheap."""
    t = (stored or {}).get("t")
    if isinstance(t, (int, float)) and now - t < READING_MAX_AGE:
        changed = [m for m in (lists_time(mtime, globber), mtime(DPKG_STATUS)) if m is not None and m > t]
        if not changed:
            return stored, False
    got = read_system(run, now, stored, mtime, globber)
    return (got, True) if got is not None else (stored, False)


# ---- unattended-upgrades as tvgw configures it -----------------------------------------------------------
APT_CONF = "/etc/apt/apt.conf.d/90tvgw-updates"
UNATTENDED = "/usr/bin/unattended-upgrade"
SECURITY_ORIGINS = (
    "origin=Debian,codename=${distro_codename}-security,label=Debian-Security",
    "origin=Debian,codename=${distro_codename},label=Debian-Security",
    "origin=Raspberry Pi Foundation,codename=${distro_codename},label=Raspberry Pi Foundation",
    "origin=Ubuntu,archive=${distro_codename}-security,label=Ubuntu",
    "origin=UbuntuESMApps,archive=${distro_codename}-apps-security",
    "origin=UbuntuESM,archive=${distro_codename}-infra-security",
)
ALL_ORIGINS = (
    *SECURITY_ORIGINS,
    "origin=Debian,codename=${distro_codename},label=Debian",
    "origin=Debian,codename=${distro_codename}-updates",
    "origin=Ubuntu,archive=${distro_codename}-updates,label=Ubuntu",
)
ORIGINS = {"security": SECURITY_ORIGINS, "all": ALL_ORIGINS}
# the values tvgw holds, as `apt-config dump` prints them; the checks of verify's `updates` read them back
APT_VALUES = {
    "APT::Periodic::Update-Package-Lists": "1",  # apt's daily job fetches the lists, and only that
    "APT::Periodic::Unattended-Upgrade": "0",  # tvgw's own run installs, in the window
    "Unattended-Upgrade::Automatic-Reboot": "false",  # tvgw restarts the gateway, in the window
    "Unattended-Upgrade::Remove-Unused-Dependencies": "false",  # never a package tvgw needs
    "Unattended-Upgrade::Remove-New-Unused-Dependencies": "false",
    "Unattended-Upgrade::Mail": "",  # nothing is sent to anyone
    "Unattended-Upgrade::OnlyOnACPower": "false",  # a Pi has no battery to ask about
}
CONFOLD = "--force-confold"  # a changed configuration file is kept, never asked about
# (updates) design decision 109: needrestart runs as dpkg's hook inside the night's run and, with
# NEEDRESTART_MODE=a, restarts every unit that holds a replaced library, tvgw-update.service among them
# after an update of the C library, OpenSSL or Python. Debian's own needrestart.conf keeps it from its own
# upgrade units the same way ("do not restart oneshot services")
NEEDRESTART_DIR = "/etc/needrestart/conf.d"
NEEDRESTART_CONF = f"{NEEDRESTART_DIR}/50-tvgw.conf"
NEEDRESTART_LINES = (  # 0: never restarted by needrestart, whatever library it holds
    r"$nrconf{override_rc}{qr(^tvgw-update\.service$)} = 0;",
    r"$nrconf{override_rc}{qr(^tvgw-update-boot\.service$)} = 0;",
)
NEEDRESTART_TEXT = "\n".join(
    (
        "# tvgw: written by install.sh while UPDATE_INSTALL is on (design decision 109). Change the",
        "# setting in /etc/tvgw/tvgw.conf, not this file. needrestart runs inside tvgw's nightly update",
        "# run, as dpkg's hook, and would restart the unit that runs it after a library update. These",
        "# lines keep it from restarting tvgw's two update units; it restarts every other service as before.",
        *NEEDRESTART_LINES,
        "",
    )
)


def apt_conf(mode: str) -> str | None:
    """The text of APT_CONF for UPDATE_INSTALL, or None for off (the file is removed, and the system's own
    configuration is what it was). Each list is cleared first, so a pattern of the system's own does not
    widen what is installed; the patterns that match no archive of this system match nothing."""
    if mode not in ORIGINS:
        return None
    lines = [
        f"// tvgw: written by install.sh for UPDATE_INSTALL={mode} (design decision 77). Change the setting",
        "// in /etc/tvgw/tvgw.conf, not this file. tvgw-update.timer runs unattended-upgrade in the deploy",
        "// window while the TV is quiet; apt's own daily job only fetches the package lists.",
        *(f'{key} "{value}";' for key, value in APT_VALUES.items()),
        "#clear Unattended-Upgrade::Allowed-Origins;",
        "#clear Unattended-Upgrade::Origins-Pattern;",
        "Unattended-Upgrade::Origins-Pattern {",
        *(f'\t"{pattern}";' for pattern in ORIGINS[mode]),
        "};",
        f'Dpkg::Options {{ "--force-confdef"; "{CONFOLD}"; }};',
    ]
    return "\n".join(lines) + "\n"


def needrestart_problems(text: str | None) -> list[str]:
    """(updates) With installs on, what keeps needrestart from leaving the night's run alone: `text` is
    NEEDRESTART_CONF's ('' when it is missing), None where needrestart is not installed (no NEEDRESTART_DIR).
    Each of NEEDRESTART_LINES must be one of its lines."""
    if text is None or set(NEEDRESTART_LINES) <= set(text.splitlines()):
        return []
    state = "is not tvgw's" if text.strip() else "is missing"
    return [f"needrestart could restart the night's update run as it installs: {NEEDRESTART_CONF} {state}"]


def parse_apt_dump(text: str) -> tuple[dict[str, str], dict[str, list[str]]]:
    """`apt-config dump`: (single values, lists), a list being the `Name:: "value";` lines under a name."""
    single: dict[str, str] = {}
    lists: dict[str, list[str]] = {}
    for line in text.splitlines():
        m = re.fullmatch(r'(\S+?)(::)? "(.*)";', line.strip())
        if not m:
            continue
        if m.group(2):
            lists.setdefault(m.group(1), []).append(m.group(3))
        else:
            single[m.group(1)] = m.group(3)
    return single, lists


def apt_conf_problems(dump: str, mode: str) -> list[str]:
    """What the effective apt configuration (`apt-config dump`) holds against UPDATE_INSTALL, as short
    plain phrases; none when it is as tvgw writes it. A file of the owner's sorted after APT_CONF shows
    here, as anything else that changes the effective value does."""
    if mode not in ORIGINS:
        return []
    if not dump.strip():
        return ["apt's configuration could not be read"]
    single, lists = parse_apt_dump(dump)
    # apt's names are case-insensitive, and its dump spells each as it first met it: Debian's own files say
    # DPkg::, so tvgw's Dpkg::Options comes out as DPkg::Options there
    single = {k.lower(): v for k, v in single.items()}
    lists = {k.lower(): v for k, v in lists.items()}
    out = [
        f"{key} is {single[key.lower()]!r}, not {value!r}"
        for key, value in APT_VALUES.items()
        if key.lower() in single and single[key.lower()] != value
    ]
    out += [f"{key} is not set" for key, value in APT_VALUES.items() if key.lower() not in single and value]
    if lists.get("unattended-upgrade::origins-pattern", []) != list(ORIGINS[mode]):
        out.append("the origins unattended-upgrades installs from are not tvgw's")
    if lists.get("unattended-upgrade::allowed-origins"):
        out.append("unattended-upgrades also has origins of its own (Allowed-Origins)")
    if CONFOLD not in lists.get("dpkg::options", []):
        out.append("a changed configuration file could stop an update with a question")
    return out


# ---- the timer, inside the deploy window ----------------------------------------------------------------
TIMER = "tvgw-update.timer"
TIMER_DROPIN = "/etc/systemd/system/tvgw-update.timer.d/window.conf"
RUN_MARGIN = 45  # minutes the window keeps after the latest start, for the run itself


def timer_dropin(window: str) -> str:
    """The drop-in that starts tvgw-update.timer at the window's start, at a random minute up to
    RUN_MARGIN before its end (none for a shorter window): the run checks the window again itself."""
    start, end = quiet.parse_window(window)
    delay = max(0, (end - start) % 1440 - RUN_MARGIN)
    return (
        "[Timer]\nOnCalendar=\n"
        f"OnCalendar=*-*-* {start // 60:02d}:{start % 60:02d}:00\nRandomizedDelaySec={delay}min\n"
    )


def configure(
    s: Settings,
    write: Callable[[str, str], None],
    remove: Callable[[str], None],
    isdir: Callable[[str], bool] = os.path.isdir,
) -> list[str]:
    """install.sh's step: APT_CONF for UPDATE_INSTALL (removed for off) and the timer's window drop-in;
    (updates) with installs on and needrestart installed, NEEDRESTART_CONF too (removed for off, with
    APT_CONF's line). Returns a line per file written, and one for off."""
    text = apt_conf(s.update_install)
    if text is None:
        remove(APT_CONF)
        remove(NEEDRESTART_CONF)
        lines = [f"removed {APT_CONF} (UPDATE_INSTALL=off): the system's own configuration applies"]
    else:
        write(APT_CONF, text)
        lines = [f"wrote {APT_CONF} (UPDATE_INSTALL={s.update_install})"]
        if isdir(NEEDRESTART_DIR):  # without needrestart there is nothing to keep away
            write(NEEDRESTART_CONF, NEEDRESTART_TEXT)
            lines.append(f"wrote {NEEDRESTART_CONF}: needrestart leaves tvgw's update run alone")
    write(TIMER_DROPIN, timer_dropin(s.deploy_window))
    lines.append(f"wrote {TIMER_DROPIN} (DEPLOY_WINDOW={s.deploy_window})")
    return lines


def _write(path: str, text: str) -> None:
    from tvgw import guard

    guard.write_atomic(path, text, 0o644)


def _remove(path: str) -> None:
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)


# ---- the installs -------------------------------------------------------------------------------------
REBOOT_FLAG = "/run/reboot-required"  # written by the packages that need a restart (Debian, Ubuntu)
REBOOT_MARKER = "reboot-pending.json"  # under STATE_DIR: the restart the gateway made, until checked
PACKAGES = "packages"  # under STATE_DIR: the tvgw package installed last, kept to go back to
TVGW_BIN = "/usr/local/bin/tvgw"
NONINTERACTIVE = {"DEBIAN_FRONTEND": "noninteractive", "LC_ALL": "C", "NEEDRESTART_MODE": "a"}
NAMES_KEPT = 30  # package names a run keeps
SETTLE_WAIT = 300.0  # seconds verify's settling checks get after an install (decision 53, item 5)
SETTLE_STEP = 30.0
APT_UPDATE_TIMEOUT = 600
UNATTENDED_TIMEOUT = 45 * 60
APT_INSTALL_TIMEOUT = 30 * 60
INSTALLED, ROLLED_BACK, WAITED, FAILED, NOTHING, HELD, SKIPPED = (
    "installed", "rolled_back", "waited", "failed", "nothing", "held", "skipped",
)  # fmt: skip
# (updates) design decision 109: what a run stands on, what a restart rests on, and the store's way back
DPKG_AUDIT = ["dpkg", "--audit"]  # prints nothing, and exits 0, when no package is left half-done
DPKG_CONFIGURE = ["dpkg", CONFOLD, "--configure", "-a"]  # finishes them, keeping changed configuration files
DPKG_LOCK = "/var/lib/dpkg/lock-frontend"  # apt and dpkg hold its fcntl lock while they change packages
# (decision 120) every package dpkg knows, each with its state (`installed` for one that is)
DPKG_INSTALLED = ["dpkg-query", "-W", "-f", "${db:Status-Status}\t${Package}\n"]
KERNELS = [*DPKG_INSTALLED, "linux-image-*"]
_KERNEL = re.compile(r"linux-image-(\d\S*)")  # a kernel's own package, not the one that pulls it in
BOOT = ("/boot", "/boot/firmware")  # each that is there: a Pi boots from the small firmware partition
BOOT_FREE_MIN = 1 << 20  # bytes: under this a boot partition is full, and what was copied to it may be cut
BUSY = "another install was running"
DPKG_BROKEN = (
    "packages were left half-installed and dpkg --configure -a did not finish them, so nothing was installed"
)
# the jobs that write the store, each a timer's oneshot (install.sh enables every timer): with the timers
# and the services stopped, no scheduled writer opens the store while a rollback puts it back
STORE_WRITERS = (
    "tvgw-analyze", "tvgw-verify", "tvgw-autoblock", "tvgw-analyst", "tvgw-analyst-weekly", "tvgw-backup",
)  # fmt: skip
SYSTEMCTL_TIMEOUT = 300  # a writer stopped mid-run has its own TimeoutStopSec, 90 seconds by default
PRE_UPDATE = "pre-update-{version}.db"  # in the backup directory, for the length of one swap
ASIDE = ".from-"  # `tvgw.db.from-<version>-<stamp>`: a store a tvgw that was put back had changed


@dataclass
class Step:
    """What one component's step did: its outcome, the versions, a count and a reason in plain words."""

    outcome: str
    why: str = ""
    before: str = ""
    after: str = ""
    count: int = 0
    security: int = 0
    names: list[str] = field(default_factory=list)
    # (updates) an interrupt that came while a new tvgw was judged: raised again once the run is stored
    interrupt: BaseException | None = field(default=None, repr=False, compare=False)

    def as_dict(self) -> dict:
        d = {"outcome": self.outcome}
        for k in ("why", "before", "after"):
            if getattr(self, k):
                d[k] = getattr(self, k)
        if self.count:
            d["count"], d["security"] = self.count, self.security
        if self.names:  # the system's package names, never the household's: for tvgw updates --json
            d["names"] = self.names[:NAMES_KEPT]
        return d


@dataclass
class Env:
    """Every way the installs touch the machine; live_env() is the real one, the tests pass fakes."""

    run: Callable[..., tuple[int, str]]  # (argv, timeout=, env=) -> (exit status, output); 127 not found
    http: Http
    quiet: Callable[[], bool]
    verify: Callable[[], list[str]]  # the checks that FAIL once the settling ones had their time
    exists: Callable[[str], bool]
    read: Callable[[str], str]
    write: Callable[[str, str], None]
    remove: Callable[[str], None]
    store: Callable[[Callable[[sqlite3.Connection], object]], object]  # fn on a writer, committed
    spool: Callable[[list[str]], None]
    reboot: Callable[[], int]  # systemctl reboot's exit status: 0 once the restart is under way
    lock: Callable[[], contextlib.AbstractContextManager]  # setup.InstallBusy when another install runs
    adguard_version: Callable[[], Version | None]
    adguard_upgrade: Callable[[str], list[str]]  # newbin -> what was done; RuntimeError rolled back
    adguard_extract: Callable[[Path, Path, Version], Path]  # tarball, stage, floor -> the new binary
    arch: Callable[[], str]
    installed: Callable[[], tuple[str | None, str]]  # ("package" | "source" | None, dpkg version)
    dpkg_lock_free: Callable[[], bool]  # nobody holds DPKG_LOCK (lock_free)
    statvfs: Callable[[str], os.statvfs_result]
    # (updates) the update guard's (design decision 120)
    router: Callable[[], bool]  # the home router answers the gateway now (verify.router_answers)
    rejoin: Callable[[], str]  # one fresh join of the Wi-Fi: ok, failed or not tried (verify.fresh_join)
    lstat: Callable[[str], os.stat_result]  # OSError for a file that is not there
    tar: Callable[[str, list[str], bool], None]  # path, files, append -> an uncompressed tar from /; OSError
    rename: Callable[[str, str], None]  # renamed and on disk before it returns
    mkdir: Callable[[str], None]  # the directory, mode 700, made where it is missing
    now: Callable[[], float] = time.time
    sleep: Callable[[float], None] = time.sleep
    say: Callable[[str], None] = print
    tmpdir: Callable[[], contextlib.AbstractContextManager] = lambda: tempfile.TemporaryDirectory(
        prefix="tvgw-update-"
    )


def dpkg_versions(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        name, _, version = line.partition("\t")
        if name and version:
            out[name] = version
    return out


DPKG_LIST = ["dpkg-query", "-W", "-f", "${Package}\t${Version}\n"]


def system_lists(env: Env) -> tuple[bool, str]:
    """The package lists fetched, then apt's simulation: (whether the fetch failed, so the lists from before
    were used; the simulation's text). (decision 120) A night's run takes it before the update guard's
    save and hands it to system_step, so apt is asked once for both."""
    rc, _ = env.run(["apt-get", "-q", "update"], timeout=APT_UPDATE_TIMEOUT, env=NONINTERACTIVE)
    _, sim = env.run(list(APT_SIM), timeout=120, env=NONINTERACTIVE)
    return rc != 0, sim


def system_step(env: Env, lists: tuple[bool, str] | None = None) -> Step:
    """The system's updates through unattended-upgrade with tvgw's configuration: the package lists
    fetched first (`lists`, when the run has already fetched them), then what changed told from dpkg's own
    list before and after. No rollback: apt has none, so verify's result is recorded and its warning
    stands; (decision 120) the update guard alone can put a firmware's files or a new kernel back."""
    if not env.exists(UNATTENDED):
        return Step(SKIPPED, "unattended-upgrades is not installed")
    stale, sim = lists if lists is not None else system_lists(env)
    _, security = parse_apt_sim(sim)
    _, listed = env.run(DPKG_LIST, timeout=60)
    before = dpkg_versions(listed)
    rc, _ = env.run([UNATTENDED, "-v"], timeout=UNATTENDED_TIMEOUT, env=NONINTERACTIVE)
    _, listed = env.run(DPKG_LIST, timeout=60)
    after = dpkg_versions(listed)
    changed = sorted(p for p, v in after.items() if before.get(p) != v)
    sec = len(set(changed) & set(security))
    note = " (the package lists could not be fetched, so the ones from before were used)" if stale else ""
    if rc != 0:
        why = f"unattended-upgrade stopped with status {rc}{note}"
        return Step(FAILED, why, count=len(changed), security=sec)
    if not changed:
        return Step(NOTHING, "no system update was waiting" + note)
    return Step(INSTALLED, note.strip(" ()"), count=len(changed), security=sec, names=changed)


def adguard_step(env: Env, workdir: Path) -> Step:
    """A newer patch release of the AdGuard Home minor version that runs, from AdGuard's latest release:
    checked against its checksums.txt and GitHub's digest, unpacked by aghinstall (which refuses a binary
    that does not report that version), then adguardcfg.upgrade, which checks the live configuration
    with it first and puts the old binary back on any failure. A newer minor or major version is held for
    the owner."""
    running = env.adguard_version()
    if running is None:
        return Step(SKIPPED, "AdGuard Home is not installed or does not say its version")
    try:
        rel = fetch_release(ADGUARD_REPO, env.http)
    except CheckError as e:
        return Step(SKIPPED, f"its latest release could not be read: {e}", before=dotted(running))
    have, new = dotted(running), dotted(rel.version)
    if rel.prerelease or rel.version <= running:
        return Step(NOTHING, before=have)
    if rel.version[:2] != running[:2]:
        return Step(
            HELD, f"{new} is a larger change than a patch, which the gateway leaves to you", have, new
        )
    asset = f"AdGuardHome_linux_{env.arch()}.tar.gz"
    try:
        want = expected_hash(rel, asset, "checksums.txt", env.http)
        tar = download_checked(env.http, rel.assets[asset].url, want, workdir / asset)
    except CheckError as e:
        return Step(SKIPPED, f"not installed: {e}", have, new)
    stage = workdir / "stage"
    stage.mkdir(mode=0o755)
    try:
        newbin = env.adguard_extract(tar, stage, rel.version)
    except Exception as e:  # aghinstall.InstallError: a bad archive, or a binary of another version
        return Step(SKIPPED, f"not installed: {e}", have, new)
    try:
        env.adguard_upgrade(str(newbin))
    except (ValueError, OSError) as e:  # the profile's plan or the files, before anything changed
        return Step(SKIPPED, f"not installed: {e}"[:200], have, new)
    except RuntimeError as e:
        deferred = type(e).__name__ == "Deferred"  # adguardcfg.Deferred: the upstreams are down
        if deferred:
            return Step(WAITED, "its upstream servers did not answer, so nothing was changed", have, new)
        put_back = "put back" in str(e)
        return Step(ROLLED_BACK if put_back else FAILED, str(e).splitlines()[0][:200], have, new)
    return Step(INSTALLED, before=have, after=new)


def tvgw_step(s: Settings, env: Env, workdir: Path, conn_check: Callable[[dict], None]) -> Step:
    """A newer tvgw release on a gateway installed from the package: published immutable, its package
    checked against SHA256SUMS and GitHub's digest, the running version's package at hand to go back to
    (kept from the last install, or fetched from its own release and checked), installed with apt, then
    judged by verify once the settling checks have had their time; a failure reinstalls the kept package.
    A gateway that runs from a source checkout is updated from that checkout and skipped.
    (updates) Design decision 109: a checked copy of the store comes before the swap, or nothing is
    installed; from the swap on, anything that ends the judgment, an exception or an interrupt, is a
    failed judgment that puts the kept package back, and with it the store when the new one had changed
    it (put_store_back). An interrupt is handed on in the step, to be raised once the run is stored."""
    kind, have_deb = env.installed()
    if kind == "source":
        return Step(SKIPPED, "this gateway runs tvgw from a source checkout, which is updated there")
    if kind != "package":
        return Step(SKIPPED, "tvgw's package is not installed")
    have = parse_version(upstream(have_deb))
    try:
        rel = fetch_release(s.update_repo, env.http)
    except CheckError as e:
        conn_check({"why": str(e)})
        return Step(SKIPPED, f"its latest release could not be read: {e}", before=upstream(have_deb))
    conn_check({"release": rel})
    new = dotted(rel.version)
    if have is None or rel.prerelease or rel.version <= have[0]:
        return Step(NOTHING, before=upstream(have_deb))
    if not rel.immutable:
        why = "the release can still be changed after publication, so the gateway does not install it itself"
        return Step(HELD, why, upstream(have_deb), new)
    arch = env.arch()
    deb = f"tvgw_{new}-1_{arch}.deb"
    keep_dir = Path(s.state_dir) / PACKAGES
    kept = keep_dir / f"tvgw_{have_deb}_{arch}.deb"
    try:
        want = expected_hash(rel, deb, "SHA256SUMS", env.http)
        if not env.exists(str(kept)):
            old = fetch_release(s.update_repo, env.http, f"tags/v{upstream(have_deb)}")
            old_deb = f"tvgw_{have_deb}_{arch}.deb"
            old_want = expected_hash(old, old_deb, "SHA256SUMS", env.http)
            keep_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            download_checked(env.http, old.assets[old_deb].url, old_want, kept)
        newpath = download_checked(env.http, rel.assets[deb].url, want, workdir / deb)
    except CheckError as e:
        return Step(SKIPPED, f"not installed: {e}", upstream(have_deb), new)
    old = upstream(have_deb)
    try:
        copy = store_copy(s, env, old)
    except (backup.NoSpace, backup.CheckFailed, sqlite3.Error, OSError) as e:
        return Step(SKIPPED, f"not installed: the store could not be copied first ({e})"[:200], old, new)
    stop: BaseException | None = None
    try:
        rc, _ = env.run(_apt_install(newpath), timeout=APT_INSTALL_TIMEOUT, env=NONINTERACTIVE)
        if rc != 0:
            why = f"apt stopped with status {rc}"
        elif failing := env.verify():
            why = "verify failed: " + ", ".join(failing)
        else:
            why = ""
    except BaseException as e:  # nothing may leave the new package unjudged, not even an interrupt
        why = f"the check after the install stopped: {type(e).__name__}: {str(e)[:120]}"
        stop = None if isinstance(e, Exception) else e
    if not why:
        with contextlib.suppress(OSError):  # the next run fetches its way back if this copy fails
            shutil.copy2(newpath, keep_dir / deb)
            for old_file in keep_dir.glob("tvgw_*.deb"):
                if old_file.name != deb:
                    old_file.unlink(missing_ok=True)
        # the store needs no way back now: this copy goes, and every store or copy an earlier attempt left,
        # each the whole record (a copy is named for the version that ran then, so the pattern takes them all)
        copies = os.path.join(glob.escape(backup.directory(s.state_dir)), PRE_UPDATE.format(version="*"))
        _discard(*glob.glob(glob.escape(s.db_path) + ASIDE + "*"), *glob.glob(copies))
        return Step(INSTALLED, before=old, after=new)
    rc2, _ = env.run(_apt_install(kept, downgrade=True), timeout=APT_INSTALL_TIMEOUT, env=NONINTERACTIVE)
    if rc2 != 0:  # the copy stays where it is: with the kept package, the way back for the owner
        return Step(FAILED, f"{why}; putting {old} back also failed", old, new, interrupt=stop)
    try:
        ok, store = put_store_back(s, env, copy, new)
    except (sqlite3.Error, OSError) as e:
        ok, store = False, f"; the store could not be read to tell whether {new} had changed it ({e})"
    still = env.verify() if stop is None else []  # an interrupt asked to stop: no more waiting on verify
    after = f"; after it, verify fails: {', '.join(still)}" if still else ""
    outcome = ROLLED_BACK if ok else FAILED  # a store left as the kept version cannot write is no rollback
    return Step(outcome, f"{why}; {old} was put back{store}{after}", old, new, interrupt=stop)


def _apt_install(path: Path, downgrade: bool = False) -> list[str]:
    argv = ["apt-get", "install", "-y", "-q", "-o", f"Dpkg::Options::={CONFOLD}"]
    return [*argv, *(["--allow-downgrades"] if downgrade else []), str(path)]


# ---- (updates) the store's way back with a tvgw that is put back (design decision 109) ------------------
def store_copy(s: Settings, env: Env, version: str) -> str | None:
    """Before tvgw's package is swapped: a checked copy of the store as `version`, the one that runs, left
    it, `<STATE_DIR>/backup/pre-update-<version>.db`. backup.copy_to refuses it with less free space than
    the store's size plus backup.HEADROOM (512 MB), the margin of the nightly copy. None with no store."""
    if not os.path.exists(s.db_path):
        return None
    dest = os.path.join(backup.directory(s.state_dir), PRE_UPDATE.format(version=version))
    backup.copy_to(s.db_path, dest, env.statvfs)
    return dest


def store_schema(path: str) -> str | None:
    """The schema version the store at `path` records, read without writing; None with no store."""
    if not os.path.exists(path):
        return None
    conn = db.connect(path, readonly=True)
    try:
        return db.stored_version(conn)
    finally:
        conn.close()


def put_store_back(s: Settings, env: Env, copy: str | None, new: str) -> tuple[bool, str]:
    """Once the kept package is back: a store whose schema is above what this tvgw, the kept one, knows
    (db.too_new) was migrated by `new`, and this one refuses to write to it. Its writers (STORE_WRITERS)
    are stopped, the migrated store is moved aside and kept, never deleted, the copy made before the swap
    takes its place, and the writers' timers start again, as install.sh started them. A store `new` left
    alone is not touched, and the copy goes. Returns whether all of that held, and the words it adds to
    the step's reason ('' when the store was left alone)."""
    if not db.too_new(store_schema(s.db_path)):
        _discard(copy)
        return True, ""
    timers = [f"{name}.timer" for name in STORE_WRITERS]
    stopped, _ = env.run(
        ["systemctl", "stop", *timers, *(f"{name}.service" for name in STORE_WRITERS)],
        timeout=SYSTEMCTL_TIMEOUT,
    )
    stays = f"; the store {new} had changed stays, since"
    ok, words = False, f"{stays} its writers did not stop (status {stopped})"
    if stopped == 0:
        try:
            aside = _swap_store(s.db_path, copy, new, env.now())
            ok, words = True, f" with the store from before ({new}'s is kept as {os.path.basename(aside)})"
        except OSError as e:
            words = f"{stays} the copy from before could not take its place ({e})"
    started, _ = env.run(["systemctl", "start", *timers], timeout=SYSTEMCTL_TIMEOUT)
    if started != 0:  # said, and a failed step: a gateway whose record stopped must not read as rolled back
        ok, words = False, f"{words}; the store's writers did not start again (status {started})"
    return ok, words


def _swap_store(path: str, copy: str | None, new: str, t: float) -> str:
    """The migrated store moved aside under a name of its own, with the journal a writer stopped mid-write
    may have left (beside the copy, SQLite would play it into the copy); then the copy, given the store's
    owner and mode, renamed into its place. A failure moves the migrated store back, so the store is never
    missing. With no copy (no store before the swap) the writers start a new one. Returns the aside."""
    aside = f"{path}{ASIDE}{new}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(t))}"
    st = os.stat(path)
    renames = [(path, aside)]
    if os.path.exists(path + "-journal"):
        renames.append((path + "-journal", aside + "-journal"))
    moved: list[tuple[str, str]] = []
    try:
        for src, dst in renames:
            os.rename(src, dst)
            moved.append((src, dst))
        if copy is not None:
            os.chown(copy, st.st_uid, st.st_gid)
            os.chmod(copy, st.st_mode & 0o7777)
            os.rename(copy, path)
    except OSError:
        for src, dst in reversed(moved):  # only what was moved: the store goes back where it was
            os.rename(dst, src)
        raise
    return aside


def _discard(*paths: str | None) -> None:
    for path in paths:
        if path:
            with contextlib.suppress(OSError):
                os.unlink(path)


# ---- (updates) what a run stands on, and what a restart rests on (design decision 109) --------------------
def lock_free(path: str) -> bool:
    """Whether nobody holds the fcntl lock apt and dpkg take on `path` (DPKG_LOCK): taken without waiting
    and let go at once. A file that is not there is free; one that cannot be opened cannot be shown free."""
    try:
        fd = os.open(path, os.O_RDWR | os.O_CLOEXEC)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    try:
        fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:  # EAGAIN or EACCES: another process holds it
        return False
    finally:
        os.close(fd)  # closing it lets the lock go


def audit_clean(env: Env) -> bool:
    """`dpkg --audit` prints nothing and exits 0: no package is left unpacked or half-configured."""
    rc, out = env.run(DPKG_AUDIT, timeout=120)
    return rc == 0 and not out.strip()


def _kernel_listing(env: Env) -> tuple[int, list[str]]:
    rc, listed = env.run(KERNELS, timeout=60)
    return rc, [
        m.group(1)
        for status, _, name in (line.partition("\t") for line in listed.splitlines())
        if status == "installed" and (m := _KERNEL.fullmatch(name))
    ]


def installed_kernels(env: Env) -> list[str]:
    """The releases of the kernels dpkg has installed, read from their own packages (`linux-image-<release>`),
    never from a package that only pulls one in."""
    return _kernel_listing(env)[1]


def kernels_read(env: Env) -> list[str] | None:
    """(decision 120) The update guard's reading of the kernels: installed_kernels, or None when dpkg-query
    did not exit 0 (a timeout among the causes) or listed no kernel, which no gateway that boots has. A
    reading that is None removes no kernel."""
    rc, releases = _kernel_listing(env)
    return releases if rc == 0 and releases else None


def release_order(release: str) -> list[int]:
    """A kernel release's numbers, to sort by: 6.12.62 comes after 6.12.9."""
    return [int(n) for n in re.findall(r"\d+", release)]


def flavour(release: str) -> str:
    """(decision 120) The kind of kernel a release is, its leading version taken off: `+rpt-rpi-2712` of
    6.18.65+rpt-rpi-2712, `-amd64` of 6.1.0-28-amd64. A board starts one kind, so a kernel to go back to must
    be of the running one's."""
    return re.sub(r"^[0-9.]+(-[0-9]+)?", "", release)


def has_image(env: Env, release: str) -> bool:
    """The kernel of that release has its image in /boot, compressed or not as the architecture has it."""
    return any(env.exists(f"/boot/{image}-{release}") for image in ("vmlinuz", "vmlinux"))


def boot_problem(env: Env) -> str | None:
    """Why the next boot may not come up, or None: the newest kernel dpkg has installed has its image in
    /boot, and each boot partition there is has BOOT_FREE_MIN free. The newest by its release's numbers,
    so 6.12.62 is newer than 6.12.9."""
    releases = installed_kernels(env)
    if not releases:
        return "no installed kernel was found"
    newest = max(releases, key=release_order)
    if not has_image(env, newest):
        return f"the newest kernel, {newest}, has no image in /boot"
    for part in BOOT:
        if env.exists(part):
            st = env.statvfs(part)
            if st.f_bavail * st.f_frsize < BOOT_FREE_MIN:
                return f"{part} is full"
    return None


def may_reboot(run: dict, env: Env) -> tuple[bool, str]:
    """Whether the night's run may restart the gateway, and when not, why in plain words. All of: the
    system's updates installed or had nothing to install; the checks after them held; tvgw's own step was
    not put back and did not fail; dpkg's database is whole and nobody holds its lock; the next boot has
    its kernel; and the TV is still quiet. Asked from the cheapest on, so a failed run runs no command."""
    system, verify = (run.get("system") or {}).get("outcome"), run.get("verify")
    tvgw = (run.get("tvgw") or {}).get("outcome")
    if system not in (INSTALLED, NOTHING):
        return False, f"the system's updates did not finish ({system or 'not run'})"
    if verify not in (None, "held"):
        return False, f"the gateway's checks failed after the updates ({verify.removeprefix('failed: ')})"
    if tvgw in (ROLLED_BACK, FAILED):
        return False, "tvgw's own update was put back" if tvgw == ROLLED_BACK else "tvgw's own update failed"
    if not audit_clean(env):
        return False, "dpkg says packages are left half-installed"
    if not env.dpkg_lock_free():
        return False, "another program is installing packages"
    if (why := boot_problem(env)) is not None:
        return False, why
    if not env.quiet():
        return False, NOT_QUIET
    return True, ""


def reboot_needed(env: Env) -> int | None:
    """None without the flag; else the number of packages that asked for the restart (0 when unnamed)."""
    if not env.exists(REBOOT_FLAG):
        return None
    pkgs = env.read(REBOOT_FLAG + ".pkgs") if env.exists(REBOOT_FLAG + ".pkgs") else ""
    return len({p for p in pkgs.split() if p})


def remember(conn: sqlite3.Connection, run: dict, again: bool = False) -> None:
    """The run at the end of `update_runs`; `again` replaces the last one, this run stored just before a
    restart that then did not start."""
    runs = _load(conn, META_RUNS)
    runs = [r for r in runs if isinstance(r, dict)] if isinstance(runs, list) else []
    db.set_meta(conn, META_RUNS, json.dumps([*(runs[:-1] if again else runs), run][-RUNS_KEPT:]))


def load_runs(conn: sqlite3.Connection | None) -> list[dict]:
    runs = _load(conn, META_RUNS) if conn is not None else None
    return [r for r in runs if isinstance(r, dict)] if isinstance(runs, list) else []


def _spool_step(env: Env, component: str, st: Step) -> None:
    if st.outcome == INSTALLED:
        env.spool(["update", "installed", component, st.after or str(st.count)])
    elif st.outcome == ROLLED_BACK:
        env.spool(["update", "rolled_back", component, st.after or "-"])


def _guarded(step: Callable[[], Step]) -> Step:
    """A step that raised is a failed step, said in its own words, so the run is still recorded and the
    next step still runs: a full disk or a refused file must not lose the night's record."""
    try:
        return step()
    except Exception as e:
        return Step(FAILED, f"{type(e).__name__}: {e}"[:200])


def _stopped(env: Env, run: dict, result: str, why: str) -> dict:
    run.update(result=result, why=why)
    env.store(lambda conn: remember(conn, run))
    return run


def install(s: Settings, env: Env, trigger: str) -> dict:
    """One run of the installs, `trigger` being `night` (the timer, in the window while the TV is quiet:
    the caller has asked) or `owner` (`tvgw updates --now`, which never restarts the gateway itself).
    Returns the run as stored in `update_runs`. (updates) Design decision 109: dpkg's database must be
    whole, after at most one `dpkg --configure -a`, or nothing is installed; the install lock is taken
    without waiting, and one that is held makes a waited night; a restart comes only when may_reboot says
    so, and one that does not start is said."""
    from tvgw.setup import InstallBusy  # here: setup is heavy for verify, which imports this module

    mode = s.update_install
    t0 = env.now()
    run: dict = {"t": t0, "trigger": trigger, "mode": mode}
    # an install cut short is finished once, as apt itself would ask, and before the install lock: the
    # package left half-configured may be tvgw's, whose postinst runs install.sh, which takes that lock
    if not audit_clean(env):
        env.run(DPKG_CONFIGURE, timeout=APT_INSTALL_TIMEOUT, env=NONINTERACTIVE)
        if not audit_clean(env):
            return _stopped(env, run, FAILED, DPKG_BROKEN)
        run["dpkg"] = "repaired"
    with contextlib.ExitStack() as held:
        try:
            held.enter_context(env.lock())
        except InstallBusy:  # a deploy or the owner's own install: this run waits, as for a TV in use
            return _stopped(env, run, WAITED, BUSY)
        tmp = held.enter_context(env.tmpdir())
        # (decision 120) a night's run reads apt's simulation once, for the update guard's save and the step;
        # the guard says in the run what it could not save, and never stops or holds an install
        guarded = trigger == "night" and mode != "off" and env.exists(UNATTENDED)
        lists = system_lists(env) if guarded else None
        if lists is not None and (why := guard_save(s, env, parse_apt_sim(lists[1])[0])) is not None:
            run["guard"] = why
        system = _guarded(lambda: system_step(env, lists))
        run["system"] = system.as_dict()
        if lists is not None and system.count and (why := guard_after(s, env)) is not None:
            run["guard"] = why
        _spool_step(env, "system", system)
        agh_dir = Path(tmp) / "adguard"
        agh_dir.mkdir()
        adguard = _guarded(lambda: adguard_step(env, agh_dir))
        run["adguard"] = adguard.as_dict()
        _spool_step(env, "adguard", adguard)
        if system.outcome in (INSTALLED, FAILED) and system.count:
            failing = env.verify()
            run["verify"] = "held" if not failing else "failed: " + ", ".join(failing)
    # tvgw last and outside the lock: its package's own install takes the lock, and from here on this
    # process may run beside a newer tvgw on disk, so it only runs commands and writes the store
    stop = None
    if mode == "all":

        def check(found: dict) -> None:
            rel = found.get("release")
            env.store(
                lambda conn: db.set_meta(
                    conn,
                    META_CHECK,
                    json.dumps(check_state(load_check(conn), env.now(), rel, found.get("why"))),
                )
            )

        with env.tmpdir() as tmp:
            tv = _guarded(lambda: tvgw_step(s, env, Path(tmp), check))
        run["tvgw"] = tv.as_dict()
        _spool_step(env, "tvgw", tv)
        stop = tv.interrupt
    outcomes = [run[k]["outcome"] for k in ("system", "adguard", "tvgw") if k in run]
    run["result"] = next(
        (o for o in (ROLLED_BACK, FAILED, INSTALLED, WAITED, HELD) if o in outcomes), NOTHING
    )
    if stop is not None:  # the run is stored, then stops as it was asked to: no restart is weighed
        with contextlib.suppress(Exception):
            env.store(lambda conn: remember(conn, run))
        raise stop
    pending = reboot_needed(env)
    if pending is not None:
        run["reboot"] = "needed"
        if trigger == "night":
            ok, why = may_reboot(run, env)
            if ok:
                run["reboot"] = "done"
            elif why != NOT_QUIET:  # a TV that woke is waited for; anything else is said at once
                run["reboot"], run["reboot_why"] = "held", why
    env.store(lambda conn: remember(conn, run))
    if run.get("reboot") == "done":
        marker = os.path.join(s.state_dir, REBOOT_MARKER)
        env.write(marker, json.dumps({"t": env.now(), "packages": pending}))
        env.spool(["update", "reboot", "system", str(pending)])
        env.say("tvgw updates: restarting the gateway to finish the updates")
        rc = env.reboot()
        if rc != 0:  # no restart is coming: the next boot must not check one, and the record says so
            env.remove(marker)
            run["reboot"], run["reboot_why"] = "failed", f"systemctl reboot stopped with status {rc}"
            env.store(lambda conn: remember(conn, run, again=True))
            env.say(f"tvgw updates: the restart did not start: {run['reboot_why']}")
    return run


NOT_QUIET = "the TV was in use, or the night window had passed"


def scheduled(s: Settings, env: Env) -> int:
    """tvgw-update.service: the weekly check when one is due (UPDATE_CHECK=weekly), then the installs when
    UPDATE_INSTALL allows them and the TV is quiet in the deploy window. With both off it asks nothing and
    installs nothing. Exits 0: what it did or could not do is in the record, which verify reads."""
    if s.update_check == "off" and s.update_install == "off":
        env.say("tvgw updates: UPDATE_CHECK and UPDATE_INSTALL are off: nothing asked, nothing installed")
        return 0
    if s.update_check == "weekly":
        row = env.store(lambda conn: weekly_check(s, conn, env.now(), env.http))
        if isinstance(row, dict) and row.get("t") is not None:
            said = f"latest {row.get('latest')}" if row.get("ok") else f"failed: {row.get('why')}"
            env.say(f"tvgw updates: the weekly check: {said}")
    if s.update_install == "off":
        return 0
    if not env.quiet():
        waited(s, env, NOT_QUIET, env.store(load_system))
        env.say(f"tvgw updates: nothing installed: {NOT_QUIET}")
        return 0
    try:
        run = install(s, env, "night")
    except Exception as e:  # a store that cannot be written, or anything else no step caught
        run = {"t": env.now(), "trigger": "night", "mode": s.update_install, "result": FAILED}
        run["why"] = f"{type(e).__name__}: {e}"[:200]
        with contextlib.suppress(Exception):
            env.store(lambda conn: remember(conn, run))
        env.say(f"tvgw updates: the run stopped: {run['why']}")
        return 1
    env.say("tvgw updates: " + run_sentence(run, ""))
    return 0


def waited(s: Settings, env: Env, why: str, reading: dict | None) -> dict | None:
    """A night the installs did not run: remembered only when something is known to wait (the system's
    own updates, read locally, or a restart), so the brief can say why; None otherwise."""
    pending = reboot_needed(env)
    if not (reading and reading.get("waiting")) and pending is None:
        return None
    run = {"t": env.now(), "trigger": "night", "mode": s.update_install, "result": WAITED, "why": why}
    if reading and reading.get("waiting"):
        run["system"] = {
            "outcome": WAITED,
            "count": reading["waiting"],
            "security": reading.get("security", 0),
        }
    if pending is not None:
        run["reboot"] = "waiting"
    env.store(lambda conn: remember(conn, run))
    return run


def after_reboot(s: Settings, env: Env) -> dict | None:
    """tvgw-update-boot.service: after a restart the gateway made, verify once the settling checks have had
    their time, and record it; the marker goes either way. None when the gateway made no restart.
    (decision 120) It also runs on any boot with the update guard's set armed, and tests the set first
    (guard_boot), whatever made the boot: a power cut, the owner, a later update. Without the marker nothing
    more is done or recorded. A set saved in this boot is left for the next one."""
    marker = os.path.join(s.state_dir, REBOOT_MARKER)
    restarted = env.exists(marker)
    after_put_back = restarted and _read_json(env, marker).get("guard") == PUT_BACK
    answered = None
    if not after_put_back and env.exists(guard_file(s, GUARD_JSON)):
        kept = _read_json(env, guard_file(s, GUARD_JSON))
        if not same_boot(kept, this_boot(env)):
            if s.update_install == "off":  # nothing is tested, and a set no boot will test is not kept
                _drop_set(s, env)
            else:
                answered = guard_boot(s, env, marker, kept)
                if answered is not None and "result" in answered:  # put back, or it could not be
                    return answered
    if not restarted:
        if answered is not None:
            env.say(
                "tvgw updates: the update guard tested this boot: the router answered after"
                f" {answered['waited']} seconds"
            )
        return None
    failing = env.verify()
    run = {
        "t": env.now(),
        "trigger": "reboot",
        "mode": s.update_install,
        "result": "held" if not failing else FAILED,
        "verify": "held" if not failing else "failed: " + ", ".join(failing),
    }
    if answered is not None:  # the wait, and whether a fresh join brought the router back
        run["guard"] = answered
    if after_put_back:
        g = guard_summary(_read_json(env, guard_file(s, GUARD_USED)))
        run.update(result=ROLLED_BACK, system={"outcome": ROLLED_BACK, "why": put_back_words(g)}, guard=g)
    env.store(lambda conn: remember(conn, run))
    env.spool(["update", "verified", "reboot", "ok" if not failing else "failed"])
    env.remove(marker)
    return run


# ---- (updates) the update guard: a restart for an update that costs the uplink is undone once --------------
# Design decision 120. With UPDATE_INSTALL on, a night's updates can bring a Wi-Fi firmware that will not
# associate, or a kernel whose driver fails, and the gateway restarts with nobody awake; where Wi-Fi is the
# only uplink, no remote hand can reach it then. So before such a night's updates the firmware's files are
# saved and the kernels noted, and the first boot after that asks the router: when it never answers, what
# came before is put back once and the gateway restarts again. Only what goes back without the network: the
# files of firmware packages and a kernel installed in the run; never a bootloader, a boot configuration
# file or any other package, and nothing for a kernel that does not boot at all (no tvgw runs then).
GUARD_DIR = "update-guard"  # under STATE_DIR, root's, 700: the set the night's run saves
GUARD_JSON = "guard.json"  # the set, armed while this file is there
GUARD_USED = "guard.used.json"  # a set that was put back: stands until `tvgw updates --take-again`
GUARD_TAR = "firmware.tar"  # the firmware's files from before, uncompressed
GUARD_DRILL = "drill"  # `tvgw updates --guard-drill`'s flag: nothing else takes the router as silent unasked
# the packages whose files are saved: the radios' firmware. Not rpi-eeprom, whose update is flashed into the
# board and cannot be put back by files, and not raspi-firmware, which the kernel's own hooks follow
GUARD_FIRMWARE = ("firmware-", "bluez-firmware")
GUARD_MAX = 256 * 2**20  # bytes: the saved firmware's files total less than this
GUARD_STEP = 15  # seconds between two asks of the router after the restart
GUARD_WAIT = 480  # seconds the router has to answer before what came before is put back
GUARD_UNTAR_TIMEOUT = 300  # tar putting back at most GUARD_MAX of files
GUARD_REMOVE_TIMEOUT = 600  # apt-get remove of the new kernel, offline: its hooks run once
# apt waits this long for dpkg's lock before it gives up the removal, so a job holding it does not cost it
REMOVE_LOCK_WAIT = "DPkg::Lock::Timeout=120"
SYNC_TIMEOUT = 120
BOOT_ID = "/proc/sys/kernel/random/boot_id"  # this boot's own id: a set records the boot it was saved in
PUT_BACK = "put back"  # the restart marker's `guard` after a put-back: the boot after it guards nothing
NOT_TRIED = "not tried"
_PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]+")  # a Debian package's name
_VERSIONED = re.compile(r"linux-(?:image|headers)-\d\S*")  # a kernel's own package or its headers'
REMOVED_MAX = 40  # a kernel takes its headers and the packages that pull it in with it, never dozens
GUARD_OFF = (
    "tvgw updates: the update guard works only while the gateway installs updates itself, and"
    " UPDATE_INSTALL is off, so nothing was done."
)
TAKE_AGAIN = "sudo tvgw updates --take-again"
NOT_LISTED = "the kernels could not be listed"


def guard_dir(s: Settings) -> str:
    return os.path.join(s.state_dir, GUARD_DIR)


def guard_file(s: Settings, name: str) -> str:
    return os.path.join(s.state_dir, GUARD_DIR, name)


def not_quiet(flag: str) -> str:
    """The refusal of an owner's command that restarts or installs while the TV is not quiet."""
    return (
        "tvgw updates: the TV is in use, or the night window is not open, so nothing was done. Run sudo tvgw"
        f" updates {flag} in the window, or add --now to go on all the same."
    )


def _read_json(env: Env, path: str) -> dict:
    """The JSON object in `path`, or {} when there is none or it is not one."""
    try:
        got = json.loads(env.read(path)) if env.exists(path) else None
    except (OSError, ValueError):
        got = None
    return got if isinstance(got, dict) else {}


def this_boot(env: Env) -> str:
    """This boot's id, '' when it cannot be read."""
    try:
        return env.read(BOOT_ID).strip() if env.exists(BOOT_ID) else ""
    except OSError:
        return ""


def same_boot(kept: dict, boot: str) -> bool:
    """Whether a set was saved in this boot: no boot has tested it yet. A boot without an id is no boot's."""
    return bool(boot) and kept.get("boot") == boot


def _names(values: object) -> list[str]:
    """The package names of a list a set holds; anything else is left out, so no word of a broken file
    reaches apt as one of its options."""
    return (
        [v for v in values if isinstance(v, str) and _PACKAGE.fullmatch(v)]
        if isinstance(values, list)
        else []
    )


def _merged(earlier: object, later: list[str]) -> list[str]:
    """Each name once, the earlier ones first."""
    return list(dict.fromkeys([*_names(earlier), *later]))


def _package_listing(env: Env) -> tuple[int, set[str]]:
    rc, listed = env.run(DPKG_INSTALLED, timeout=60)
    return rc, {
        name
        for state, _, name in (line.partition("\t") for line in listed.splitlines())
        if state == "installed"
    }


def installed_packages(env: Env) -> set[str]:
    return _package_listing(env)[1]


def packages_read(env: Env) -> set[str] | None:
    """The packages dpkg has installed, or None when dpkg-query did not exit 0 or listed none, as
    kernels_read for the kernels: a listing that failed is no reading of what is gone."""
    rc, names = _package_listing(env)
    return names if rc == 0 and names else None


def kernels_to_remove(kept: dict, reading: list[str] | None) -> list[str]:
    """The one place that says which kernel image packages a put-back removes: those installed now (the
    releases `reading` lists) and not in the set's `kernels`. None at all unless the reading is whole and
    `kernels` is a list holding the kernel the gateway ran before, so a reading that failed, then or now,
    can never put that kernel among them."""
    kernels = kept.get("kernels")
    if reading is None or not isinstance(kernels, list):
        return []
    if f"linux-image-{kept.get('kernel_before')}" not in kernels:
        return []
    return sorted({f"linux-image-{r}" for r in reading} - set(kernels))


def _drop_set(s: Settings, env: Env) -> None:
    """The set, unarmed: its json, its tar and a drill's flag. A put-back's record stays."""
    for name in (GUARD_JSON, GUARD_TAR, GUARD_DRILL):
        env.remove(guard_file(s, name))


def _lstat(env: Env, path: str) -> os.stat_result | None:
    try:
        return env.lstat(path)
    except OSError:
        return None


def _save_firmware(
    s: Settings, env: Env, packages: list[str], append: bool = False
) -> tuple[list[str], list[str]]:
    """firmware.tar of each package's regular files and symlinks as they are now (`dpkg -L`, no directory),
    the smallest package first, so one large package cannot leave a small one out. A package is left out
    when its files would take the total to GUARD_MAX, or leave the set's file system less than
    backup.HEADROOM free, the nightly copy's margin; with `append`, the tar there counts toward both and
    the files go on its end. (saved, left out), by name; a package dpkg has no files of, one the night
    installs new, is in neither, since there is nothing of it to put back."""
    fs = env.statvfs(guard_dir(s))
    room = fs.f_bavail * fs.f_frsize - backup.HEADROOM
    tar = guard_file(s, GUARD_TAR)
    append = append and env.exists(tar)
    held = _lstat(env, tar) if append else None
    found = []
    for package in packages:
        rc, listed = env.run(["dpkg", "-L", package], timeout=60)
        files = [
            (path, st.st_size)
            for path in (listed.splitlines() if rc == 0 else [])
            if path.startswith("/")
            and (st := _lstat(env, path)) is not None
            and (stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode))
        ]
        if files:
            found.append((sum(n for _, n in files), package, [path for path, _ in files]))
    members: list[str] = []
    total, saved, left = held.st_size if held is not None else 0, [], []
    for size, package, paths in sorted(found):
        if total + size >= GUARD_MAX or total + size > room:
            left.append(package)
            continue
        members += paths
        total += size
        saved.append(package)
    if members:
        env.tar(tar, members, append)
    return sorted(saved), sorted(left)


def guard_save(s: Settings, env: Env, upgrading: list[str]) -> str | None:
    """Before a night's system updates (and `--take-again`'s), from what apt's simulation would install or
    upgrade (`upgrading`). A set armed in this boot has met no boot yet: it is kept as first written, its
    kernels and its time with it, and a firmware package of this run it neither holds nor left out has its
    files added. A set of another boot is dropped (that boot has happened). Then, with a firmware package
    (GUARD_FIRMWARE) or a kernel image among `upgrading`, a new set: firmware.tar, then guard.json, which
    arms it, with the time, this boot's id, the firmware saved and left out, the kernel image packages
    installed now and the running kernel's release. A listing of the kernels that fails saves `kernels` as
    null: the firmware alone is guarded. None, or what the run says of it: the night goes on either way."""
    firmware = sorted({name for name in upgrading if name.startswith(GUARD_FIRMWARE)})
    kernel = any(name.startswith("linux-image-") for name in upgrading)
    path = guard_file(s, GUARD_JSON)
    try:
        boot = this_boot(env)
        kept = _read_json(env, path)
        if env.exists(path) and same_boot(kept, boot):
            held = {*_names(kept.get("firmware")), *_names(kept.get("left_out"))}
            more = [name for name in firmware if name not in held]
            if more:
                saved, left = _save_firmware(s, env, more, append=True)
                kept.update(
                    firmware=[*_names(kept.get("firmware")), *saved],
                    left_out=[*_names(kept.get("left_out")), *left],
                )
                env.write(path, json.dumps(kept))
            return None
        _drop_set(s, env)
        if not (firmware or kernel):
            return None
        env.mkdir(guard_dir(s))
        saved, left = _save_firmware(s, env, firmware)
        reading = kernels_read(env)
        if not saved and kernel and reading is None:
            return f"not saved: {NOT_LISTED}"
        if not (saved or kernel):
            return f"not saved: {_and(left)} did not fit" if left else None
        _, release = env.run(["uname", "-r"], timeout=10)
        kept = {
            "t": env.now(),
            "boot": boot,
            "firmware": saved,
            "left_out": left,
            "kernels": None if reading is None else [f"linux-image-{r}" for r in reading],
            "kernel_before": release.strip(),
        }
        env.write(path, json.dumps(kept))
        return f"{NOT_LISTED}, so only the firmware is guarded" if reading is None else None
    except Exception as e:  # anything at all: the guard never stops an install
        with contextlib.suppress(Exception):
            _drop_set(s, env)
        return f"not saved: {type(e).__name__}: {e}"[:200]


def guard_after(s: Settings, env: Env) -> str | None:
    """After a step that installed something: the set gains `kernels_new` (kernels_to_remove); with no
    firmware saved and no new kernel on a whole reading it is removed. None, or why the set was dropped.
    Only a hint: the boot that tests the set works the kernels out again."""
    path = guard_file(s, GUARD_JSON)
    if not env.exists(path):
        return None
    try:
        kept = json.loads(env.read(path))
        reading = kernels_read(env)
        new = kernels_to_remove(kept, reading)
        if not (_names(kept.get("firmware")) or new) and reading is not None:
            _drop_set(s, env)
            return None
        env.write(path, json.dumps({**kept, "kernels_new": new}))
        return None
    except Exception as e:
        with contextlib.suppress(Exception):
            _drop_set(s, env)
        return f"not saved: {type(e).__name__}: {e}"[:200]


def guard_wait(env: Env, drill: bool) -> tuple[bool, str, int]:
    """After the restart: whether the router answered within GUARD_WAIT, asked every GUARD_STEP seconds, the
    outcome of the one fresh join of the Wi-Fi made at half the wait, and the seconds waited. The join is
    the smaller step: a router that stopped renewing the lease is answered by a join, and a put-back must
    not answer what a join would have. The asking goes on to GUARD_WAIT either way. A drill waits
    GUARD_STEP once and asks nothing."""
    if drill:
        env.sleep(GUARD_STEP)
        return False, NOT_TRIED, GUARD_STEP
    joined, tried, waited = NOT_TRIED, False, 0
    while not env.router():
        if waited >= GUARD_WAIT:
            return False, joined, waited
        if waited >= GUARD_WAIT // 2 and not tried:
            tried, joined = True, env.rejoin()
        env.sleep(GUARD_STEP)
        waited += GUARD_STEP
    return True, joined, waited


def guard_boot(s: Settings, env: Env, marker: str, kept: dict) -> dict | None:
    """In after_reboot, with a set of an earlier boot armed. The kernels to remove are worked out again here
    (kernels_to_remove), since a set kept over nights must not rest on what one night wrote. None when the
    set has nothing to put back; `{"answered": True, "waited", "rejoin"}` when the router answered (the set
    goes either way); else the put-back's run. Anything raised before the disarm is a failed run with no
    restart, the marker gone: the gateway stays up as it is."""
    try:
        firmware = _names(kept.get("firmware"))
        kernels_new = kernels_to_remove(kept, kernels_read(env))
        if not (firmware or kernels_new):
            _drop_set(s, env)
            return None
        drill = env.exists(guard_file(s, GUARD_DRILL))  # the flag file, and nothing else, makes a drill
        answered, joined, waited = guard_wait(env, drill)
        if answered:
            _drop_set(s, env)
            return {"answered": True, "waited": waited, "rejoin": joined}
    except Exception as e:
        return _no_restart(s, env, marker, f"the update guard stopped: {type(e).__name__}: {e}"[:200], {})
    return put_back(s, env, marker, {**kept, "kernels_new": kernels_new}, drill, joined)


def remove_kernels(env: Env, kernels_new: list[str], before: str) -> tuple[str | None, list[str]]:
    """`apt-get remove` of the new kernel image packages and the headers of their releases that are
    installed, offline, once the kernel that ran before is still installed with its image in /boot and is
    not among them. Only a kernel's own package reaches apt, whatever the caller hands in. What apt removed,
    the packages that depend on them included, is read from dpkg before and after; when the listing after
    failed or came back empty, or the difference holds more than REMOVED_MAX names, it is the names handed
    to apt, so `--take-again` never hands apt the whole system. (why it failed or None, what was removed)"""
    kernels_new = [name for name in kernels_new if _KERNEL.fullmatch(name)]
    if f"linux-image-{before}" in kernels_new:
        return f"the kernel from before, {before}, is among the ones to remove", []
    listed = installed_packages(env)
    if not before or f"linux-image-{before}" not in listed or not has_image(env, before):
        return f"the kernel from before, {before or 'unknown'}, is not installed with its image in /boot", []
    releases = [m.group(1) for name in kernels_new if (m := _KERNEL.fullmatch(name))]
    headers = [name for r in releases if (name := f"linux-headers-{r}") in listed]
    argv = ["apt-get", "-y", "-q", "-o", REMOVE_LOCK_WAIT, "remove", *kernels_new, *headers]
    rc, _ = env.run(argv, timeout=GUARD_REMOVE_TIMEOUT, env=NONINTERACTIVE)
    after = packages_read(env)
    removed = sorted(listed - after) if after is not None else []
    if after is None or len(removed) > REMOVED_MAX:
        removed = sorted([*kernels_new, *headers])
    return (None if rc == 0 else f"apt-get remove stopped with status {rc}"), removed


def put_back(s: Settings, env: Env, marker: str, kept: dict, drill: bool, joined: str) -> dict:
    """The router never answered: disarm first, so whatever happens next no boot does this twice, then the
    firmware's files back, then the new kernel removed; a restart only when dpkg's audit is clean and the
    next boot has its kernel (boot_problem), with the marker saying `put back` and the record `restarted`,
    on disk before the restart. Else no restart: the gateway stays up as it is, the marker goes, and the run
    and the record say why. A record that stood is carried over: its names first, so `--take-again` still
    installs what an earlier put-back removed."""
    used = guard_file(s, GUARD_USED)
    earlier = _read_json(env, used)
    env.rename(guard_file(s, GUARD_JSON), used)
    firmware, kernels_new = _names(kept.get("firmware")), _names(kept.get("kernels_new"))
    record = {**kept, "rejoin": joined, "put_back_t": env.now(), "drill": drill,
              "firmware": _merged(earlier.get("firmware"), firmware),
              "removed": _names(earlier.get("removed"))}  # fmt: skip
    put: list[str] = []
    removed: list[str] = []
    try:
        env.remove(guard_file(s, GUARD_DRILL))
        env.write(used, json.dumps(record))
        why = None
        if firmware:
            argv = ["tar", "--keep-directory-symlink", "-xpf", guard_file(s, GUARD_TAR), "-C", "/"]
            rc, _ = env.run(argv, timeout=GUARD_UNTAR_TIMEOUT)
            why, put = (None, firmware) if rc == 0 else (f"tar stopped with status {rc}", [])
        if why is None and kernels_new:
            why, removed = remove_kernels(env, kernels_new, str(kept.get("kernel_before") or ""))
            record["removed"] = _merged(record["removed"], removed)
            env.write(used, json.dumps(record))
        if why is None and not audit_clean(env):
            why = "dpkg says packages are left half-installed"
        if why is None:
            why = boot_problem(env)
        if why is None:
            env.write(marker, json.dumps({"t": env.now(), "guard": PUT_BACK}))
            env.spool(["update", "rolled_back", "system", str(len(put) + len(removed))])
            env.write(used, json.dumps({**record, "restarted": True}))
            env.run(["sync"], timeout=SYNC_TIMEOUT)
            env.say("tvgw updates: the router did not answer, so what came before is put back; restarting")
            rc = env.reboot()
            if rc == 0:
                return {"t": env.now(), "trigger": "reboot", "mode": s.update_install, "result": ROLLED_BACK,
                        "guard": {"put_back": put, "removed": removed, "drill": drill}}  # fmt: skip
            why = f"systemctl reboot stopped with status {rc}"
    except Exception as e:
        why = f"the update guard stopped: {type(e).__name__}: {e}"[:200]
    return _no_restart(s, env, marker, why, {"put_back": put, "removed": removed, "drill": drill}, record)


def _no_restart(
    s: Settings, env: Env, marker: str, why: str, summary: dict, record: dict | None = None
) -> dict:
    """No restart: the marker goes, and the run, and the put-back's record when there is one, say why."""
    env.remove(marker)
    if record is not None:  # never `restarted`: the restart did not start
        env.write(guard_file(s, GUARD_USED), json.dumps({**record, "why": why}))
    run = {"t": env.now(), "trigger": "reboot", "mode": s.update_install, "result": FAILED, "why": why}
    run["guard"] = summary
    env.store(lambda conn: remember(conn, run))
    return run


def guard_summary(used: dict) -> dict:
    """What the record of a run says of a put-back, from guard.used.json."""
    return {"put_back": _names(used.get("firmware")), "removed": _names(used.get("removed")),
            "drill": used.get("drill") is True}  # fmt: skip


def put_back_words(g: dict) -> str:
    """The put-back in the owner's words, each half only when it happened."""
    lead = (
        "in a drill of the update guard the router was taken as unreachable after the restart"
        if g.get("drill")
        else f"after the restart for the night's updates the router could not be reached for"
        f" {GUARD_WAIT // 60} minutes"
    )
    halves = [
        *(["the firmware from before was put back"] if g.get("put_back") else []),
        *(
            ["the new kernel removed" if g.get("put_back") else "the new kernel was removed"]
            if g.get("removed")
            else []
        ),
    ]
    return f"{lead}, so {' and '.join(halves)}"


def _guard_sentence(run: dict) -> str:
    g = run["guard"]
    if run.get("result") == FAILED:
        lead = "a drill of the update guard" if g.get("drill") else "the night's updates"
        return (
            f"after the restart for {lead} the update guard could not put back what came before"
            f" ({run.get('why')}), so the gateway did not restart"
        )
    removed = _names(g.get("removed"))
    out = put_back_words(g) + (f" ({', '.join(removed)})" if removed else "")
    v = run.get("verify")
    if v == "held":
        out += "; the gateway's checks held afterwards"
    elif v:
        out += f"; afterwards the gateway's checks found trouble ({v[8:]})"
    return out


def take_again(s: Settings, env: Env, now: bool = False) -> int:
    """`sudo tvgw updates --take-again`, never automatic: the firmware a put-back put back is reinstalled and
    the packages it removed are installed again, as a guarded run of its own (guard_save first, guard_after
    after, so the first restart after them is guarded again), and guard.used.json goes once apt succeeded.
    An archive keeps only its newest kernel, so a removed kernel image or headers of one release is left
    out whenever another removed package remains, the one that pulls the current kernel in; with none
    other, all are installed. A record with nothing to install goes at once. It never restarts the gateway,
    and says a restart is needed only when one is flagged. While the TV is not quiet it refuses, unless
    `now`. Exits 0 when done or when nothing was put back, else 1."""
    from tvgw.setup import InstallBusy  # here, as in install()

    if s.update_install == "off":
        env.say(GUARD_OFF)
        return 1
    path = guard_file(s, GUARD_USED)
    if not env.exists(path):
        env.say("tvgw updates: nothing was put back, so there is nothing to take again.")
        return 0
    used = _read_json(env, path)
    firmware = [name for name in _names(used.get("firmware")) if name.startswith(GUARD_FIRMWARE)]
    removed = _names(used.get("removed"))
    if not (firmware or removed):
        env.remove(path)
        env.say("tvgw updates: nothing had been put back or removed, so there is nothing to install again.")
        return 0
    if not now and not env.quiet():
        env.say(not_quiet("--take-again"))
        return 1
    removed = [name for name in removed if not _VERSIONED.fullmatch(name)] or removed
    install = ["apt-get", "install", "-y", "-q", "-o", f"Dpkg::Options::={CONFOLD}"]
    rc = 0
    try:
        with env.lock():
            if (why := guard_save(s, env, [*firmware, *removed])) is not None:
                env.say(f"tvgw updates: the update guard's set: {why}")
            for how, names in ((["--reinstall"], firmware), ([], removed)):
                if names and rc == 0:
                    rc, _ = env.run([*install, *how, *names], timeout=APT_INSTALL_TIMEOUT, env=NONINTERACTIVE)
            if (why := guard_after(s, env)) is not None:
                env.say(f"tvgw updates: the update guard's set: {why}")
    except InstallBusy:
        env.say(f"tvgw updates: {BUSY}, so nothing was installed.")
        return 1
    if rc != 0:
        env.say(
            f"tvgw updates: apt stopped with status {rc}; what was put back stays, and {TAKE_AGAIN}"
            " tries again."
        )
        return 1
    env.remove(path)
    then = (
        "A restart is needed to finish them; the gateway makes it in its next quiet night window, as usual."
        if reboot_needed(env) is not None
        else "Nothing more is needed: the update guard watches their first restart, whenever it comes."
    )
    env.say(f"tvgw updates: installed again: {_and([*firmware, *removed])}. {then}")
    return 0


def guard_drill(s: Settings, env: Env, with_kernel: bool = False, now: bool = False) -> int:
    """`sudo tvgw updates --guard-drill [--with-kernel]`: the way back tried for real. A set from what is
    installed now (the firmware packages' current files; with `with_kernel`, the running kernel as the one
    to remove, only when it is the newest installed of its flavour and an older one of that flavour has its
    image in /boot, which is the one the board starts next), the drill's flag, the restart's marker, what
    the next two boots will do, and a restart. It refuses while an earlier put-back's record stands, while
    an update waits for its first restart (a restart flagged or a set armed), and while the TV is not quiet
    unless `now`, which first says the TV will be offline. Exits 0 once the restart is under way, else 1."""
    from tvgw.setup import InstallBusy

    if s.update_install == "off":
        env.say(GUARD_OFF)
        return 1
    if now:
        env.say("tvgw updates: going on now: the TV will be offline while the gateway restarts twice.")
    elif not env.quiet():
        env.say(not_quiet("--guard-drill"))
        return 1
    try:
        with env.lock():
            return _drill(s, env, with_kernel)
    except InstallBusy:
        env.say(f"tvgw updates: {BUSY}, so there was no drill.")
        return 1


def _drill(s: Settings, env: Env, with_kernel: bool) -> int:
    if env.exists(guard_file(s, GUARD_USED)):
        env.say(
            f"tvgw updates: an earlier put-back's record still stands; run {TAKE_AGAIN} first, so there"
            " was no drill."
        )
        return 1
    if reboot_needed(env) is not None or env.exists(guard_file(s, GUARD_JSON)):
        env.say(
            "tvgw updates: an update waits for its first restart, and a drill would take its place; restart"
            " the gateway first or let the night do it, so there was no drill."
        )
        return 1
    marker = os.path.join(s.state_dir, REBOOT_MARKER)
    began = False  # from here on, whatever ends the drill short takes back what it wrote
    try:
        reading = kernels_read(env)
        releases = sorted(reading or [], key=release_order)
        running = env.run(["uname", "-r"], timeout=10)[1].strip()
        kernels_new, before = [], running
        if with_kernel:  # a board starts one flavour: the way back stays in the running kernel's
            if reading is None:
                env.say(f"tvgw updates: {NOT_LISTED}, so there was no drill.")
                return 1
            mine = [r for r in releases if flavour(r) == flavour(running)]
            if mine[-1:] != [running]:
                env.say(
                    "tvgw updates: --with-kernel needs the running kernel to be the newest installed of its"
                    " kind, and a newer one waits for a restart, so there was no drill."
                )
                return 1
            older = [r for r in mine[:-1] if has_image(env, r)]
            if not older:
                env.say(
                    "tvgw updates: --with-kernel needs an older kernel installed with its image in /boot to"
                    " go back to, and there is none, so there was no drill."
                )
                return 1
            kernels_new, before = [f"linux-image-{running}"], older[-1]
        began = True
        _drop_set(s, env)
        env.mkdir(guard_dir(s))
        firmware = sorted(name for name in installed_packages(env) if name.startswith(GUARD_FIRMWARE))
        saved, left = _save_firmware(s, env, firmware)
        if not (saved or kernels_new):
            env.say(
                "tvgw updates: no firmware's files could be saved and no kernel is to be removed, so there"
                " was no drill."
            )
            return 1
        # the kernels from before leave out the one to remove, as a night's set leaves out what it brings
        kernels = (
            None
            if reading is None
            else [f"linux-image-{r}" for r in releases if f"linux-image-{r}" not in kernels_new]
        )
        kept = {"t": env.now(), "boot": this_boot(env), "firmware": saved, "left_out": left,
                "kernels": kernels, "kernel_before": before, "kernels_new": kernels_new}  # fmt: skip
        env.write(guard_file(s, GUARD_JSON), json.dumps(kept))
        env.write(guard_file(s, GUARD_DRILL), "")
        why = "dpkg says packages are left half-installed" if not audit_clean(env) else boot_problem(env)
        if why is not None:
            env.say(f"tvgw updates: there was no drill, since the gateway does not restart now: {why}.")
            return 1
        env.write(marker, json.dumps({"t": env.now(), "drill": True}))
        done = [
            *([f"puts back the files of {_and(saved)}"] if saved else []),
            *(
                [f"removes {_and(kernels_new)}, so the kernel it starts next is {before}"]
                if kernels_new
                else []
            ),
        ]
        env.say("tvgw updates: a drill of the update guard. The gateway restarts now.")
        env.say(
            f"After this restart it waits {GUARD_STEP} seconds, takes the router as unreachable without"
            f" asking it, {_and(done)}, and restarts again."
            + (f" Left out, for want of room: {_and(left)}." if left else "")
        )
        env.say(
            "After the second restart it runs its checks and records the drill. Then sudo tvgw updates says"
            f" what was put back, and {TAKE_AGAIN} installs it again."
        )
        env.run(["sync"], timeout=SYNC_TIMEOUT)
        rc = env.reboot()
        if rc == 0:
            began = False
            return 0
        why = f"systemctl reboot stopped with status {rc}"
    except Exception as e:
        why = f"{type(e).__name__}: {e}"[:200]
    finally:
        if began:  # an interrupt too: no marker, set or flag outlives a drill that did not restart
            with contextlib.suppress(Exception):
                env.remove(marker)
            with contextlib.suppress(Exception):
                _drop_set(s, env)
    env.say(f"tvgw updates: the drill stopped and nothing restarts: {why}.")
    return 1


def settled_failures(
    check: Callable[[], dict], settling: frozenset[str], sleep: Callable[[float], None] = time.sleep
) -> list[str]:
    """The checks that FAIL, asked again every SETTLE_STEP seconds for up to SETTLE_WAIT while every one of
    them is a settling check (verify.SETTLING: lists still downloading, services still starting).
    (updates) The set is handed in, read before any package swap: imported here, after tvgw's package was
    replaced, it read the new verify.py into the old process (design decision 109)."""
    waited_for = 0.0
    while True:
        result = check()
        failing = [c["name"] for c in result.get("checks", []) if not c.get("ok")]
        if not failing and result.get("checks") is None:
            return ["verify"]  # it printed nothing to read
        if not failing or not set(failing) <= settling or waited_for >= SETTLE_WAIT:
            return failing
        sleep(SETTLE_STEP)
        waited_for += SETTLE_STEP


def _run(argv: list[str], timeout: float = 60, env: dict | None = None) -> tuple[int, str]:
    try:
        r = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env={**os.environ, **(env or {})},
        )
    except FileNotFoundError:
        return 127, ""
    except (OSError, subprocess.TimeoutExpired) as e:
        return 124, str(e)
    return r.returncode, r.stdout + r.stderr


def installed_kind(run: Callable[..., tuple[int, str]] = _run) -> tuple[str | None, str]:
    """("package", its dpkg version) when dpkg has tvgw installed; ("source", "") when a checkout's
    install.sh put it in /usr/local/bin (get.sh's test); else (None, "")."""
    rc, out = run(["dpkg-query", "-W", "-f", "${db:Status-Status}\t${Version}\n", "tvgw"])
    status, _, version = (out.splitlines() or [""])[0].partition("\t")
    if rc == 0 and status == "installed" and version:
        return "package", version.strip()
    if os.path.lexists(TVGW_BIN):
        return "source", ""
    return None, ""


def _quiet(s: Settings) -> bool:
    """quiet.decide with the TV port watched for 2 minutes too, so a store without samples still
    measures; a reading that cannot be opened is never quiet, as for `tvgw tv quiet`."""
    try:
        return quiet.decide(s, wait=120)
    except (OSError, ValueError):
        return False


def live_env(s: Settings, prof, conf: str) -> Env:
    """The real system. (updates) What it needs is imported here, before any package swap: after one, the
    old process reads no module from disk, and the new package is judged only through `tvgw verify
    --json`, a process of its own (design decision 109). guard is for _write, the restart's marker."""
    from tvgw import adguardcfg, aghinstall, guard, setup, verify  # noqa: F401 (guard: imported now)

    settling = verify.SETTLING

    def store(fn):
        conn = db.connect(s.db_path)
        try:
            out = fn(conn)
            conn.commit()
            return out
        finally:
            conn.close()

    def verify_json() -> dict:
        _, out = _run([TVGW_BIN, "--conf", conf, "verify", "--json"], timeout=600)
        try:
            return json.loads(out[out.index("{") :])
        except ValueError:
            return {}

    def upgrade(newbin: str) -> list[str]:
        d = adguardcfg.desired(prof, s)

        def failing() -> set[str]:
            return set(settled_failures(verify_json, settling))

        return adguardcfg.upgrade(
            s.adguard_yaml,
            newbin,
            ready=lambda: adguardcfg.dns_ready(name=d.probe_name),
            verify=failing,
            guard=adguardcfg.guard_for(s.adguard_yaml, d),
        )

    exe = os.path.join(os.path.dirname(s.adguard_yaml), "AdGuardHome")
    return Env(
        run=_run,
        http=open_url,
        quiet=lambda: _quiet(s),
        verify=lambda: settled_failures(verify_json, settling),
        exists=os.path.exists,
        read=lambda p: Path(p).read_text(encoding="utf-8", errors="replace"),
        write=_write,
        remove=_remove,
        store=store,
        spool=lambda fields: ledger.append_spool(ledger.spool_path(s), fields),
        reboot=lambda: _run(["systemctl", "reboot"])[0],
        lock=lambda: setup.install_lock(wait=0, say=print),  # never a wait: a held lock is a waited run
        adguard_version=lambda: adguardcfg.binary_version(exe),
        adguard_upgrade=upgrade,
        adguard_extract=lambda tar, stage, floor: aghinstall.extract(tar, stage, floor=floor),
        arch=aghinstall.arch,
        installed=installed_kind,
        dpkg_lock_free=lambda: lock_free(DPKG_LOCK),
        statvfs=os.statvfs,
        router=lambda: verify.router_answers(s),
        rejoin=lambda: verify.fresh_join(s),
        lstat=os.lstat,
        tar=_make_tar,
        rename=_rename_durably,
        mkdir=_private_dir,
    )


def _make_tar(path: str, members: list[str], append: bool = False) -> None:
    """(decision 120) An uncompressed tar of the files as they are, a symlink as a link, each by its path
    from /, so `tar -xpf <path> -C /` puts them back; with `append`, the files go on the end of the tar
    there. Written beside and renamed, so a failure leaves the tar as it was."""
    part = path + ".part"
    try:
        if append and os.path.exists(path):
            shutil.copyfile(path, part)
        with tarfile.open(part, "a" if append and os.path.exists(part) else "w") as out:
            for member in members:
                out.add(member, arcname=member.lstrip("/"), recursive=False)
        os.replace(part, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(part)
        raise


def _rename_durably(src: str, dst: str) -> None:
    """(decision 120) A rename the disk holds before anything that follows: the guard is disarmed even if
    the power goes while what came before is put back."""
    os.replace(src, dst)
    fd = os.open(os.path.dirname(dst), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _private_dir(path: str) -> None:
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)


# ---- what the owner reads: tvgw updates, the brief, verify ----------------------------------------------
WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
MONTHS = (
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
)  # fmt: skip
INSTALL_BY_HAND = "sudo apt update && sudo apt upgrade, while nobody is watching the TV"
TVGW_BY_HAND_PACKAGE = (
    "curl -fsSL https://github.com/{repo}/releases/latest/download/get.sh | sudo TVGW_NO_SETUP=1 sh"
)
TVGW_BY_HAND_SOURCE = "git pull in its checkout, then sudo ./install.sh in its deploy folder"


def day(t: float) -> str:
    d = datetime.fromtimestamp(t)
    return f"{WEEKDAYS[d.weekday()]} {d.day} {MONTHS[d.month - 1]}"


def when(t: float) -> str:
    return f"{day(t)} at {datetime.fromtimestamp(t):%H:%M}"


def _pin() -> str:
    from tvgw import aghinstall

    return aghinstall.PIN["version"]


@dataclass
class Report:
    """`tvgw updates`: what each line says, and the same as JSON."""

    lines: list[str]
    data: dict


def report(
    s: Settings,
    now: float,
    check: dict | None,
    system: dict | None,
    runs: list[dict],
    kind: str | None,
    installed: str,
    adguard: Version | None,
    reboot: int | None,
    put_back: dict | None = None,
) -> Report:
    """The three lines of `tvgw updates`, then the last night's run, a restart that waits and (decision 120)
    a put-back of the update guard while its record (`put_back`, guard.used.json) stands. Each line that
    needs the owner names the command."""
    auto = s.update_install
    lines = [
        _tvgw_line(s, check, kind, installed, auto),
        _adguard_line(adguard, auto),
        _system_line(system, now, auto),
    ]
    if runs:
        lines.append("Last run: " + run_sentence(runs[-1]))
    if reboot is not None:
        then = (
            "The gateway restarts in its next quiet night window."
            if auto != "off"
            else "Run: sudo systemctl reboot"
        )
        lines.append(f"Restart: an update needs the gateway restarted to finish. {then}")
    if put_back is not None:
        lines.append(put_back_line(put_back))
    data = {
        "tvgw": {"installed": installed, "kind": kind, "latest": (check or {}).get("latest"), "check": check},
        "adguard": {"running": dotted(adguard) if adguard else None, "tested": _pin()},
        "system": system,
        "install": auto,
        "check": s.update_check,
        "runs": runs[-5:],
        "reboot_needed": reboot is not None,
        "put_back": put_back,
    }
    return Report(lines, data)


def put_back_line(used: dict) -> str:
    """(decision 120) `tvgw updates`'s line while a put-back's record stands: what was put back and removed,
    when, and the command that takes the updates again; for a put-back that did not restart, that it
    stopped and why."""
    t = used.get("put_back_t")
    at = f"on {when(t)}, " if isinstance(t, (int, float)) else ""
    if used.get("restarted") is not True:
        why = used.get("why") if isinstance(used.get("why"), str) else "the record does not say why"
        who = (
            "a drill of the update guard tried"
            if used.get("drill") is True
            else "the gateway could not reach your router after the night's updates and tried"
        )
        stopped = f"to put back what came before, but stopped ({why})"
        return f"Put back: {at}{who} {stopped}. To take these updates again: {TAKE_AGAIN}"
    did = [
        *([f"put back the firmware of {_and(fw)}"] if (fw := _names(used.get("firmware"))) else []),
        *([f"removed {_and(rm)}"] if (rm := _names(used.get("removed"))) else []),
    ]
    done = _and(did) if did else "changed nothing"
    who = (
        "a drill of the update guard"
        if used.get("drill") is True
        else "the gateway could not reach your router after the night's updates, so it"
    )
    return f"Put back: {at}{who} {done}. To take these updates again: {TAKE_AGAIN}"


def _tvgw_line(s: Settings, check: dict | None, kind: str | None, installed: str, auto: str) -> str:
    head = f"tvgw: {installed} installed"
    latest = (check or {}).get("latest")
    have = parse_version(installed)
    newer = latest and have and (parse_version(latest) or ((0, 0, 0), True))[0] > have[0]
    if check and check.get("t"):
        head += f"; the latest release is {latest or 'not known yet'}, checked {when(check['t'])}"
        if not check.get("ok"):
            head += f" (that check failed: {check.get('why') or 'no answer'})"
    elif s.update_check == "off" and auto != "all":
        head += "; the gateway does not ask GitHub for newer releases (UPDATE_CHECK=off)"
    else:
        head += "; not checked yet"
    if not newer:
        return head + "."
    if kind == "source":
        return head + f". This gateway runs from a source checkout; to update it: {TVGW_BY_HAND_SOURCE}."
    if auto == "all" and kind == "package":
        return head + ". The gateway installs it in its next quiet night window."
    return head + ". To update: " + TVGW_BY_HAND_PACKAGE.format(repo=s.update_repo)


def _adguard_line(adguard: Version | None, auto: str) -> str:
    pin = parse_version(_pin())
    if adguard is None:
        return "AdGuard Home: not installed, or it does not say its version. Run: sudo tvgw adguard install"
    line = f"AdGuard Home: v{dotted(adguard)} running; this tvgw was tested with v{_pin()}"
    if pin and adguard < pin[0]:
        return line + ", so the running one is older. Run: sudo tvgw adguard upgrade --fetch"
    if auto != "off":
        return line + ". The gateway installs its newer patch releases in its quiet night window."
    return line + "."


def _system_line(system: dict | None, now: float, auto: str) -> str:
    if system is None:
        return "System: apt could not say whether updates are waiting."
    waiting, sec = system.get("waiting", 0), system.get("security", 0)
    if waiting:
        line = f"System: {waiting} update{'s' if waiting != 1 else ''} waiting"
        if sec:
            line += f", {sec} of them for security"
            if system.get("since"):  # (updates) the oldest still waiting: design decision 109
                line += f", the oldest since {day(system['since'])}"
    else:
        line = "System: no updates waiting"
    lists_t = system.get("lists_t")
    if lists_t is None:
        line += "; the gateway cannot tell when it last looked for them"
    elif now - lists_t > LISTS_STALE:
        line += f"; the gateway has not looked for system updates since {day(lists_t)}"
    else:
        line += f"; the package lists are from {when(lists_t)}"
    if waiting and auto != "off":
        return line + ". The gateway installs them in its next quiet night window."
    if waiting:
        return line + f". To install them: {INSTALL_BY_HAND}."
    return line + "."


def run_sentence(run: dict, head: str | None = None) -> str:
    """One run in plain words, for `tvgw updates` and the brief's Updates line: after `head`, by default
    the run's day and time, or as a sentence of its own when the head is empty."""
    t = run.get("t")
    if head is None:
        head = f"{when(t)}: " if isinstance(t, (int, float)) else ""
    g = run.get("guard") if isinstance(run.get("guard"), dict) else None
    if (
        run.get("trigger") == "reboot" and g is not None and not g.get("answered")
    ):  # (decision 120) a put-back
        return _sentence(head, _guard_sentence(run))
    if run.get("trigger") == "reboot":
        v = run.get("verify", "")
        held = "the gateway's checks held" if v == "held" else f"the gateway's checks found trouble ({v[8:]})"
        # (decision 120) the update guard's wait ended when the router answered
        joined = (
            "; the router answered only after a fresh join of the Wi-Fi"
            if (g or {}).get("rejoin") == "ok"
            else ""
        )
        return _sentence(head, f"after its restart for an update, {held}{joined}")
    if run.get("result") == WAITED:
        return _sentence(head, f"the gateway waited: {run.get('why') or 'the TV was in use'}")
    if run.get("result") == FAILED and run.get("why"):  # it stopped before, or outside, any step
        return _sentence(head, f"the run stopped: {run['why']}")
    parts = []
    sysd, agh, tv = run.get("system") or {}, run.get("adguard") or {}, run.get("tvgw") or {}
    if sysd.get("outcome") == INSTALLED:
        n, k = sysd.get("count", 0), sysd.get("security", 0)
        parts.append(f"{n} system update{'s' if n != 1 else ''}" + (f" ({k} for security)" if k else ""))
    if agh.get("outcome") == INSTALLED:
        parts.append(f"AdGuard Home {agh.get('after')}")
    if tv.get("outcome") == INSTALLED:
        parts.append(f"tvgw {tv.get('after')}")
    out = []
    if parts:
        out.append("the gateway installed " + _and(parts))
    for name, d in (("AdGuard Home", agh), ("tvgw", tv)):
        if d.get("outcome") == ROLLED_BACK:
            out.append(
                f"{name} {d.get('after')} failed the gateway's checks, so {d.get('before')} was put back"
            )
        elif d.get("outcome") == FAILED:
            out.append(f"installing {name} {d.get('after')} failed: {d.get('why')}")
    if sysd.get("outcome") == FAILED:
        out.append(f"the system's updates stopped: {sysd.get('why')}")
    v = run.get("verify")
    if v and v != "held":
        out.append(f"afterwards the gateway's checks found trouble ({v[8:]})")
    elif v == "held" and parts:
        out.append("its checks held afterwards")
    reboot = run.get("reboot")
    if reboot == "done":
        out.append("it restarted to finish them")
    elif reboot == "held":  # (updates) design decision 109
        out.append(f"a restart is still needed to finish them, held back because {run.get('reboot_why')}")
    elif reboot == "failed":
        out.append(f"the restart to finish them did not start ({run.get('reboot_why')})")
    elif reboot in ("needed", "waiting"):
        out.append("a restart is still needed to finish them")
    return _sentence(head, "; ".join(out) if out else "nothing needed installing")


def _sentence(head: str, text: str) -> str:
    return head + text + "." if head else text[0].upper() + text[1:] + "."


def _and(parts: list[str]) -> str:
    return parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]


def brief_section(conn: sqlite3.Connection, a: float, b: float) -> dict:
    """The brief's `updates`: the runs in [a, b), what the weekly check found and the system's reading,
    all from the store's meta (no request, no command)."""
    runs = [r for r in load_runs(conn) if isinstance(r.get("t"), (int, float)) and a <= r["t"] < b]
    check = load_check(conn) or {}
    system = load_system(conn) or {}
    every = load_runs(conn)
    return {
        "runs": runs,
        "running": __version__,
        "latest": check.get("latest"),
        "latest_seen_t": check.get("seen_t"),
        "security": system.get("security", 0),
        "security_since": system.get("since"),
        "previous": next(
            (r for r in reversed(every) if isinstance(r.get("t"), (int, float)) and r["t"] < a), None
        ),
    }


# (decision 120) the notes `tvgw status` says of the updates, as verify's recorded run writes them
NOTE_PUT_BACK, NOTE_DRILL, NOTE_PUT_BACK_FAILED = "update_put_back", "update_drill", "update_put_back_failed"
NOTE_HELD, NOTE_WAITING = "restart_held", "updates_waiting"


def notes(
    s: Settings, runs: list[dict], reading: dict | None, reboot_t: float | None, used: str, now: float
) -> dict[str, float]:
    """The updates' notes, each with the time it holds since: a put-back that restarted, or a drill's, while
    its record stands (`used`, guard.used.json's text, '' without one), and any other record as a put-back
    that did not finish; with installs on, a restart still needed (the
    flag's time `reboot_t`) that the last run to weigh one held back or could not start, since the first of
    those runs in a row; and security updates waiting longer than SECURITY_WARN, since the oldest was first
    seen. Read from the store and the files alone: no command."""
    out: dict[str, float] = {}
    if used.strip():
        try:
            got = json.loads(used)
        except ValueError:
            got = None
        got = got if isinstance(got, dict) else {}
        t = got.get("put_back_t")
        key = (
            (NOTE_DRILL if got.get("drill") is True else NOTE_PUT_BACK)
            if got.get("restarted") is True
            else NOTE_PUT_BACK_FAILED
        )
        out[key] = t if isinstance(t, (int, float)) else now
    if s.update_install != "off" and reboot_t is not None:
        weighed = [
            r
            for r in runs
            if r.get("reboot") in ("done", "held", "failed") and isinstance(r.get("t"), (int, float))
        ]
        held = list(itertools.takewhile(lambda r: r["reboot"] != "done", reversed(weighed)))
        if held:
            out[NOTE_HELD] = held[-1]["t"]
    since = (reading or {}).get("since")
    if (reading or {}).get("security") and isinstance(since, (int, float)) and now - since > SECURITY_WARN:
        out[NOTE_WAITING] = since
    return out


def weekly(first_t: float | None, a: float, b: float) -> bool:
    """Whether a day [a, b) is one of the weekly days counted from `first_t`'s day: that day, 7 days on,
    14 days on... Read-only, so a brief written twice says the same."""
    if not isinstance(first_t, (int, float)) or first_t >= b:
        return False
    first = datetime.fromtimestamp(first_t).date()
    days = (datetime.fromtimestamp(a).date() - first).days
    return days >= 0 and days % 7 == 0
