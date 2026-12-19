"""`tvgw verify`: does the gateway still hold?

Read-only checks of the firewall, routing, resolver and services, one line each; `--record` also
stores the verdict and a snapshot of every firewall counter in the store, so the daily brief can
say how many packets each rule actually stopped. A rule that matched nothing looks exactly like a
rule that works, and a quiet log is not evidence; counters are. Every command is a parameter, so
the logic is testable away from the gateway.
"""

from __future__ import annotations

import contextlib
import contextvars
import functools
import glob
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace

from tvgw import (
    attention,
    autoblock,
    backup,
    cast,
    config,
    db,
    dnsq,
    flowlog,
    guard,
    health,
    homewall,
    ingest,
    inpath,
    ledger,
    lgkeys,
    lgwebos,
    listpause,
    nametap,
    queries,
    scrub,
    uplink,
)
from tvgw import probe as tvprobe
from tvgw import updates as upd
from tvgw.config import Settings
from tvgw.profile import Profile

Runner = Callable[[list[str]], str]
Resolver = Callable[[str], list[str] | None]
APPLIED = "/run/tvgw/ruleset.applied"
# tvgw-apply's counter listings either side of its last reload, published together once it succeeded
RELOADS = ("/run/tvgw/counters.before-apply", "/run/tvgw/counters.after-apply")
SETTINGS_APPLIED = "/run/tvgw/settings.applied"  # the conf keys the last apply used, as it used them
CONF = "/etc/tvgw/tvgw.conf"
# the conf keys tvgw-apply reads; the rest of the conf (the TV's identity, retention, the analyst)
# takes effect without an apply
APPLY_KEYS = (
    "UPLINK",
    "WAN_IF",
    "WAN_GW",
    "BLOCK_QUIC",
    "STRICT_PORTS",
    "DNSGATE",
    *("TV_IF", "TV_NET", "GW_IP"),  # (packaging) the TV side, which tvgw-apply now reads from the conf
    "CAPTURE_MODE",  # (capture)
    *("TV_IP", "TV_MAC"),  # (guard) the forward chain pins the TV's address once its MAC is known
    "VPN_IF",  # (events)
    "ADTECH_PORT_WALL",  # (acr)
    "PROFILE",  # (profile) the port wall is LG's, so it follows the profile (design decision 62)
    "WAN_GW_MODE",  # (uplink) how tvgw-apply finds the router; absent is literal
    "DNSGATE_FILL",  # (inpath) whether the in-path filler's rules are loaded; absent is passive
    "NAME_BINDING",  # (namebound) whether the live name count's table is loaded; absent is off
    *("TV_PROBE", "TV_PROBE_IP"),  # (probe) the probe's rules stand only while it is on, for its address
    "CLOCK_PORT",  # (ports) the clock port's rule follows it; absent is profile (design decision 71)
    # (attention) the attention count's table stands only where the live reading runs (design decision 69)
    *("LIVE_READING", "ATTENTION_WALL"),
)
# (cast) a key tvgw-apply records only where it is not its default: a gateway that never opened the cast door
# records and compares as it did before the key existed, and one that did compares it as any other key
APPLY_OPEN = ("CAST",)
# what tvgw-apply records in settings.applied beside APPLY_KEYS: what it took or built from them, which no
# edit of the settings file changes and so applied_current never compares. (uplink) the router the routes
# use; (ports) what the profile's [firewall] ntp said and the clock port built (design decision 71). The
# restore copies the file back with the rules, so a record always describes the rules that are loaded.
# Every key the script writes there is one of the two (tests/unit/test_clock_port.py)
APPLY_RECORDS = ("WAN_GW_USED", "CLOCK_PORT_PROFILE", "CLOCK_PORT_USED")
# (profile) the one profile tvgw-apply builds LG's port wall for: any other gets none, whatever
# ADTECH_PORT_WALL says, and its settings.applied records the wall as off
WALL_PROFILE = "lg-webos"
# the rules whose absence is an outage, as the stateless listing prints them (GW_IP stands for the
# gateway address); tests/unit/test_deploy_lint.py checks each against tvgw-apply's text, so a
# reworded rule fails there before it fails here on the gateway
KEY_RULES = {
    "dnat ip to GW_IP:53": "TV DNS forced to AdGuard",
    "dport { 784, 853, 8853 }": "DoT/DoQ rejected",
    "@doh4": "DoH resolver set",
    "@lan4": "home LAN isolated",
    "masquerade": "NAT",
    "ct state invalid": "invalid dropped",
}
QUIC_RULE = {"udp dport 443": "QUIC rejected"}  # present only with BLOCK_QUIC=yes
IPV6_GUARD = "no IPv6 from the TV"  # the comment of netdev tvgw_l2's drop of every IPv6 frame on eth0
# tvgw.service is oneshot with RemainAfterExit, so `is-active` says active; install.sh enables the timers
SERVICES = (
    "AdGuardHome",
    "dnsmasq",
    "nginx",
    "tvgw",
    "tvgw-pcap",
    "tvgw-flowlog",
    "tvgw-analyze.timer",
    "tvgw-prune.timer",
    "tvgw-doh-update.timer",
    "tvgw-verify.timer",
    "tvgw-backup.timer",
    "tvgw-analyst.timer",
    "tvgw-analyst-weekly.timer",
    "tvgw-autoblock.timer",
    # (threats) always enabled; its service does nothing unless THREAT_LISTS=count
    "tvgw-threat-update.timer",
)
# (decision 92) the services those timers run. `services` asks whether a timer is active, and a timer stays
# active whatever its service's last run did. tvgw-verify is not here: it exits 1 whenever a check fails
JOBS = (
    "tvgw-autoblock",
    "tvgw-analyze",
    "tvgw-backup",
    "tvgw-prune",
    "tvgw-doh-update",
    "tvgw-update",
    "tvgw-analyst",
    "tvgw-analyst-weekly",
    "tvgw-threat-update",
)
JUDGE_JOB = "tvgw-autoblock"  # the hourly check that judges and reverts the machine's own blocks
# exits 1 for as long as it holds a refresh back (decision 68); `doh4_held` reports that and says what to do
DOH_JOB = "tvgw-doh-update"
JOBS_SHOW = ("systemctl", "show", "-p", "Id,LoadState,Result", "--", *map("{}.service".format, JOBS))
# (capture) the unit that captures in each CAPTURE_MODE; SERVICES names the full one, and a gateway in
# headers mode expects the other in its place (docs/how-it-works/capture.md)
CAPTURE_UNITS = {"full": "tvgw-pcap", "headers": "tvgw-pcap-headers"}
# the comment of the rule tvgw-apply loads into inet tvgw_capture with CAPTURE_MODE=headers
CAPTURE_RULE = "capture: the first packets of each TV connection"
MIN_DOH_ADDRESSES = 50  # the same floor tvgw-doh-update refuses below
APPLY_GRACE = (
    120  # seconds an input may be newer than the apply: the updater's write-then-apply, an edit in progress
)
DOH_MAX_AGE = 8 * 86400  # the daily updater has missed a week
# (listguard) tvgw-doh-update's record of a refresh it held back because it would drop more than DOH_DROP_MAX
# percent of the entries in force (design decision 68); it removes the file when it next takes a refresh
DOH_HELD = "doh4.held"
# (dohguard) tvgw-doh-update's count of the networks of the last refresh it judged that it left out because
# the TV fetches from them (design decision 95); absent when it left out none
DOH_SPARED = "doh4.spared"
# (lists) 0.107.79: 0.107.78 removed h2c (the authentication bypass 0.107.73 fixed) and tightened DoH
# upstream validation, and 0.107.79 fixed a DoQ resource exhaustion (GHSA-w6v6-f44j-3rj2)
ADGUARD_MIN = (0, 107, 79)
ADGUARD_FLOOR_WHY = "the release with the 2026 DoH and DoQ fixes"
# (lists) the sentinel name each HaGeZi list carries, by a piece of the list's URL: a list AdGuard has
# loaded answers its sentinel with 0.0.0.0, so "is the list in force" is one lookup
# (docs/how-it-works/adguard.md)
SENTINELS = (
    ("filter_48.txt", "h4g3z1-pro.web.app"),  # HaGeZi Pro through AdGuard's registry
    ("/adblock/pro.txt", "h4g3z1-pro.web.app"),
    ("filter_72.txt", "h4g3z1-native-lgwebos.web.app"),  # HaGeZi LG webOS through the registry
    ("native.lgwebos.txt", "h4g3z1-native-lgwebos.web.app"),
    ("/adblock/doh.txt", "h4g3z1-doh.web.app"),  # HaGeZi DoH/VPN bypass, from jsDelivr
)
# (packaging) AdGuard Home is a checked dependency, never bundled: what to do when it is missing or old
ADGUARD_INSTALL = (
    "install it with sudo tvgw adguard install, which fetches the release tvgw pins, checks its SHA-256 and"
    " sets it up without its first-run page"
)
# (events) the flow log and the gate (design decision 43); the VPN boundary (44)
EVENTS_KEY = "/proc/sys/net/netfilter/nf_conntrack_events"
CT_EVENTS_RULE = "ct event set destroy"  # tvgw-apply's ct_events chain, as the listing prints it
GATE_SIZE = 65536  # resolved4's size in tvgw-apply, when a listing does not say
GATE_FULL = 0.5  # the share of the set past which verify warns: a full set loses addresses
# PIA's command-line client; `timeout` bounds it, since a daemon that does not answer must not hold
# the 10-minute run. Absent tool or daemon: no output, and nothing is recorded
PIA_STATE = ["timeout", "5", "piactl", "get", "connectionstate"]
# the states `piactl get connectionstate` prints; any other first line (an error, a usage message, a
# banner) is not PIA's state and is not recorded, so it cannot reach the Coverage line or the red line
PIA_STATES = frozenset(
    {
        "Disconnected",
        "Connecting",
        "StillConnecting",
        "Connected",
        "Interrupted",
        "Reconnecting",
        "StillReconnecting",
        "DisconnectingToReconnect",
        "Disconnecting",
    }
)


def pia_state(out: str) -> str | None:
    """(events) PIA's connection state from piactl's output: its first line when that is one of
    PIA_STATES, else None."""
    lines = out.strip().splitlines()
    first = lines[0].strip() if lines else ""
    return first if first in PIA_STATES else None


# (lists) the service runs with --no-check-update, so the UI offers no update: a new binary goes in
# through tvgw's own path, which checks the live config with it first (docs/how-it-works/adguard.md)
ADGUARD_UPDATE = "download the new release and run: sudo tvgw adguard upgrade <its AdGuardHome binary>"

# a command's stdout, '' when it fails or is missing (every check treats '' as 'not there'); a file's text, ''
# when it cannot be read; its mtime, None: the one copy of each (guard's, scrub's, updates'), named here so
# main() looks them up when it runs and the tests can point them elsewhere
run_cmd = guard.run_cmd
read_file = scrub.read_file
file_mtime = upd.file_mtime

# (depth) the free space of a directory and the pause before the must-allow names are asked again: module
# attributes, so main() looks them up when it runs and the tests can point them elsewhere
free_space = os.statvfs
pause = time.sleep
list_files = glob.glob  # (updates) the package lists' Release files, for their age
# (quiet) seconds a recorded run waits before it looks once more at a failed check (design decision 111):
# longer than the probe's SPACING, so the second look's probe finds the kernel's allowance for refusals whole
RECHECK_PAUSE = 8.0


def apply_settings(conf_text: str) -> dict[str, str]:
    """The values tvgw-apply would take from this conf: its keys, empty or missing ones defaulted as
    the script defaults them (`${KEY:=value}`, kept equal to Settings by the deploy lint), and the port
    wall off for a profile it does not stand in front of, as the script turns it off."""
    conf, defaults = config.parse_conf(conf_text), Settings()
    used = {
        key: conf.get(key)
        or (str(getattr(defaults, config.CONF_KEYS[key])) if key in config.CONF_KEYS else "")
        for key in APPLY_KEYS
    }
    if used["PROFILE"] != WALL_PROFILE:  # (profile)
        used["ADTECH_PORT_WALL"] = "no"
    for key in APPLY_OPEN:  # (cast)
        default = str(getattr(defaults, config.CONF_KEYS[key]))
        if (conf.get(key) or default) != default:
            used[key] = conf[key]
    return used


# (scrub) what a check's detail is scrubbed with: check() sets this gateway's scrubber for its run, and a
# Check made outside a run gets the default TV subnet's (design decision 63)
_SCRUBBER: contextvars.ContextVar[Callable[[str], str]] = contextvars.ContextVar("verify_scrubber")
_DEFAULT_SCRUBBER = scrub.Scrubber(keep=scrub.SHIPPED)


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""
    # (guard) a finding that is not an outage: printed as WARN, and the run still passes. A sandbox
    # that did not take, or a counter that moved where it should not, is worth reading, never a
    # reason for an install to stop with the TV in use
    warn: bool = False
    # (scrub) the detail as the check wrote it, before scrubbing, for a reader on the gateway itself. It
    # is never printed, stored or serialized, and stays out of the repr, which pytest prints when an
    # assertion about a check fails
    raw: str = field(default="", repr=False, compare=False)

    def __post_init__(self) -> None:
        # (scrub) the detail is what `tvgw verify` prints, stores and hands to the install log, which
        # may be shared: no address outside TV_NET, no MAC, no host, TV or Wi-Fi name in it
        self.raw = self.raw or self.detail
        self.detail = _SCRUBBER.get(_DEFAULT_SCRUBBER)(self.detail)

    @property
    def held(self) -> bool:
        """(decision 92) A finding of FAIL level that is a warning only because its check is new: `held()`
        ended its detail with HELD, and nothing else does. The run passes with it, and `tvgw status`
        still says it needs a look. Read from the detail as the check wrote it: the scrubber replaces a
        word that is this gateway's host, TV or Wi-Fi name, and a gateway named like one of HELD's
        words would otherwise hold nothing."""
        return self.raw.endswith(HELD)

    def line(self) -> str:
        head = "FAIL" if not self.ok else "WARN" if self.warn else "OK  "
        return f"{head} {self.name}" + (f": {self.detail}" if self.detail else "")

    def as_dict(self) -> dict:
        """What `--json` prints: every field but `raw`, and (events) `warn` only where it is set, so a
        reader of the old shape sees no change."""
        return {k: v for k, v in self.__dict__.items() if k != "raw" and (k != "warn" or v)}


@dataclass
class Result:
    checks: list[Check] = field(default_factory=list)
    counters: list[tuple[str, int, int]] = field(default_factory=list)  # (rule comment, packets, bytes)
    reloads: list[tuple[float, list[tuple[str, int, int]]]] = field(default_factory=list)  # (t, counters)
    versions: dict[str, str] = field(default_factory=dict)  # component -> version, for the store
    # (events) the VPN boundary as this run saw it, for the brief: VPN_IF, the tunnel it resolved to
    # and PIA's own state (None without piactl)
    vpn: dict = field(default_factory=dict)
    t: float = 0.0
    # (probe) the verdict of the test client beside the TV's port, when this run made one, for the sample
    probe: tvprobe.Verdict | None = None
    # (listguard) the DoH list refresh tvgw-doh-update holds back, as its file says; None when none is held
    doh_hold: dict | None = None
    # (updates) a new reading of the system's waiting updates, for the store (`system_updates`)
    system: dict | None = None
    # (decision 114) the home router as this run found it, for what a recorded run keeps (keep_after)
    router: Router | None = None
    # (decision 120) the updates' notes for `tvgw status`, by key, with their times (updates.notes)
    update_notes: dict[str, float] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return all(c.ok for c in self.checks)

    @property
    def failures(self) -> list[str]:
        return [c.line() for c in self.checks if not c.ok]


def _json(text: str | dict):
    """What a command printed as JSON, None when it is not JSON. A listing `Listing` already read out of
    the whole ruleset's comes as the document itself and is given back as it is, so a reader of a listing
    takes either."""
    if isinstance(text, dict):
        return text
    try:
        return json.loads(text) if text.strip() else None
    except ValueError:
        return None


class Listing:
    """`nft -j list ruleset` as one run asked it, once, and each table's part of it.

    nft writes a table the same way whether it is asked for alone or with the rest (the table, its sets
    and chains, then its rules, each naming its family and table), so `table()` and `set()` give what
    `nft -j list table` and `nft -j list set` would have printed at that moment, as the document, without
    asking again. Only for a table the listing holds: one it does not show (not loaded, or a listing that
    could not be read) is asked for by itself, as before, and the answer is that command's own text.
    Nothing is concluded about a table from a listing that does not name it."""

    def __init__(self, text: str, run: Runner) -> None:
        self.doc = _json(text) or {}
        self._run = run
        self._held: set[tuple[str, str]] = set()
        self._parts: dict[tuple[str, str], list[dict]] = {}
        objs = self.doc.get("nftables") if isinstance(self.doc, dict) else None
        for obj in objs if isinstance(objs, list) else []:
            for kind, body in obj.items() if isinstance(obj, dict) else ():
                if not isinstance(body, dict):
                    continue
                family, table = body.get("family"), body.get("name" if kind == "table" else "table")
                if isinstance(family, str) and isinstance(table, str):
                    self._parts.setdefault((family, table), []).append(obj)
                    if kind == "table":
                        self._held.add((family, table))

    def table(self, family: str, name: str) -> dict | str:
        """`nft -j list table <family> <name>`: the table's part of the listing, else the command's text."""
        if (family, name) in self._held:
            return {"nftables": self._parts[family, name]}
        return self._run(["nft", "-j", "list", "table", family, name])

    def set(self, family: str, table: str, name: str) -> dict | str:
        """`nft -j list set <family> <table> <name>`, likewise: no set of that name in a table the listing
        holds is a document without one, as the command prints nothing for it."""
        if (family, table) in self._held:
            sets = (obj for obj in self._parts[family, table] if isinstance(obj.get("set"), dict))
            return {"nftables": [obj for obj in sets if obj["set"].get("name") == name]}
        return self._run(["nft", "-j", "list", "set", family, table, name])


def counters_from_table(text: str | dict) -> list[tuple[str, int, int]]:
    """(comment, packets, bytes) for every commented rule with a counter in an `nft -j list table`
    listing, in first-seen order. A comment is one series: rules sharing it are summed (the UDP and
    TCP DNS redirects in tvgw-apply share "TV DNS aimed elsewhere -> AdGuard")."""
    data = _json(text)
    series: dict[str, list[int]] = {}
    for obj in (data or {}).get("nftables", []):
        rule = obj.get("rule")
        if not rule or not rule.get("comment"):
            continue
        for expr in rule.get("expr", []):
            c = expr.get("counter") if isinstance(expr, dict) else None
            if isinstance(c, dict):
                acc = series.setdefault(rule["comment"], [0, 0])
                acc[0] += int(c.get("packets", 0))
                acc[1] += int(c.get("bytes", 0))
                break
    return [(comment, packets, nbytes) for comment, (packets, nbytes) in series.items()]


# (ntp) the table tvgw-apply counts the TV's NTP in, by server, and its set (design decision 17's note)
NTP_TABLE = ("inet", "tvgw_ntp")
NTP_SET = "ntp4"


def ntp_counters(text: str, stored: int | None = None) -> list[tuple[str, int, int]]:
    """(ntp) What `tvgw verify --record` keeps of the NTP count's set, from an `nft -j list table inet
    tvgw_ntp` listing. First `queries.NTP_SET_ROW`: (it, how many addresses the set holds, its size), the
    mark that the set was listed at this snapshot. Then the `stored` (`queries.NTP_STORED`) addresses
    requested most recently (the latest expiry first, then the most requests), each as
    (`queries.NTP_SERIES` + the address, its requests, its seconds to expiry), from the element's own
    counter and expiry; -1 when nft gave no expiry. nft lists an element that carries statements as
    `{"elem": {"val": ..., "expires": ..., "counter": {...}}}`; one without a counter is held but not
    stored. A value that is not an IPv4 address is skipped, so nothing but an address reaches a row's
    name. No set in the listing: no rows."""
    stored = queries.NTP_STORED if stored is None else stored
    out: list[tuple[str, int, int]] = []
    for obj in (_json(text) or {}).get("nftables", []):
        s = obj.get("set") if isinstance(obj, dict) else None
        if not isinstance(s, dict) or s.get("name") != NTP_SET:
            continue
        elems = s.get("elem") or []
        found: dict[ipaddress.IPv4Address, tuple[int, int]] = {}
        for item in elems:
            e = item.get("elem") if isinstance(item, dict) else None
            c = e.get("counter") if isinstance(e, dict) else None
            if not isinstance(c, dict) or not isinstance(e.get("val"), str):
                continue
            try:
                expires = int(e["expires"]) if "expires" in e else -1
                found[ipaddress.IPv4Address(e["val"])] = (int(c.get("packets", 0)), expires)
            except (TypeError, ValueError):
                continue
        try:
            size = int(s.get("size") or 0)
        except (TypeError, ValueError):
            size = 0
        out.append((queries.NTP_SET_ROW, len(elems), size))
        # the most recently requested: `update` gives each request a whole timeout again, so the latest
        # expiry is the latest request. By lifetime count, a pool's old addresses, kept 10 days, would
        # crowd out the ones the TV uses today
        top = sorted(found, key=lambda a: (-found[a][1], -found[a][0], int(a)))[:stored]
        out += [(f"{queries.NTP_SERIES}{addr}", *found[addr]) for addr in top]
        break
    return out


def _addresses(elem) -> int:
    """How many addresses one element of an interval set covers: nft merges neighbours into prefixes
    and ranges, so counting elements would undercount what the set covers."""
    if not isinstance(elem, dict):
        return 1
    try:
        if "prefix" in elem:
            return 2 ** (32 - int(elem["prefix"]["len"]))
        if "range" in elem:
            lo, hi = (int(ipaddress.ip_address(x)) for x in elem["range"])
            return hi - lo + 1
    except (TypeError, KeyError, ValueError):
        pass
    return 1


def reading_paths(text: str) -> tuple[str, dict[str, str]]:
    """The TV's network paths from the hourly reading file (`read <time>`, then `key = value` lines, as
    tvgw-analyze writes it): (the time, {key: value} for lgwebos.PATH_KEYS). No file: ('', {})."""
    lines = text.splitlines()
    if not lines or not lines[0].startswith("read "):
        return "", {}
    found = {}
    for ln in lines[1:]:
        k, eq, v = ln.partition(" = ")
        if eq and k in lgwebos.PATH_KEYS:
            found[k] = v.strip()
    return lines[0][5:].strip(), found


def check(
    s: Settings,
    profile: Profile,
    run: Runner = run_cmd,
    read: Callable[[str], str] = read_file,
    resolve: Resolver | None = None,
    mtime: Callable[[str], float | None] = file_mtime,
    sockets: Callable[[int], list[flowlog.NetlinkSocket]] = flowlog.event_sockets,
    statvfs: Callable[[str], os.statvfs_result] | None = None,
    meta: Callable[[], dict[str, str] | None] | None = None,
    sleep: Callable[[float], None] | None = None,
    pairing: Callable[[], lgkeys.Pairing | None] | None = None,
    probe: Callable[[], tvprobe.Verdict] | None = None,
    health_view: Callable[[], health.Summary | None] | None = None,
    quic_view: Callable[[], dict | None] | None = None,
    samples: Callable[[], list[ledger.Sample] | None] | None = None,
) -> Result:
    """Every check, each detail scrubbed with this gateway's own scrubber, built through the same
    `run` and `read` the checks use (design decision 63). `statvfs`, `meta` and `sleep` are the depth
    checks' seams: the free space of the state directory, what the store records (store_meta) and the
    pause before the must-allow names are asked again. Left out, they are free_space, store_meta and
    pause, looked up when the run starts. (W12) `pairing` is the key store's row for the TV (lgkeys.record),
    read when the run starts; left out, the row of the LG key file in the state directory. (probe) `probe`
    runs the test from the TV's position (probe.run); left out, the run has no `tv_probe` check: the test
    sends packets, so only the caller that means to (`tvgw verify --record`, with TV_PROBE=on) passes it.
    (reliability) `health_view` is the last 24 hours of the gateway's health samples (store_health) and
    `quic_view` the QUIC fallback watch over the last week (store_quic); left out, each is read from the
    store when the run starts.
    (uplink quality) `samples` gives the store's gateway samples of the last hour and the one before them
    (recent_samples); left out, they are read from the store when the run starts."""
    token = _SCRUBBER.set(scrub.scrub_for(s, run=run, read=read))
    try:
        return _check(
            s, profile, run, read, resolve, mtime, sockets, statvfs, meta, sleep, pairing, probe, health_view,
            quic_view, samples,
        )  # fmt: skip
    finally:
        _SCRUBBER.reset(token)


def _pairing_record(s: Settings) -> lgkeys.Pairing | None:
    """(W12) The LG key store's row for the TV, None for any other profile or no row."""
    if s.profile != "lg-webos":
        return None
    try:
        return lgkeys.record(os.path.join(s.state_dir, "lgtv-keys.sqlite"), s.tv_ip)
    except Exception:  # a locked or unreadable key file: no record, never a failed run
        return None


@dataclass
class _Run:
    """One run of check(): its seams in check()'s order (one left out is filled in as check() says, when the
    run starts), the Result, and what a step reads that a later step uses."""

    s: Settings
    profile: Profile
    run: Runner
    read: Callable[[str], str]
    resolve: Resolver
    mtime: Callable[[str], float | None]
    sockets: Callable[[int], list[flowlog.NetlinkSocket]]
    statvfs: Callable[[str], os.statvfs_result]
    meta: Callable[[], dict[str, str] | None]
    sleep: Callable[[float], None]
    pairing: Callable[[], lgkeys.Pairing | None]
    probe: Callable[[], tvprobe.Verdict] | None
    health_view: Callable[[], health.Summary | None] | None
    quic_view: Callable[[], dict | None] | None
    samples: Callable[[], list[ledger.Sample] | None] | None
    r: Result = field(init=False)
    out_if: str = field(init=False)  # (events) the tunnel VPN_IF names or finds
    ruleset: str = ""  # 1: inet tvgw, as the stateless listing prints it
    whole: Listing = field(init=False)  # 2: the one listing of the ruleset
    l2: dict | str = ""  # 2: netdev tvgw_l2, out of it or asked alone, for its counters (8)
    record: dict[str, str] | None = None  # 7b2: what the store records, read once
    fill_series: list[tuple[str, int, int]] = field(default_factory=list)  # 7c2: the in-path filler's counts
    names_series: list[tuple[str, int, int]] = field(default_factory=list)  # 7c3: the live name count's
    guard_json: dict | str = ""  # 7e: inet tvgw_guard, as l2
    drops: int | None = None  # 7f: the events the flow log's socket dropped

    def __post_init__(self) -> None:
        s = self.s
        self.resolve = self.resolve or (lambda name: dnsq.a_records(name, s.gw_ip))
        self.statvfs = self.statvfs or free_space
        self.meta = self.meta or (lambda: store_meta(s.db_path, backup_dir=backup.directory(s.state_dir)))
        self.sleep = self.sleep or pause
        self.pairing = self.pairing or (lambda: _pairing_record(s))
        self.r = Result(t=time.time())
        self.out_if = config.uplink_interface(s, self.exists)

    def exists(self, dev: str) -> bool:  # an interface is there when its IPv4 switches are
        return self.read(f"/proc/sys/net/ipv4/conf/{dev}/forwarding") != ""


def _check(*seams) -> Result:
    """check()'s run on the seams it passes (_Run): each step yields its checks and asks the machine at its
    own moment, so the steps' order is the order of the checks and of what the run asks; then the counters."""
    c = _Run(*seams)
    for step in (_ruleset, _switches, _routes, _doh, _resolver, _tv_paths, _adguard, _gate, _guard, _depth):
        c.r.checks += step(c)
    _counters(c)
    return c.r


def _ruleset(c: _Run) -> Iterator[Check]:
    """1. The ruleset is loaded, holds the key rules, and is still what tvgw-apply last wrote from inputs
    nobody has changed since (stateless listing: counters excluded)."""
    s, read, mtime = c.s, c.read, c.mtime
    c.ruleset = ruleset = c.run(["nft", "-s", "list", "table", "inet", "tvgw"])
    if not ruleset.strip():
        yield Check("ruleset", False, "table inet tvgw is not loaded")
    else:
        needles = {**KEY_RULES, **(QUIC_RULE if s.block_quic == "yes" else {})}
        missing = [why for needle, why in needles.items() if needle.replace("GW_IP", s.gw_ip) not in ruleset]
        yield Check("ruleset", not missing, "missing: " + ", ".join(missing) if missing else "")
        applied = read(APPLIED).strip()
        if not applied:  # the table is loaded, so an apply ran; its listing should be here
            yield Check("ruleset_unchanged", False, f"no baseline: {APPLIED} missing (run tvgw-apply)")
        else:
            # (cast) neither with the devices casting now, which the apply's own record leaves out
            same = cast.without_peers(applied).strip() == cast.without_peers(ruleset).strip()
            yield Check("ruleset_unchanged", same, "" if same else "differs from the last apply")
            # an input edited after the last successful apply is invisible to ruleset_unchanged: the
            # live rules still equal the baseline, and neither is what the files now say (a list nft
            # rejected and left the old set loaded, a conf nobody re-applied)
            applied_at = mtime(APPLIED)
            used = read(SETTINGS_APPLIED)
            stale = [
                os.path.basename(path)
                for path in (CONF, s.block4, os.path.join(s.state_dir, "doh4.txt"))
                if applied_at is not None
                and (changed := mtime(path)) is not None
                and changed > applied_at
                and c.r.t - changed > APPLY_GRACE
                # a conf edit counts only when a key tvgw-apply reads now differs from what it used;
                # without that record (an apply from before it was kept) any edit counts
                and not (path == CONF and used.strip() and apply_settings(read(CONF)) == apply_settings(used))
            ]
            detail = "changed after the last apply: " + ", ".join(stale) if stale else ""
            yield Check("applied_current", not stale, detail)
    # (revert) an apply the gateway undid, or put back after it did not finish: the restore copies the files
    # the two checks above compare back, so they read clean while the rules from before run; this says so
    held_back = apply_held_check(s, read)
    if held_back is not None:
        yield held_back


def _switches(c: _Run) -> Iterator[Check]:
    """2. Kernel switches, and the wire-level IPv6 drop: tvgw-apply only warns when it does not load (it
    cannot while eth0 is down), and nothing else notices it gone. disable_ipv6 still holds, so the drop is
    the second wall, and the source of the brief's IPv6 line."""
    read, tv_if = c.read, c.s.tv_if
    fwd = read("/proc/sys/net/ipv4/ip_forward").strip()
    offs = [d for d in (tv_if, c.out_if) if read(f"/proc/sys/net/ipv4/conf/{d}/forwarding").strip() != "1"]
    detail = f"ip_forward={fwd or '?'} " if fwd != "1" else ""
    detail += f"{','.join(offs)} not forwarding" if offs else ""
    yield Check("forwarding", fwd == "1" and not offs, detail.strip() + (" (TV offline)" if detail else ""))
    v6 = read(f"/proc/sys/net/ipv6/conf/{tv_if}/disable_ipv6").strip()
    # a kernel started without IPv6 (ipv6.disable=1) has no such switch on any interface, `all` included:
    # nothing of the newer kind can cross the port, which is all this check asks
    if v6 == "1":
        yield Check("ipv6_off", True)
    elif not v6 and not read("/proc/sys/net/ipv6/conf/all/disable_ipv6").strip():
        yield Check("ipv6_off", True, "this kernel has no IPv6")
    else:
        yield Check("ipv6_off", False, f"disable_ipv6={v6 or '?'} on {tv_if}")
    # (one listing) the whole ruleset as JSON, asked once, here: the wire-level table, the VPN's chain (4),
    # the DoH set (5), the gate's sets (7c), the guard's counters (7e) and the other firewalls' policies
    # (7h) are read out of it. The counters of step 8 are not: they are listed where they always were, at
    # the end of the run, after everything the run itself sends
    c.whole = Listing(c.run(["nft", "-j", "list", "ruleset"]), c.run)
    c.l2 = c.whole.table("netdev", "tvgw_l2")
    guard = any(
        rule.get("comment") == IPV6_GUARD
        and any(isinstance(e, dict) and "drop" in e for e in rule.get("expr", []))
        for obj in (_json(c.l2) or {}).get("nftables", [])
        if isinstance(obj, dict) and isinstance(rule := obj.get("rule"), dict)
    )
    yield Check("ipv6_guard", guard, "" if guard else f"netdev tvgw_l2 is not dropping IPv6 on {tv_if}")


def _routes(c: _Run) -> Iterator[Check]:
    """3. The TV's packets leave by the chosen uplink, through our policy table, and the gateway's own
    answers to the TV come back by the TV port. 4. PIA's own DNS redirect for forwarded packets must never
    see a TV packet."""
    s, run = c.s, c.run
    route = _json(run(["ip", "-j", "route", "get", "1.1.1.1", "from", s.tv_ip, "iif", s.tv_if])) or []
    dev = route[0].get("dev") if route and isinstance(route[0], dict) else None
    yield Check("tv_route", dev == c.out_if, f"via {dev or 'nothing'}, expected {c.out_if}")
    yield gw_reply_route_check(s, run)
    if s.uplink == "direct":
        rules = _json(run(["ip", "-j", "rule"])) or []
        has60 = any(
            isinstance(x, dict) and x.get("priority") == 60 and str(x.get("table")) == "100" for x in rules
        )
        yield Check("policy_rule", has60, "" if has60 else "ip rule priority 60 -> table 100 missing")
    hits, seen = 0, False
    for obj in c.whole.doc.get("nftables", []):
        rule = obj.get("rule")
        if rule and "fwdsplitdns" in str(rule.get("chain", "")).lower():
            seen = True
            for expr in rule.get("expr", []):
                counter = expr.get("counter") if isinstance(expr, dict) else None
                if isinstance(counter, dict):
                    hits += int(counter.get("packets", 0))
    absent = "" if seen else "no VPN DNAT chain present"
    yield Check(
        "vpn_dnat_idle", hits == 0, f"{hits} TV DNS packets reached the VPN's DNAT" if hits else absent
    )


def _doh(c: _Run) -> Iterator[Check]:
    """5. The DoH block set is populated, and its list is fresh: a list the daily updater stopped refreshing
    passes doh4_loaded for ever."""
    s, r, read = c.s, c.r, c.read
    doh = _json(c.whole.set("inet", "tvgw", "doh4")) or {}
    n = 0
    for obj in doh.get("nftables", []):
        if "set" in obj:
            n = sum(_addresses(e) for e in obj["set"].get("elem", []) or [])
    spared = doh_spared(os.path.join(s.state_dir, DOH_SPARED), read)  # (dohguard)
    yield Check("doh4_loaded", n >= MIN_DOH_ADDRESSES, f"{n} addresses{spared}")
    written = c.mtime(os.path.join(s.state_dir, "doh4.txt"))
    doh_held, r.doh_hold = doh_hold_check(os.path.join(s.state_dir, DOH_HELD), read)
    # (listguard) while refreshes are held back the list in force still changes (each held refresh adds its
    # new entries), so its age is that of the last refresh taken, which the hold's record keeps
    accepted = _number((r.doh_hold or {}).get("accepted"))
    written = accepted if accepted is not None else written
    age = r.t - written if written is not None else None
    detail = f"{age / 86400:.1f} days old" if age is not None else "doh4.txt missing"
    if r.doh_hold:
        detail += f" (the last refresh taken); refreshes held back since {_when(r.doh_hold.get('since'))}"
    yield Check("doh4_fresh", age is not None and age < DOH_MAX_AGE, detail)
    yield doh_held


def _resolver(c: _Run) -> Iterator[Check]:
    """6. The resolver answers, rewrites the URL-filter names to us, and allows what must be allowed. 7. The
    services (the DNS-gate feeder only while the gate is on; the capture unit CAPTURE_MODE picks)."""
    s, profile = c.s, c.profile
    hosts = profile.url_filter.hosts if profile.url_filter else ()
    bad = [f"{host}->{got}" for host in hosts if (got := c.resolve(host)) != [s.gw_ip]]
    yield Check("resolver_rewrite", not bad, ", ".join(bad))
    yield must_allow_check(profile, c.resolve, c.sleep)
    services = tuple(CAPTURE_UNITS[s.capture_mode] if u == CAPTURE_UNITS["full"] else u for u in SERVICES)
    services = (*services, "tvgw-dnsgate") if s.dnsgate != "off" else services
    states = c.run(["systemctl", "is-active", *services]).split()
    down = [u for u, st in zip(services, states, strict=False) if st != "active"]
    if len(states) < len(services):
        down += list(services[len(states) :])
    yield Check("services", not down, "down: " + ", ".join(down) if down else "")


def _tv_paths(c: _Run) -> Iterator[Check]:
    """6b. The TV's own account of its network paths, from the last hourly reading: Wi-Fi, Wi-Fi Direct or
    tethering in any state but off is traffic that leaves around the gateway (decision 40). No reading, or
    one from a TV that does not answer the question, is not a FAIL: verify says what it knows, and the
    brief's red line takes over once a reading exists. (W12) A TV that refused the gateway's key is read no
    more: the last reading is stale, so the check is WARN, not checked, with the way back (tvgw tv pair),
    never a FAIL that stands forever."""
    stamp, paths = reading_paths(c.read(c.s.tvcheck_txt))
    second = [
        f"{label} {paths[key]}"
        for key, label in lgwebos.SECOND_PATHS.items()
        if lgwebos.is_second_path(key, paths.get(key))
    ]
    rec = c.pairing()
    if rec is not None and rec.refused:
        when = time.strftime("%Y-%m-%d", time.localtime(rec.refused_at))
        detail = (
            f"not checked: the TV refuses the gateway's key since {when}; pair again with sudo tvgw tv pair"
        )
        yield Check("tv_paths", True, detail, warn=True)
        return
    if second:
        # no time of the reading here: a failure's detail is kept in the verify history, which
        # `tvgw forget` keeps, and the TV is read only while it is on
        detail = "second path: " + ", ".join(second)
    elif paths:
        detail = (
            f"wired {paths.get('network.wired.state', '?')}, Wi-Fi {paths.get('network.wifi.state', '?')},"
            f" Wi-Fi Direct {paths.get('network.wifiDirect.state', '?')} (read {stamp})"
        )
    else:
        detail = f"the reading at {stamp} has no network paths" if stamp else "no TV reading yet"
    yield Check("tv_paths", not second, detail)


def _adguard(c: _Run) -> Iterator[Check]:
    """7b. The resolver's version: AdGuard's security fixes of 2026 start at ADGUARD_MIN, and a resolver
    below it is one with a known hole on the TV segment. 7b2. (lists) The blocklists are in force, each
    list's sentinel answering 0.0.0.0 (pause: a WARN while a pause holds the list off); 7b3. (lists) the
    binary changes only through `tvgw adguard upgrade`: the service runs with --no-check-update."""
    exe = os.path.join(os.path.dirname(c.s.adguard_yaml), "AdGuardHome")
    m = re.search(r"\bv?(\d+)\.(\d+)\.(\d+)\b", c.run([exe, "--version"]))
    if not m and c.mtime(exe) is None:  # (packaging) not there at all: say how to get it
        detail = f"AdGuard Home is not installed ({exe} missing); {ADGUARD_INSTALL}"
        yield Check("adguard_version", False, detail)
    elif not m:
        yield Check("adguard_version", False, f"could not read it from {exe} --version")
    else:
        ver = tuple(int(x) for x in m.groups())
        c.r.versions["adguard"] = found = "v" + ".".join(m.groups())
        floor = "v" + ".".join(map(str, ADGUARD_MIN))
        below = f"{found} is below {floor}, {ADGUARD_FLOOR_WHY}; {ADGUARD_UPDATE.format(exe=exe)}"
        yield Check("adguard_version", ver >= ADGUARD_MIN, found if ver >= ADGUARD_MIN else below)
    c.record = c.meta()
    yield sentinel_check(c.profile, c.resolve, pause_of(c.record), c.r.t)
    yield no_update_check(c.run, c.read)


def _gate(c: _Run) -> Iterator[Check]:
    """7c. The DNS gate (count-only): its table carries the set and the counting rule. An empty set with the
    TV on would mean the feeder sees nothing, which verify cannot tell from a TV that is off, so the address
    count is the detail and the structure is the check. Then, each OK when not in use and a WARN at most:
    7c2. (inpath) the gate's in-path filler (design decision 64); 7c3. (namebound) the live name count
    (design decision 70) and (attention) the attention count (design decision 69). 7d. The capture: exactly
    one of the two units, and in headers mode the rule that feeds it."""
    s, run, read, now = c.s, c.run, c.read, c.r.t
    if s.dnsgate != "off":
        gate = run(["nft", "list", "table", "inet", "tvgw_gate"])
        needles = (("set resolved4", "set"), ("TV to an address DNS never returned", "counting rule"))
        missing = [what for needle, what in needles if needle not in gate]
        n, size = set_fill(c.whole.set("inet", "tvgw_gate", "resolved4"))
        detail = "missing: " + ", ".join(missing) if missing else f"{n} addresses in the set"
        # (events) a set near its size loses addresses: deep dive 06 F2 reports a 2026 stable fix for
        # elements removed without a grace period when the set is full, unverified for the Pi's 6.18.y.
        # With the refresh a day's distinct answers stay in it, so more than half is a TV or a feeder
        # doing something new
        full = not missing and n > size * GATE_FULL
        if full:
            detail = f"{n} of {size} addresses in the set, over {GATE_FULL:.0%}: what is the TV resolving?"
        yield Check("dnsgate", not missing, detail, warn=full)
    fill, c.fill_series = inpath_check(s, run, read, now, gate if s.dnsgate != "off" else None, c.whole)
    yield fill
    names, c.names_series = names_check(s, run, read, now)
    yield names
    yield attention_check(s, run, read, now)
    yield capture_check(s, run)


def _guard(c: _Run) -> Iterator[Check]:
    """7e. (guard) The guard table, its quiet, the co-tenants' filters and dnsmasq's capabilities; 7e2. (web)
    the page on the home network; 7f. (events) the flow log hears the TV, and its socket's drops (for the
    store); 7f1. (bounds) lookups from another address on the TV's side, as the hourly ingest counted them;
    7g. (events) the VPN boundary, for the brief: the tunnel and PIA's own state, never a check."""
    s, run, read = c.s, c.run, c.read
    c.guard_json = c.whole.table("inet", "tvgw_guard")
    yield guard_present_check(run, read)
    yield guard_quiet_check(bool(c.ruleset.strip()), c.guard_json, read(RELOADS[1]))
    yield cotenants_check(s, run, c.mtime)
    yield listeners_check(s, run, read)  # (decision 129)
    yield home_wall_check(s, run, read)  # (decision 140)
    yield dnsmasq_caps_check(run, read)
    yield web_check(s, run, read, c.r.t)
    if s.cast == "airplay":  # (cast) only where the door is open: a gateway without it reports as before
        yield cast_check(run, c.r.t)
    events, c.drops = flowlog_check(run, read, c.ruleset, c.sockets)
    yield events
    yield Check("tv_side_others", *held("tv_side_others", *tv_side_level(c.record, c.r.t)))
    device = config.vpn_interface(s, c.exists)
    c.r.vpn = {"vpn_if": s.vpn_if, "device": device, "pia": pia_state(run(PIA_STATE))}


def _depth(c: _Run) -> Iterator[Check]:
    """7g2. (reliability) A store a newer tvgw wrote: every writer refuses it, so the record has stopped;
    (decision 92) the last run of each job a timer runs. 7h. (depth) The gateway's blind spots (design 7.2),
    each a WARN at most until a later change promotes it (FAIL_AFTER, PROMOTED): its disk, clock, record and
    uplink, the home router (decision 114: one ping), wan_gateway only in direct mode as policy_rule, other
    firewalls and devices on the TV's port; 7h1b. (updates) what waits to be installed (design decision 77),
    and its notes (decision 120); 7h2 to 7h4. (reliability) the gateway's hardware (design decision 73), the
    QUIC fallback (research pass 5, B6), legacy iptables. 7i. (probe) The TV's path, by the test client beside
    the TV's port (design decision 65)."""
    s, r, run, read, recorded = c.s, c.r, c.run, c.read, c.record
    yield store_version_check(recorded)
    yield jobs_check(run, recorded, doh_held=bool(r.doh_hold))
    r.router = router_look(s, run, read, r.t)
    since = installed_at(recorded, c.mtime(CONF), r.t, s.db_days)
    yield Check("disk", *held("disk", *disk_level(s.state_dir, c.statvfs)))
    yield Check("clock_synced", *held("clock_synced", *clock_level(run)))
    yield Check("store_backup", *held("store_backup", *backup_level(recorded, r.t, since)))
    yield Check("ingest_fresh", *held("ingest_fresh", *ingest_level(recorded, r.t, _uptime(read), since)))
    yield Check("uplink_ipv4", *held("uplink_ipv4", *uplink_level(run, s.wan_if, c.exists)))
    yield Check("uplink_router", *held("uplink_router", r.router.level, r.router.detail))
    if s.uplink == "direct":
        yield Check("wan_gateway", *held("wan_gateway", *wan_gateway_level(s, run, read)))
    yield Check("forward_policy", *held("forward_policy", *forward_policy_level(c.whole.doc, s.tv_if)))
    yield Check("input_policy", *held("input_policy", *input_policy_level(c.whole.doc, s.tv_if)))
    yield Check("tv_port_neighbours", *held("tv_port_neighbours", *neighbours_level(run, s.tv_if, s.tv_mac)))
    recent = (c.samples or (lambda: recent_samples(s.db_path, r.t)))()
    yield Check("uplink_quality", *held("uplink_quality", *uplink_quality_level(s, recent, r.t)))
    up, r.system = updates_check(s, run, c.mtime, recorded, r.t, read)
    r.update_notes = update_notes(s, recorded, r.system, c.mtime, read, r.t)
    yield up
    view = c.health_view or (lambda: store_health(s.db_path, r.t))
    yield Check("gateway_health", *held("gateway_health", *health_level(s, view())))
    quic = c.quic_view or (lambda: store_quic(s.db_path, r.t) if s.block_quic == "yes" else None)
    yield Check("quic_fallback", *held("quic_fallback", *quic_level(s, quic())))
    yield Check("iptables_legacy", *held("iptables_legacy", *iptables_legacy_level(run, read)))
    if c.probe is not None:
        r.probe = c.probe()
        yield probe_check(r.probe)


def _counters(c: _Run) -> None:
    """8. Counters, for the record: the inet table, the wire-level IPv6 drop and the DNS gate; and
    tvgw-apply's listings either side of its last reload, so record() can store the reset itself. The pair
    counts only whole: one file, or an after older than its before (caught between the two renames), would
    read as a reset that never happened."""
    s, r, run = c.s, c.r, c.run
    tables = [("inet", "tvgw"), ("netdev", "tvgw_l2"), ("inet", "tvgw_gate")]
    if s.capture_mode == "headers":  # (capture) the table exists only then
        tables.append(("inet", "tvgw_capture"))
    if nametap.wanted(s):  # (namebound) the copies its three rules made, and only then
        tables.append(NAMES_TABLE)
    if attention.wanted(s):  # (attention) the table exists only where the live reading runs
        tables.append(("inet", attention.TABLE))
    tables.append(("inet", "tvgw_guard"))  # (guard)
    known = {("netdev", "tvgw_l2"): c.l2, ("inet", "tvgw_guard"): c.guard_json}
    for table in tables:
        listing = known[table] if table in known else run(["nft", "-j", "list", "table", *table])
        r.counters += counters_from_table(listing)
    if c.drops is not None:  # (events) a series of its own, read as the counters are (flowlog.DROPS_RULE)
        r.counters.append((flowlog.DROPS_RULE, c.drops, 0))
    # 8b. (ntp) the clock servers' count, from one listing of its table: the rule's total and a series
    #     per address in its set, each from the element's own counter, which a re-apply keeps
    ntp = run(["nft", "-j", "list", "table", *NTP_TABLE])
    r.counters += counters_from_table(ntp) + ntp_counters(ntp)
    r.counters += c.fill_series  # (inpath) the filler's own counts, when it is bound and its status fresh
    r.counters += c.names_series  # (namebound) the live count's own counts, likewise
    pair = [(c.mtime(path), c.read(path)) for path in RELOADS]
    (t0, before), (t1, after) = pair
    if t0 is not None and t1 is not None and t1 > t0 and before.strip() and after.strip():
        r.reloads = [
            (t, [x for line in text.splitlines() for x in counters_from_table(line)]) for t, text in pair
        ]


def _when(t: object) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(float(t)))
    except (TypeError, ValueError, OverflowError):
        return "?"


def doh_hold_check(path: str, read: Callable[[str], str]) -> tuple[Check, dict | None]:
    """(listguard) `doh4_held`: OK while no refresh of the DoH list is held back; a warning, never a failure,
    while `tvgw-doh-update` holds refreshes back because one would drop more than DOH_DROP_MAX percent of the
    last refresh taken (design decision 68). The TV loses nothing: what the refresh would drop stays
    blocked and its new entries are added. A hold does not end on its own once the source has drifted
    that far from the last refresh taken, so doh4_fresh fails a week after it. Returns the record too, for
    the brief."""
    text = read(path).strip()
    if not text:
        return Check("doh4_held", True, ""), None
    try:
        hold = json.loads(text)
        counts = [int(hold[k]) for k in ("dropped", "in_force", "max")]
    except (ValueError, TypeError, KeyError):
        return Check("doh4_held", True, f"{DOH_HELD} cannot be read", warn=True), None
    dropped, in_force, limit = counts
    share = 100 * dropped / max(1, in_force)
    detail = (
        f"since {_when(hold.get('since'))}: the refresh of {_when(hold.get('t'))} would drop {dropped} of the"
        f" {in_force} entries of the last refresh taken ({share:.0f}%, over {limit}%); they stay blocked and"
        " its new entries are added"
    )
    return Check("doh4_held", True, detail, warn=True), hold


def doh_spared(path: str, read: Callable[[str], str]) -> str:
    """(dohguard) What `doh4_loaded`'s detail adds when the last refresh of the DoH list left networks out
    because the TV fetches from them (design decision 95): their number, never a warning, since keeping
    what the TV fetches from reachable is the point, and nothing when none was left out. Only a whole
    number of none or more is a count: 1e999 or 2.5 is no number of networks."""
    text = read(path).strip()
    if not text:
        return ""
    try:
        n = json.loads(text)["spared"]
    except (ValueError, TypeError, KeyError):
        n = None
    if type(n) is not int or n < 0:  # a bool is an int to isinstance, and no count
        return f"; {DOH_SPARED} cannot be read"
    if n == 0:
        return ""
    many = n > 1
    return (
        f"; {n} listed network{'s' if many else ''} left out: the TV fetches from {'them' if many else 'it'}"
    )


HELD_FILE = "apply-held"  # (revert) tvgw-apply's hold, in the state directory (HELD there)
# (revert) the inputs the hold names that are not settings, in plain words (tvgw-apply's INPUTS lines)
HELD_INPUTS = {
    "doh4": "the DoH resolver list",
    "block4": "your blocked addresses (block4.txt)",
    "script": "a new version of the gateway's firewall script",
    "OUT_IF": "the VPN tunnel the TV leaves by",
    "TV_PIN": "the TV's address",
}
HELD_GONE = {
    "reboot": "the gateway restarted in the middle of it",
    "killed": "the apply was stopped in the middle",
    "timer": "the apply did not finish in time",
}


def held_changes(changed: str) -> str:
    """(revert) The hold's `changed` field in plain words: settings by their names, lists by what they are."""
    names = [n for n in changed.split(",") if n and n != "-"]
    if not names:
        return "what it changed is not known"
    return ", ".join(HELD_INPUTS.get(n, f"the setting {n}") for n in names)


def apply_held_check(s: Settings, read: Callable[[str], str], now: float | None = None) -> Check | None:
    """(revert) tvgw-apply's hold as a check (design decision 65, its note of 2026-11-08). An apply undone
    after the probe failed (`reverted`) is a FAIL that names what is not in force; one that did not finish
    and was put back (`interrupted`) is a warning, since the gateway tries it again once its test passes.
    Present while APPLY_CONFIRM is set or a hold stands; every word in it is fixed, a setting's name or a
    local time, never an address."""
    text = read(os.path.join(s.state_dir, HELD_FILE)).split()
    if not text:
        return None if s.apply_confirm == "off" else Check("apply_held", True, "no apply is held back")
    at, kind, stage, _fingerprint, changed = (text + ["-"] * 5)[:5]
    try:
        when = time.strftime("%H:%M on %Y-%m-%d", time.localtime(int(at)))
    except (ValueError, OverflowError, OSError):
        when = "an unknown time"
    if kind == "interrupted":
        why = HELD_GONE.get(stage, "it did not finish")
        detail = (
            f"an apply at {when} did not finish ({why}); the gateway put back the rules from before and"
            f" tries the change again once its test passes ({held_changes(changed)})"
        )
        return Check("apply_held", True, detail, warn=True)
    plain = tvprobe.STAGE_PLAIN.get(stage, stage)
    detail = (
        f"the gateway undid the apply at {when}: its test failed after it, at the step {stage!r} ({plain});"
        f" not in force: {held_changes(changed)}. The rules from before hold"
    )
    return Check("apply_held", False, detail)


def probe_check(v: tvprobe.Verdict) -> Check:
    """(probe) The probe's verdict as a check: a pass is OK, an unknown a WARN (it could not tell, which is
    no finding about the TV's path), and a failure of FAIL level, held at WARN while the check is new
    (FAIL_AFTER). The detail is the stage that decided it, in the probe's own fixed words: no name it
    asked for and no address."""
    if v.verdict == tvprobe.PASS:
        return Check("tv_probe", *held("tv_probe", OK, tvprobe.VERDICT_PLAIN[tvprobe.PASS]))
    level = FAIL if v.verdict == tvprobe.FAIL else WARN
    return Check("tv_probe", *held("tv_probe", level, f"{v.verdict}: {v.reason}"))


def gw_reply_route_check(s: Settings, run: Runner) -> Check:
    """What the gateway itself sends to the TV (the resolver's answers, nginx's replies) leaves by the TV
    port (design decision 49). Rule 60 sends those packets, from GW_IP, into table 100 too, and a table
    without the TV subnet sent them out the uplink: the TV had an address and no answers while every other
    check passed. The ICMP of a reject is routed before it has a source address (unless
    icmp_errors_use_inbound_ifaddr is set), so by the main table: this lookup is the stricter of the two,
    and what it cannot see is the kernel's ICMP rate limit, which is no route's (decision 49's note of
    2026-11-04). Checked in both uplink modes, and a failure is an outage. The detail names interfaces
    only; the route's gateway and addresses stay out of it."""
    route = _json(run(["ip", "-j", "route", "get", s.tv_ip, "from", s.gw_ip])) or []
    dev = route[0].get("dev") if isinstance(route, list) and route and isinstance(route[0], dict) else None
    dev = dev if isinstance(dev, str) and dev else None
    detail = f"the gateway's answers to the TV leave by {dev or 'nothing'}, expected {s.tv_if}"
    return Check("gw_reply_route", dev == s.tv_if, detail)


def sentinel_of(profile: Profile, url: str) -> str | None:
    """(lists) The sentinel of one subscribed list: the one its filters entry names, else the one SENTINELS
    knows for its URL, else None."""
    if own := profile.filter_sentinels.get(url):  # (profile)
        return own
    return next((sentinel for piece, sentinel in SENTINELS if piece in url), None)


def sentinels(profile: Profile) -> list[str]:
    """(lists) The sentinel names of the lists the profile subscribes, in its order, each once: the one a
    filters entry names, else the one SENTINELS knows for its URL. A list with neither adds none."""
    out: list[str] = []
    for _name, url in profile.adguard_filters:
        sentinel = sentinel_of(profile, url)
        if sentinel is not None and sentinel not in out:
            out.append(sentinel)
    return out


def pause_of(record: dict[str, str] | None) -> listpause.Pause | None:
    """(pause) The pause row among what store_meta read, or None."""
    return listpause.Pause.from_json((record or {}).get(listpause.META_KEY))


def sentinel_check(
    profile: Profile, resolve: Resolver, pause: listpause.Pause | None = None, now: float | None = None
) -> Check:
    """(lists) Every sentinel must come back blocked. A renamed sentinel upstream is a loud false alarm,
    never an outage; a list that went empty is otherwise invisible until a tracker gets through.

    (pause) A sentinel all of whose lists a pause switched off is no FAIL while the pause is not over: a
    WARN that says until when, or, past its end, that it is still in force and what ends it. The bypass
    list is never paused, so its sentinel fails as before. Once the pause is over, every sentinel is
    judged as before, so a list a failed end left off FAILs."""
    now = time.time() if now is None else now
    names = sentinels(profile)
    open_ = pause is not None and pause.ended is None and pause.start <= now
    paused_urls = set(pause.urls) if open_ and pause is not None else set()
    by_sentinel: dict[str, set[str]] = {}
    for _name, url in profile.adguard_filters:
        if (sentinel := sentinel_of(profile, url)) is not None:
            by_sentinel.setdefault(sentinel, set()).add(url)
    bad, paused = [], []
    for name in names:
        got = resolve(name)
        if got != ["0.0.0.0"]:
            said = f"{name}->{'no answer' if got is None else got or 'empty answer'}"
            urls = by_sentinel.get(name, set())
            (paused if urls and urls <= paused_urls else bad).append(said)
    if bad:
        return Check("list_sentinels", False, "list not in force: " + ", ".join(bad))
    if paused and pause is not None:
        until = time.strftime("%H:%M", time.localtime(pause.end))
        held = len(names) - len(paused)
        if pause.in_force(now):
            detail = f"paused until {until}: {', '.join(paused)}; {held} in force"
        else:
            detail = (
                f"the pause that should have ended at {until} is still in force: {', '.join(paused)}; sudo"
                " tvgw pause --end ends it, or the hourly check"
            )
        return Check("list_sentinels", True, detail, warn=True)
    detail = f"{len(names)} lists in force" if names else "no subscribed list has a known sentinel"
    return Check("list_sentinels", True, detail)


def no_update_check(run: Runner, read: Callable[[str], str] = read_file) -> Check:
    """(lists) AdGuard Home's effective ExecStart carries --no-check-update, and so does the process that
    runs: a drop-in reloaded but never restarted into leaves the old process able to update itself. A
    process verify cannot read (none running, /proc hidden) is judged by the ExecStart alone."""
    out = run(["systemctl", "show", "-P", "ExecStart", "AdGuardHome"])
    if not out.strip():
        return Check("adguard_pinned", False, "could not read AdGuardHome's ExecStart from systemd")
    if "--no-check-update" not in out:
        return Check("adguard_pinned", False, "AdGuard Home may update itself: run sudo tvgw adguard service")
    pid = run(["systemctl", "show", "-P", "MainPID", "AdGuardHome"]).strip()
    argv = read(f"/proc/{pid}/cmdline").split("\0") if pid.isdigit() and pid != "0" else []
    if any(argv) and "--no-check-update" not in argv:
        return Check(
            "adguard_pinned",
            False,
            f"the running AdGuard Home (pid {pid}) was started without --no-check-update:"
            " run sudo tvgw adguard service",
        )
    return Check("adguard_pinned", True, "")


def capture_check(s: Settings, run: Runner) -> Check:
    """The capture as CAPTURE_MODE says it should be. The expected unit's being up is the services
    check; this one fails when the other unit runs as well, which happens when the setting changed
    and only one unit was restarted: two captures write into the same directory and every hello is
    counted twice. In headers mode the unit records only what the firewall hands it, so the rule in
    inet tvgw_capture is checked too: without it the capture runs and writes empty hours."""
    mode = s.capture_mode
    other = CAPTURE_UNITS["headers" if mode == "full" else "full"]
    if run(["systemctl", "is-active", other]).strip() == "active":
        return Check(
            "capture",
            False,
            f"{other} is running with CAPTURE_MODE={mode}: sudo systemctl restart tvgw-pcap",
        )
    if mode == "headers" and CAPTURE_RULE not in run(["nft", "list", "table", "inet", "tvgw_capture"]):
        detail = "CAPTURE_MODE=headers but inet tvgw_capture has no capture rule: sudo tvgw-apply"
        return Check("capture", False, detail)
    detail = f"full: tvgw-pcap on {s.tv_if}" if mode == "full" else "headers: tvgw-pcap-headers on nflog:7"
    return Check("capture", True, detail)


# (guard) design decision 42
GUARD_APPLIED = "/run/tvgw/guard.applied"  # tvgw-guard.service's listing of what it loaded


def guard_present_check(run: Runner, read: Callable[[str], str]) -> Check:
    """The guard table with its three base chains at filter + 10 and the rules it exists for, and, when
    tvgw-guard.service left its listing, the live table still equal to what it loaded. Without the
    guard the Pi is open to the TV whenever inet tvgw is absent: a FAIL, like a missing inet tvgw."""
    listing = run(["nft", "-s", "list", "table", "inet", "tvgw_guard"])
    if not listing.strip():
        return Check(
            "guard_present",
            False,
            "table inet tvgw_guard is not loaded: sudo systemctl reload-or-restart tvgw-guard",
        )
    hooked = guard.chains_hooked(listing)
    missing = [f"chain {c}" for c in guard.CHAINS if c not in hooked]
    missing += [f'"{rule}"' for rule in guard.KEY_RULES if f'comment "{rule}"' not in listing]
    if missing:
        return Check("guard_present", False, "missing: " + ", ".join(missing))
    loaded = read(GUARD_APPLIED).strip()
    # (cast) neither with the devices casting now, which come and go with the traffic (design decision 126)
    if loaded and cast.without_peers(loaded).strip() != cast.without_peers(listing).strip():
        return Check("guard_present", False, "differs from what tvgw-guard loaded")
    return Check("guard_present", True, "" if loaded else f"no baseline in {GUARD_APPLIED} yet")


def _series(text: str | dict, comment: str) -> int | None:
    """One counter's packets from `nft -j` listings (one table per line, as tvgw-apply writes them), or
    from one table's document (`Listing.table`)."""
    found = None
    for line in text.splitlines() if isinstance(text, str) else [text]:
        for rule, packets, _ in counters_from_table(line):
            if rule == comment:
                found = (found or 0) + packets
    return found


def guard_quiet_check(tvgw_loaded: bool, guard_listing: str | dict, after_apply: str) -> Check:
    """While inet tvgw is loaded it drops before the guard, so the guard's last input counter should not
    move: a packet there is one inet tvgw's input chain accepted and should not have. Compared with the
    value tvgw-apply listed right after its last load, which is the start of the stretch inet tvgw has
    been loaded for. A WARN, not a FAIL: the guard did its job, and the finding is that tvgw's own
    chain needs reading."""
    now = _series(guard_listing, guard.FINAL_DROP)
    if now is None:
        return Check("guard_quiet", True, "no guard counter to read")
    if not tvgw_loaded:
        return Check("guard_quiet", True, f"inet tvgw is not loaded: the guard holds alone ({now} dropped)")
    base = _series(after_apply, guard.FINAL_DROP)
    if base is None:
        return Check("guard_quiet", True, "no guard counter in the last apply's listing yet")
    if now < base:
        return Check("guard_quiet", True, "the guard was reloaded since the last apply")
    if now > base:
        detail = (
            f"{now - base} packets inet tvgw accepted were dropped by the guard since the last apply: "
            "read inet tvgw's input chain (nft list chain inet tvgw input)"
        )
        return Check("guard_quiet", True, detail, warn=True)
    return Check("guard_quiet", True, "nothing past inet tvgw since the last apply")


WEB_UNIT = "tvgw-web.service"  # (web) its own filter, written by install.sh whatever WEB says


RESTART = "sudo systemctl restart "  # (decision 129) the one thing that puts a co-tenant's drop-in in force
COTENANT_PROPERTIES = (
    *("Id", "LoadState", "ActiveState", "IPAddressDeny", "IPAddressAllow"),
    # (decision 129) whether a running co-tenant is kept out of tvgw's files yet
    *("SubState", "User", "InaccessiblePaths", "NoNewPrivileges", "ExecMainStartTimestampMonotonic"),
)


def cotenants_check(
    s: Settings, run: Runner, mtime: Callable[[str], float | None] = file_mtime, boot: float | None = None
) -> Check:
    """Every co-tenant unit that is loaded carries IPAddressDeny over the TV subnet, as systemd itself
    reports it (so a drop-in written but never daemon-reloaded counts as missing), and so does an
    active socket unit of one of them; (web) so does tvgw-web, the page on the home network. An
    IPAddressAllow that reaches into the TV subnet beyond GW_IP opens it again (systemd lets an allowed
    address through whatever the deny list says). A WARN when one is open: the guard table still holds.
    (decision 129) And every running co-tenant service that gets the kept-out drop-in runs with it
    (`not_yet_kept_out`; `boot` is the wall time the monotonic clock started, now's by default)."""
    units = guard.wanted_units(config.co_tenants(s.co_tenant_units))
    names = [f"{u}.service" for u in units if not u.endswith("@")]
    names += [f"{u}.socket" for u in units if not u.endswith("@")]
    for template in (u for u in units if u.endswith("@")):  # the instances that are loaded
        listing = run(
            ["systemctl", "list-units", "--all", "--no-legend", "--plain", "--full", f"{template}*.service"]
        )
        names += sorted(guard.parse_active_units(listing))
    names.append(WEB_UNIT)
    shown = run(["systemctl", "show", *(x for p in COTENANT_PROPERTIES for x in ("-p", p)), "--", *names])
    boot = time.time() - time.monotonic() if boot is None else boot
    filtered, bare, opened, restart = [], [], [], []
    for block in guard.show_blocks(shown):
        unit = block.get("Id", "")
        if block.get("LoadState") != "loaded":
            continue
        if unit.endswith(".socket") and block.get("ActiveState") != "active":
            continue
        if not guard.denies(block.get("IPAddressDeny", ""), s.tv_net):
            bare.append(unit)
        elif guard.opens(block.get("IPAddressAllow", ""), s.tv_net, s.gw_ip):
            opened.append(unit)
        else:
            filtered.append(unit)
        if not_yet_kept_out(block, units, mtime, boot):
            restart.append(unit)
    found = []
    if bare:
        found.append(f"no IPAddressDeny={s.tv_net}: {', '.join(bare)} (sudo ./install.sh writes it)")
    if opened:
        found.append(f"an IPAddressAllow opens {s.tv_net} again: {', '.join(opened)}")
    found += [
        f"{u} is kept out of the gateway's files only after its next restart: {RESTART}{u}" for u in restart
    ]
    if found:
        return Check("cotenants_denied", True, "; ".join(found), warn=True)
    return Check("cotenants_denied", True, ", ".join(filtered) if filtered else "no co-tenant installed")


def not_yet_kept_out(
    block: dict[str, str], units: tuple[str, ...], mtime: Callable[[str], float | None], boot: float
) -> bool:
    """(decision 129) A running service that gets the kept-out drop-in (guard.plan) and runs without it.
    systemd's own view says whether the drop-in is loaded: InaccessiblePaths holding the four paths, and
    NoNewPrivileges where the drop-in sets it. But that view is the unit as last loaded, and
    install.sh's daemon-reload loads a new drop-in at once while the process keeps running as it
    started, so a main process started (in the monotonic clock, from `boot`) before the drop-in was
    last written runs without it too. An unchanged drop-in is never rewritten, so its time stays."""
    unit, name = block.get("Id", ""), guard.unit_name(block.get("Id", ""))
    if block.get("SubState") != "running" or not unit.endswith(".service"):
        return False
    if name not in units or name in guard.SESSIONS:
        return False
    paths = {p.lstrip("-+") for p in block.get("InaccessiblePaths", "").split()}
    if not set(guard.KEPT_OUT_PATHS) <= paths:
        return True
    if guard.gets_no_root(name, block.get("User", "")) and block.get("NoNewPrivileges") != "yes":
        return True
    written = mtime(os.path.join(guard.UNIT_DIR, f"{name}.service.d", guard.KEPT_OUT))
    started = _number(block.get("ExecMainStartTimestampMonotonic"))
    return written is not None and bool(started) and boot + started / 1e6 < written


# (decision 129) the system's own address clients: a network manager's DHCP client holds a socket on the
# uplink, and that is no service the TV could use. Nothing else is excused: a resolver's or a discovery
# daemon's listener is exactly what `listeners` is for
ADDRESS_CLIENTS = ("NetworkManager", "dhcpcd", "systemd-networkd")


def listeners_check(s: Settings, run: Runner, read: Callable[[str], str]) -> Check:
    """(decision 129) Every socket listening on an address that is neither loopback nor GW_IP (`ss -H
    -tulpn`) belongs to a service that is tvgw's own, one of those that serve the TV
    (config.NOT_CO_TENANTS), one of the system's own address clients (ADDRESS_CLIENTS), one
    cotenants_denied reads (CO_TENANT_UNITS and guard.ALWAYS), or one whose own IPAddressDeny keeps the
    TV subnet out as systemd reports it. Any other listens on the home network with nothing but nftables
    between it and the TV: a WARN naming the units, never an address or a port."""
    excused = (
        *config.NOT_CO_TENANTS,
        *ADDRESS_CLIENTS,
        *guard.wanted_units(config.co_tenants(s.co_tenant_units)),
    )
    units: list[str] = []
    for heard in guard.home_listeners(run, read, s.gw_ip):
        name = guard.unit_name(heard.unit or "")
        if heard.unit and not name.startswith("tvgw") and name not in excused:
            units.append(heard.unit)
    units = list(dict.fromkeys(units))
    # with no unit named, systemctl show would print the manager's own properties
    ask = ["systemctl", "show", "-p", "Id", "-p", "IPAddressDeny", "-p", "IPAddressAllow", "--", *units]
    own = {  # a filter of the unit's own, as cotenants_denied judges one
        b.get("Id")
        for b in guard.show_blocks(run(ask) if units else "")
        if guard.denies(b.get("IPAddressDeny", ""), s.tv_net)
        and not guard.opens(b.get("IPAddressAllow", ""), s.tv_net, s.gw_ip)
    }
    found = [unit for unit in units if unit not in own]
    if not found:
        return Check(
            "listeners", True, "no service listens on the home network without a filter against the TV"
        )
    detail = "; ".join(
        f"{unit} listens on the home network and has no filter against the TV: add it to CO_TENANT_UNITS in"
        " /etc/tvgw/tvgw.conf"
        for unit in found
    )
    return Check("listeners", *held("listeners", WARN, detail))


# ---- (home) the home-side wall (design decision 140) ------------------------------------------------------
HOME_NOT_UP = f"HOME_WALL=on but the home-side wall is not up: {homewall.TRY}"
HOME_UNCONFIRMED = "the home-side wall is up but not confirmed: it comes down by itself"
HOME_DRIFTED = f"the home-side wall's rules are not the ones in {homewall.RULES}: {homewall.TRY}"
HOME_LOADED_OFF = "HOME_WALL is off but the home-side wall is loaded: run the installer again"


def home_wall_check(s: Settings, run: Runner, read: Callable[[str], str]) -> Check:
    """(decision 140) The home-side wall as HOME_WALL asks for it: with `off`, not loaded; with `on`,
    loaded, out of its try, and holding what the owner confirmed. That last is two comparisons: the
    rendering's SHA-256 against the confirmed one (a changed setting, a new ssh port), and the live table
    against the listing `tvgw home` kept when it loaded it, as guard_present compares the guard's (a hand
    edit). No listing kept is no drift, as for the guard. A WARN at most, for good (FAIL_AFTER): the wall
    keeps the home network out, and nothing of the TV's path turns on it."""
    listing = run(["nft", "-s", "list", "table", "inet", homewall.TABLE]).strip()
    if s.home_wall != "on":
        level, detail = (WARN, HOME_LOADED_OFF) if listing else (OK, "off")
    elif not listing:
        level, detail = WARN, HOME_NOT_UP
    elif read(homewall.TRIED).strip():
        level, detail = WARN, HOME_UNCONFIRMED
    else:
        kept = read(homewall.CONFIRMED).split()[:1]
        applied = read(homewall.APPLIED).strip()
        same = kept == [homewall.digest(read(homewall.RULES))] and applied in ("", listing)
        level, detail = (OK, "up and confirmed") if same else (WARN, HOME_DRIFTED)
    return Check("home_wall", *held("home_wall", level, detail))


# ---- (web) the page on the home network (design decision 76) --------------------------------------------
WILDCARDS = ("0.0.0.0", "::")
CERT_WARN_DAYS = 30  # the certificate's days left under which the check warns


def _uplink_ipv4(run: Runner, wan_if: str) -> str | None:
    """WAN_IF's first IPv4 address of global scope, as uplink_level reads it."""
    links = _json(run(["ip", "-j", "-4", "addr", "show", "dev", wan_if])) or []
    for link in links if isinstance(links, list) else []:
        for a in link.get("addr_info", []) if isinstance(link, dict) else []:
            if isinstance(a, dict) and a.get("family") == "inet" and a.get("scope") == "global":
                return str(a.get("local", "")) or None
    return None


CAST_UNIT = "avahi-daemon.service"  # (cast) what announces the TV on the home network


def cast_check(
    run: Runner, now: float, record_path: str = cast.RECORD, announcement: str = cast.ANNOUNCEMENT
) -> Check:
    """(cast) With CAST=airplay (design decision 126): the TV has given its AirPlay record, avahi runs, and
    the announcement is the record's. Each finding is of FAIL level, held at a warning while the check is
    new: the door's rules stand without the announcement, but no phone finds the TV. The detail names the
    TV's name on the home network, which the TV announces there itself, and never an address."""
    last = cast.stored(record_path)
    if last is None:
        detail = "the TV has not given its AirPlay record yet (with the TV on: sudo tvgw cast --refresh)"
        return Check("cast", *held("cast", FAIL, detail))
    if run(["systemctl", "is-active", CAST_UNIT]).strip() != "active":
        detail = "avahi-daemon is not running, so nothing announces the TV on the home network"
        return Check("cast", *held("cast", FAIL, detail))
    record, read_at = last
    if cast.announced(announcement) != cast.service_file(record):
        detail = "the announcement is not the TV's last record (sudo tvgw cast --refresh)"
        return Check("cast", *held("cast", FAIL, detail))
    ago = _ago(max(now - read_at, 0))
    return Check("cast", True, f'announcing "{record.name}"; the TV\'s record read {ago} ago')


def web_check(s: Settings, run: Runner, read: Callable[[str], str], now: float) -> Check:
    """(web) The page on the home network (design decision 76). With WEB=off, nothing listens on WEB_PORT.
    With WEB=on: tvgw-web runs; it listens on the uplink's current address or loopback, and never on every
    address, GW_IP or an address in TV_NET (a finding of FAIL level, held at WARN while the check is new);
    its certificate has CERT_WARN_DAYS more days; a password is set. Everything else found is a WARN: the
    page is not the TV's path. The detail names the port, never an address."""
    from tvgw import web, webauth

    port = s.web_port
    heard = web.tcp_listeners(read("/proc/net/tcp"), read("/proc/net/tcp6"), port)
    active = run(["systemctl", "is-active", WEB_UNIT]).strip() == "active"
    tv_net = ipaddress.ip_network(s.tv_net)

    def on_tv_side(a: str) -> bool:
        ip = ipaddress.ip_address(a)
        return a == s.gw_ip or (ip.version == 4 and ip in tv_net)

    if s.web != "on":
        if not heard:
            return Check("web", True, f"off: nothing listens on port {port}")
        if active:
            detail = f"off, but tvgw-web runs on port {port}: sudo systemctl disable --now tvgw-web"
        else:
            detail = f"off, and another program listens on port {port}"
        level = FAIL if any(a in WILDCARDS or on_tv_side(a) for a in heard) and active else WARN
        return Check("web", *held("web", level, detail))
    found: list[tuple[str, str]] = []
    if not active:
        found.append((WARN, "on, but tvgw-web is not running (journalctl -u tvgw-web -n 20)"))
    if any(a in WILDCARDS for a in heard):
        found.append((FAIL, f"port {port} is open on every address, the TV's side included"))
    elif any(on_tv_side(a) for a in heard):
        found.append((FAIL, f"port {port} is open on the TV's side"))
    elif active and not heard:
        found.append((WARN, f"tvgw-web runs, but nothing listens on port {port}"))
    elif heard:
        want = web.LOOPBACK if s.web_bind == "loopback" else _uplink_ipv4(run, s.wan_if)
        if any(a != want for a in heard):
            found.append(
                (
                    WARN,
                    f"port {port} is open on an address the uplink no longer has:"
                    " sudo systemctl restart tvgw-web",
                )
            )
    ends = web.cert_end(s.web_cert, run)
    left = None if ends is None else (ends - now) / 86400
    if left is None:
        found.append((WARN, "no certificate could be read: sudo tvgw web cert"))
    elif left < 0:
        found.append((WARN, "the certificate has ended: sudo tvgw web cert"))
    elif left < CERT_WARN_DAYS:
        found.append((WARN, f"the certificate ends in {int(left)} days: sudo tvgw web cert"))
    if webauth.parse_hash(read(s.web_password)) is None:
        found.append((WARN, "no password is set: sudo tvgw web password"))
    if found:
        level = FAIL if any(lvl == FAIL for lvl, _ in found) else WARN
        worst = [text for lvl, text in found if lvl == level] + [text for lvl, text in found if lvl != level]
        return Check("web", *held("web", level, "; ".join(worst)))
    where = "loopback" if s.web_bind == "loopback" else "the uplink's address"
    detail = f"on: port {port} on {where} only; the certificate has {int(left)} days left; a password is set"
    return Check("web", True, detail)


def dnsmasq_caps_check(run: Runner, read: Callable[[str], str]) -> Check:
    """The running dnsmasq without CAP_NET_ADMIN, the capability that rewrites the firewall: dnsmasq
    parses every DHCP packet the TV sends. Two readings, because either alone can pass falsely: CapEff
    after its privilege drop holds net_admin or net_raw only when dhcp-broadcast or no-ping is missing
    (dnsmasq 2.91 asks for neither with both), with or without the drop-in; CapBnd, the bounding set,
    still holds them only when the hardening drop-in is not in place (install.sh took it out, or it
    was never written). A WARN either way; a dnsmasq that is down is the services check's FAIL."""
    pid = run(["systemctl", "show", "-p", "MainPID", "--value", "dnsmasq.service"]).strip()
    status = read(f"/proc/{pid}/status") if pid.isdigit() and pid != "0" else ""
    mask = guard.cap_eff(status)
    if mask is None:
        return Check("dnsmasq_caps", True, "dnsmasq is not running")
    held = guard.cap_names(mask)
    detail = f"CapEff {mask:016x}: " + (", ".join(held) if held else "none")
    bad = [c for c in ("net_admin", "net_raw") if c in held]
    if bad:
        return Check("dnsmasq_caps", True, f"{detail}; holds {' and '.join(bad)}", warn=True)
    bounding = guard.cap_mask(status, "CapBnd")
    unbounded = [
        c for c in ("net_admin", "net_raw") if bounding is not None and c in guard.cap_names(bounding)
    ]
    if unbounded:
        detail += f"; bounding set keeps {' and '.join(unbounded)}: the hardening drop-in is not in place"
        return Check("dnsmasq_caps", True, detail, warn=True)
    return Check("dnsmasq_caps", True, detail)


def flowlog_check(
    run: Runner,
    read: Callable[[str], str],
    ruleset: str,
    sockets: Callable[[int], list[flowlog.NetlinkSocket]] = flowlog.event_sockets,
) -> tuple[Check, int | None]:
    """(events) Does the flow log hear the TV, and how many events has its socket dropped? With
    nf_conntrack_events=0 only connections the ruleset marks make events, so the switch without the
    ct_events rule is a flow log that records nothing. The switch at any other value with the rule
    works, but every connection on the box reaches the socket again: a WARN. The drop count is the
    second value, None when no event socket was read (the store then gets no snapshot, not a zero)."""
    events = read(EVENTS_KEY).strip()
    marked = CT_EVENTS_RULE in ruleset
    if events == "0" and ruleset.strip() and not marked:
        detail = "nf_conntrack_events=0 and no ct_events rule: the flow log records nothing (sudo tvgw-apply)"
        return Check("flowlog_events", False, detail), None
    pid = run(["systemctl", "show", "-p", "MainPID", "--value", "tvgw-flowlog"]).strip()
    if not pid.isdigit() or pid == "0":
        return Check("flowlog_events", False, "tvgw-flowlog has no running process"), None
    try:
        held = sockets(int(pid))
    except PermissionError:
        return Check("flowlog_events", False, f"cannot read /proc/{pid}/fd (run as root)"), None
    if not held:
        detail = f"tvgw-flowlog (pid {pid}) holds no conntrack event socket"
        return Check("flowlog_events", False, detail), None
    drops = sum(sock.drops for sock in held)
    if events != "0":
        detail = (
            f"nf_conntrack_events={events or '?'}: every connection on the box reaches the flow log's"
            f" socket ({drops} dropped); sudo tvgw-apply sets it to 0"
        )
        return Check("flowlog_events", True, detail, warn=True), drops
    detail = f"TV connections only; {drops} events dropped since the logger started"
    return Check("flowlog_events", True, detail), drops


# (inpath) what tvgw-apply's in-path block loads into inet tvgw_gate, as the listing prints it
INPATH_NEEDLES = (
    ("set resolved4_inpath", "the in-path set"),
    ("set inpath_live", "the live switch"),
    (inpath.OFFERED_RULES[0], "the UDP queue rule"),
    (inpath.OFFERED_RULES[1], "the TCP queue rule"),
    (inpath.MISS_RULE, "the second counting rule"),
)
INPATH_UNIT = "tvgw-dnsgate-inpath"


def inpath_check(
    s: Settings,
    run: Runner,
    read: Callable[[str], str],
    now: float,
    gate_listing: str | None = None,
    whole: Listing | None = None,
) -> tuple[Check, list[tuple[str, int, int]]]:
    """(inpath) The DNS gate's in-path filler (design decision 64), and its counts for the store.

    OK, saying so, when the settings do not ask for it. With DNSGATE_FILL=inpath: its rules and sets are
    in inet tvgw_gate, a process is bound to its queue (the kernel's own table of queues), that process
    wrote its status within the last minute and is live, and the kernel dropped nothing. The detail then
    then says how long it has run and its median hold, and names no count of answers (the detail is
    printed where others may read it). None of it is an outage: without the filler the kernel passes the
    TV's DNS answers itself, so every finding is a WARN, and the one of FAIL level (the kernel's own drop
    counters moving, which only a queue without fail-open does) is held at WARN until the check is
    promoted. The second value is the status file's counts as fw_counters series, among them the
    verdicts the kernel refused (answers it had dropped), empty unless the filler is bound and its
    status fresh: a stale file must not repeat an old count as a new snapshot. `whole` is the run's one
    listing of the ruleset, where the in-path set's fill is then read; left out, the set is listed alone."""
    name = "dnsgate_inpath"  # held()'s key
    if not inpath.wanted(s):
        why = "DNSGATE=off" if s.dnsgate == "off" else "DNSGATE_FILL=passive"
        return Check(
            "dnsgate_inpath", True, f"not in use ({why}): the passive feeder alone fills the gate's set"
        ), []
    gate = run(["nft", "list", "table", "inet", "tvgw_gate"]) if gate_listing is None else gate_listing
    missing = [what for needle, what in INPATH_NEEDLES if needle not in gate]
    if missing:
        detail = "missing: " + ", ".join(missing) + "; answers pass unheld (sudo tvgw-apply)"
        return Check("dnsgate_inpath", *held(name, WARN, detail)), []
    q = inpath.bound_queues(read(inpath.PROC_QUEUES)).get(inpath.QUEUE)
    if q is None:
        detail = (
            f"no process is bound to queue {inpath.QUEUE}: the kernel passes the TV's DNS answers itself,"
            f" unheld (systemctl status {INPATH_UNIT})"
        )
        return Check("dnsgate_inpath", *held(name, WARN, detail)), []
    dropped = q["dropped"] + q["user_dropped"]
    if dropped:
        # the kernel counts a drop here only when a queue is not configured fail-open; the filler's is,
        # so this says the queue was bound by something that is not the filler, or the filler changed
        detail = (
            f"the kernel dropped {dropped} DNS answers for want of room in the queue: it is not configured"
            " fail-open, as the filler configures it"
        )
        return Check("dnsgate_inpath", *held(name, FAIL, detail)), []
    doc = _json(read(inpath.STATUS))
    stats = doc.get("stats") if isinstance(doc, dict) else None
    written = _number(doc.get("t")) if isinstance(doc, dict) else None
    if not isinstance(stats, dict) or written is None or not 0 <= now - written <= inpath.STATUS_STALE:
        age = "missing" if written is None else f"{_ago(max(now - written, 0))} old"
        detail = f"bound, but its status file is {age} (journalctl -u {INPATH_UNIT} -n 20)"
        return Check("dnsgate_inpath", *held(name, WARN, detail)), []

    def n(*fields: str) -> int:
        return sum(int(v) for f in fields if (v := _number(stats.get(f))) is not None)

    series = [(rule, n(*fields), 0) for _key, fields, rule in inpath.SERIES]
    # The detail names no count of answers: `tvgw verify` is printed where others may read it (the
    # hardware suite's output, an issue), and how many answers the TV received over a known time is
    # how much TV was watched (design decision 63). The counts go to the store as the series above,
    # and the brief shows them; the status file has them for a reader on the gateway.
    if not doc.get("live"):
        detail = "bound, but no answer is offered to it: inpath_live is empty (as for seconds after an apply)"
        return Check("dnsgate_inpath", *held(name, WARN, detail)), series
    if q["waiting"] >= inpath.MAXLEN // 2:
        detail = "DNS answers are piling up in the queue: the filler is not keeping up"
        return Check("dnsgate_inpath", *held(name, WARN, detail)), series
    dropped_1h = _number(doc.get("dropped_1h")) or 0
    if dropped_1h:
        # the kernel drops what waits in a queue when any hook is removed, and its own counters never
        # show it; the filler sees it as a verdict the kernel refuses, for an answer it no longer holds
        detail = (
            "in the last hour the kernel dropped DNS answers that were waiting in the queue, a hook"
            " removed while they waited (the TV asks again); the number is in the store and in"
            f" {inpath.STATUS}"
        )
        return Check("dnsgate_inpath", *held(name, WARN, detail)), series
    # (one listing) the in-path set out of the run's one listing of the ruleset, when the caller has one
    fill_n, fill_size = set_fill((whole or Listing("", run)).set("inet", "tvgw_gate", inpath.SET))
    if fill_n > fill_size * GATE_FULL:
        detail = f"over {GATE_FULL:.0%} of {inpath.SET} is in use: an add past its size would be refused"
        return Check("dnsgate_inpath", *held(name, WARN, detail)), series
    hold = doc.get("hold_us") if isinstance(doc.get("hold_us"), dict) else {}
    median = _number(hold.get("p50")) or 0.0
    detail = (
        f"bound and holding, up {_ago(max(now - (_number(doc.get('started')) or now), 0))}; the median"
        f" hold is {median / 1000:.2f} ms; its counts are in the store (tvgw verify --record) and in"
        f" {inpath.STATUS}"
    )
    return Check("dnsgate_inpath", True, detail), series


# (namebound) the live name count's table, its rules as tvgw-apply writes them, and its unit
NAMES_TABLE = ("inet", "tvgw_names")
NAMES_NEEDLES = tuple(
    zip(
        nametap.COPY_RULES,
        ("the UDP answers' rule", "the TCP answers' rule", "the hellos' rule"),
        strict=True,
    )
)
NAMES_UNIT = "tvgw-names"
PROC_LOG = "/proc/net/netfilter/nfnetlink_log"  # the kernel's table of bound NFLOG groups


def log_groups(text: str) -> set[int]:
    """(namebound) The NFLOG groups a process holds, from /proc/net/netfilter/nfnetlink_log: the first
    column of each line. A line that does not parse is skipped."""
    out = set()
    for line in text.splitlines():
        first = line.split()[:1]
        if first and first[0].isdigit():
            out.add(int(first[0]))
    return out


def names_check(
    s: Settings, run: Runner, read: Callable[[str], str], now: float
) -> tuple[Check, list[tuple[str, int, int]]]:
    """(namebound) The live name count (design decision 70), and its counts for the store.

    OK, saying so, when NAME_BINDING=off. With count: the names table's three rules are loaded, a process
    holds its NFLOG group, and that process wrote its status within the last minute. Nothing here can be
    an outage: the table only copies packets and nothing waits for the reader, so every finding is a WARN.
    The detail names no count (it is printed where others may read it); the second value is the status
    file's counts as fw_counters series, empty unless the status is fresh, so a stale file never repeats
    an old count as a new snapshot."""
    name = "names_tap"
    if not nametap.wanted(s):
        return Check(
            "names_tap", True, "not in use (NAME_BINDING=off): the brief checks names from the store alone"
        ), []
    table = run(["nft", "list", "table", *NAMES_TABLE])
    missing = [what for needle, what in NAMES_NEEDLES if needle not in table]
    if missing:
        detail = "missing: " + ", ".join(missing) + "; nothing is copied to the live count (sudo tvgw-apply)"
        return Check("names_tap", *held(name, WARN, detail)), []
    if nametap.GROUP not in log_groups(read(PROC_LOG)):
        detail = (
            f"no process holds NFLOG group {nametap.GROUP}: the kernel throws the copies away and nothing is"
            f" counted (systemctl status {NAMES_UNIT})"
        )
        return Check("names_tap", *held(name, WARN, detail)), []
    doc = _json(read(nametap.STATUS))
    stats = doc.get("stats") if isinstance(doc, dict) else None
    written = _number(doc.get("t")) if isinstance(doc, dict) else None
    if not isinstance(stats, dict) or written is None or not 0 <= now - written <= nametap.STATUS_STALE:
        age = "missing" if written is None else f"{_ago(max(now - written, 0))} old"
        detail = f"bound, but its status file is {age} (journalctl -u {NAMES_UNIT} -n 20)"
        return Check("names_tap", *held(name, WARN, detail)), []
    series = [(rule, int(_number(stats.get(key)) or 0), 0) for key, rule in nametap.SERIES]
    detail = (
        f"bound and counting, up {_ago(max(now - (_number(doc.get('started')) or now), 0))}; its counts are"
        f" in the store (tvgw verify --record) and in {nametap.STATUS}"
    )
    return Check("names_tap", True, detail), series


# (attention) what tvgw-apply's attention block loads into inet tvgw_attn, as the listing prints it
ATTENTION_NEEDLES = (
    (f"set {attention.PLATFORM_SET}", "the essentials' set"),
    *((f"set {attention.STATE_SETS[st]}", f"the {st} entry") for st in attention.STATES),
    *((attention.RULES[st], f"the {st} count") for st in attention.COUNTED),
)
ATTENTION_UNIT = "tvgw-attention"


def attention_check(s: Settings, run: Runner, read: Callable[[str], str], now: float) -> Check:
    """(attention) The attention count (design decision 69). OK, saying so, where it is not in use (the
    live reading off, another profile, ATTENTION_WALL=off). Where it is: its table holds the essentials'
    set, the four dead-man entries' sets and the three counting rules, and its holder wrote its status in
    the last minute. Never an outage: without the holder the entries expire and nothing is counted, so
    every finding is a WARN. The detail never says which state the TV is in (it reaches the public
    hardware log, and the state is the live record's)."""
    why = attention.not_in_use(s)
    if why is not None:
        return Check("attention", True, f"not in use ({why}): nothing is counted by the TV's state")
    listing = run(["nft", "list", "table", "inet", attention.TABLE])
    missing = [what for needle, what in ATTENTION_NEEDLES if needle not in listing]
    if missing:
        detail = "missing: " + ", ".join(missing) + "; nothing is counted (sudo tvgw-apply)"
        return Check("attention", *held("attention", WARN, detail))
    doc = _json(read(attention.STATUS))
    written = _number(doc.get("t")) if isinstance(doc, dict) else None
    if written is None or not 0 <= now - written <= attention.STATUS_STALE:
        age = "missing" if written is None else f"{_ago(max(now - written, 0))} old"
        detail = (
            f"its holder's status is {age}: the TV is in no state, and nothing is counted"
            f" (systemctl status {ATTENTION_UNIT})"
        )
        return Check("attention", *held("attention", WARN, detail))
    detail = f"loaded, and its holder runs, up {_ago(max(now - (_number(doc.get('started')) or now), 0))}"
    if s.attention_wall == "refuse":
        detail += "; ATTENTION_WALL=refuse counts, as count: it is not supported on a live gateway yet"
    return Check("attention", True, detail + "; its counts are in the store (tvgw brief --full)")


def set_fill(listing: str | dict) -> tuple[int, int]:
    """(elements, size) of an `nft -j list set` listing; the size is GATE_SIZE when it is not printed."""
    doc = _json(listing) or {}
    for obj in doc.get("nftables", []) if isinstance(doc, dict) else []:
        if isinstance(obj, dict) and "set" in obj:
            size = obj["set"].get("size")
            n = len(obj["set"].get("elem") or [])
            return n, size if isinstance(size, int) and size > 0 else GATE_SIZE
    return 0, GATE_SIZE


def set_size(listing: str) -> int:
    """Elements in an `nft -j list set` listing (timeout sets list each element as an object)."""
    doc = _json(listing) or {}
    for obj in doc.get("nftables", []) if isinstance(doc, dict) else []:
        if isinstance(obj, dict) and "set" in obj:
            return len(obj["set"].get("elem") or [])
    return 0


# ---- (depth) the must-allow names, asked twice before they fail ---------------------------------------
# One SERVFAIL on 2026-11-01 failed resolver_must_allow in one run and kept a red line in the brief for 24
# hours. A name that fails is asked once more after MUST_ALLOW_RETRY seconds: an answer then is a WARN,
# "transient", and the run passes. The second round stops at the first name that fails again, so a run
# in an outage waits the pause and one more lookup before it fails, not one more lookup per name.
MUST_ALLOW_RETRY = 3.0


def _must_allow_why(got: list[str] | None) -> str | None:
    """Why one must-allow answer fails, or None when it is an address. [] is NXDOMAIN, REFUSED, SERVFAIL
    or NODATA: AdGuard's nxdomain and refused blocking modes answer that way, and so does an upstream
    outage."""
    if got and got != ["0.0.0.0"]:
        return None
    return "no answer" if got is None else "blocked" if got else "empty answer"


def must_allow_check(
    profile: Profile, resolve: Resolver, sleep: Callable[[float], None] = time.sleep
) -> Check:
    """Every must-allow name answers with an address; one that does not is asked again once, after
    MUST_ALLOW_RETRY seconds, and passes with a WARN when it answers then."""
    bad = [(host, why) for host in profile.must_allow if (why := _must_allow_why(resolve(host)))]
    if not bad:
        return Check("resolver_must_allow", True, "")
    sleep(MUST_ALLOW_RETRY)
    still: list[tuple[str, str]] = []
    for i, (host, _first) in enumerate(bad):
        why = _must_allow_why(resolve(host))
        if why:
            # the first name to fail twice ends the round: the rest keep the reason of their first try
            still = [(host, why), *bad[i + 1 :]]
            break
    first = ", ".join(f"{host}->{why}" for host, why in bad)
    if still:
        return Check("resolver_must_allow", False, ", ".join(f"{host}->{why}" for host, why in still))
    detail = f"transient: {first}; answered when asked again {MUST_ALLOW_RETRY:.0f} s later"
    return Check("resolver_must_allow", True, detail, warn=True)


# ---- (depth) the gateway's blind spots (design 7.2) ------------------------------------------------------
# A new check is a WARN at most until a later change promotes it, whatever it finds, so a gateway gains no
# red line from a check nobody has yet watched pass on the reference. FAIL_AFTER names the level each
# check's worst finding takes once promoted; PROMOTED lists the checks whose promotion has merged. (decision
# 137) Thirteen were promoted at once, after 8 days of the reference's runs with none failing, each named in
# the changelog, once an update was put back only for a check it broke: before, a full disk or a silent
# router would have undone every night's update. dnsgate_inpath and tv_probe wait for the end of their
# counts. Until it is promoted, a check's finding of FAIL level says so in its detail (HELD). Every detail
# here is built from counts, check names, interface names, paths of tvgw's own and fixed words: never an
# address, a MAC or a host name: a detail is printed where others may read it.
OK, WARN, FAIL = "ok", "warn", "fail"
# (decision 114) a check's level as a recorded run keeps it: HELD_BACK is a finding of FAIL level that held()
# keeps a warning (Check.held)
HELD_BACK = "held"
LEVELS = (OK, WARN, HELD_BACK, FAIL)
FAIL_AFTER: dict[str, str] = {
    "disk": FAIL,  # under DISK_FAIL free, or the state directory's filesystem is read-only
    "clock_synced": FAIL,  # the system clock is not synchronized
    "store_backup": FAIL,  # the last backup's copy failed its integrity check; age alone is a WARN
    "ingest_fresh": FAIL,  # no ingest for INGEST_FAIL_AGE on a gateway up for INGEST_BOOT_GRACE
    "uplink_ipv4": FAIL,  # no IPv4 address on the uplink
    "wan_gateway": FAIL,  # table 100 has no default route while the uplink is up
    "forward_policy": FAIL,  # another forward-hook chain drops by default and never accepts the TV
    "input_policy": FAIL,  # another input-hook chain drops by default and not the TV's DHCP and DNS
    "tv_port_neighbours": WARN,  # never more (design 4.6): another device there is not an outage
    # (uplink quality) never more (design decision 78): a weak or dropping link to the router is worth a
    # look, and the TV may buffer, but the gateway still passes its traffic
    "uplink_quality": WARN,
    # (inpath) the kernel dropped DNS answers it had queued for the filler; every other finding is a WARN
    "dnsgate_inpath": FAIL,
    "tv_probe": FAIL,  # (probe) the test from the TV's position failed, with the gateway's own uplink working
    # (reliability) the firmware slowing the gateway, disk errors, a USB device resetting: worth the owner's
    # look, never an outage of the TV's path (design decision 73)
    "gateway_health": WARN,
    # (reliability) a name the TV never reached by TCP after a refused QUIC attempt: an app at risk, which
    # the owner judges; the refusal itself is not an outage of the path
    "quic_fallback": WARN,
    # (reliability) something leans on legacy iptables: a risk at the next kernel, not an outage now
    "iptables_legacy": WARN,
    "names_tap": WARN,  # (namebound) never more: the live name count copies and holds nothing
    "web": FAIL,  # (web) the page listens on every address, GW_IP or TV_NET; every other finding is a WARN
    # (cast) with CAST=airplay, no record of the TV's, no avahi, or an announcement that is not the record
    "cast": FAIL,
    "attention": WARN,  # (attention) never more: the attention count refuses nothing (design decision 69)
    "updates": WARN,  # (updates) never more (design decision 77): an update that waits is not an outage
    # (decision 92) the hourly judge's last run failed while the record holds rules it watches; any other
    # failed job is a WARN
    "jobs": FAIL,
    # (bounds) lookups from another address on the TV's side in the last day, which the record does not hold
    "tv_side_others": FAIL,
    # (decision 114) the home router answered neither a ping nor with its neighbour entry, in this recorded
    # run and the one before: the TV has no internet, though every check of the gateway's own may pass
    "uplink_router": FAIL,
    # (decision 129) never more: a service on the home network with no filter of its own is still behind the
    # guard table
    "listeners": WARN,
    # (decision 140) never more: the home-side wall keeps the home network out, and the TV's path does not
    # turn on it
    "home_wall": WARN,
}
PROMOTED: frozenset[str] = frozenset(
    {
        "disk", "clock_synced", "store_backup", "ingest_fresh", "uplink_ipv4", "uplink_router", "wan_gateway",
        "forward_policy", "input_policy", "web", "cast", "jobs", "tv_side_others",
    }
)  # fmt: skip
HELD = " (a FAIL once this check is promoted; a warning while it is new)"
DISK_WARN = 2 * 2**30  # bytes free under which the record has days, not weeks, before it stops
DISK_FAIL = 512 * 2**20  # bytes free under which the next hour's capture or backup may not fit
BACKUP_MAX_AGE = 2 * 86400  # the daily copy (tvgw-backup.timer) has missed a day
INGEST_WARN_AGE = 2 * 3600  # the hourly ingest (tvgw-analyze.timer, at :20) has missed a run
INGEST_FAIL_AGE = 12 * 3600  # half a day of the TV's traffic is missing from the record
INGEST_BOOT_GRACE = 3600  # up this long, a gateway has had its catch-up run (the timer is Persistent)
TV_SIDE_DAY = 86400  # (bounds) how long the last count of lookups from another TV-side address is a finding
NEIGH_STATES = frozenset({"REACHABLE", "STALE", "DELAY"})  # a device that answered on the port lately
RT_TABLE = "100"  # tvgw-apply's table for the TV's traffic in direct mode
# what the depth checks read from the store; (updates) and what the updates check reads
META_KEYS = ("last_run", "backup_ok_t", "backup_error", upd.META_SYSTEM, upd.META_CHECK, upd.META_RUNS)
# (reliability) store_version reads the store's recorded version beside them
META_KEYS += ("schema",)
# (pause) the pause row the sentinels' check reads
META_KEYS += (listpause.META_KEY,)
# (bounds) the hourly ingest's count of lookups from another address on the TV's side
META_KEYS += (ingest.OTHERS_KEY,)
# what store_meta adds besides the meta table, under names the table never holds: the time of the first
# check the store recorded (its verify table, which tvgw-verify.timer writes from minutes after the
# install on) and of the newest copy in the backup directory, from its UTC name
FIRST_CHECK, NEWEST_COPY = "first_check_t", "newest_copy_t"
# (decision 92) and what the hourly check has to do: how many of the machine's rules it judges, and
# whether a revert has still to reach AdGuard. Each key is there only when it says so, and JUDGE_WORK
# has the words the `jobs` check uses for it
WATCHED, PUSH_OWED = "watched_rules", "push_owed"
JUDGE_WORK = {WATCHED: "blocks of the gateway's own to judge", PUSH_OWED: "a revert AdGuard has not taken"}


def held(name: str, level: str, detail: str) -> tuple[bool, str, bool]:
    """A finding of `level` as Check's (ok, detail, warn): OK passes, WARN warns, and FAIL fails only once
    `name` is in PROMOTED and FAIL_AFTER says FAIL; until then it warns, saying it is held (HELD)."""
    if level == OK:
        return True, detail, False
    if level == FAIL and FAIL_AFTER.get(name) == FAIL:
        if name in PROMOTED:
            return False, detail, False
        return True, detail + HELD, True
    return True, detail, True


def store_meta(
    db_path: str, keys: tuple[str, ...] = META_KEYS, backup_dir: str | None = None
) -> dict[str, str] | None:
    """What the depth checks read of the record: the store's meta values, from a read-only connection,
    with FIRST_CHECK, WATCHED and PUSH_OWED when the hourly check has that to do and, given `backup_dir`,
    NEWEST_COPY. An empty record when there is no store yet (a new gateway's first recorded check
    creates it; none is created here); None when the store is there but cannot be read (no permission,
    still locked after 10 seconds). Never raises."""
    out: dict[str, str] = {}
    if os.path.exists(db_path):
        try:
            conn = db.connect(db_path, readonly=True, timeout=10)
            try:
                marks = ",".join("?" * len(keys))
                rows = conn.execute(f"SELECT key, value FROM meta WHERE key IN ({marks})", keys).fetchall()
                try:
                    first = conn.execute("SELECT MIN(t) FROM verify").fetchone()[0]
                except sqlite3.OperationalError:  # a store from before the verify table: no first check
                    first = None
                try:
                    watched = autoblock.watched_count(conn)
                except sqlite3.OperationalError:  # a store from before the machine's rules: none to judge
                    watched = 0
                owed = autoblock.push_owed(conn)
            finally:
                conn.close()
        except sqlite3.Error:
            return None
        out = {str(k): str(v) for k, v in rows}
        if _number(first) is not None:
            out[FIRST_CHECK] = repr(float(first))
        if watched:
            out[WATCHED] = str(watched)
        if owed:
            out[PUSH_OWED] = "1"
    newest = backup.newest_copy(backup_dir) if backup_dir else None
    if newest is not None:
        out[NEWEST_COPY] = repr(newest)
    return out


def _number(value) -> float | None:
    try:
        n = float(value)
    except (TypeError, ValueError):
        return None
    return n if n == n else None  # NaN is no time


def _bytes(n: float) -> str:
    return f"{n / 2**30:.1f} GiB" if n >= 2**30 else f"{n / 2**20:.0f} MiB"


def _ago(seconds: float) -> str:
    if seconds < 2 * 3600:
        return f"{max(seconds, 0) / 60:.0f} minutes"
    if seconds < 2 * 86400:
        return f"{seconds / 3600:.0f} hours"
    return f"{seconds / 86400:.1f} days"


def disk_level(path: str, statvfs: Callable[[str], os.statvfs_result]) -> tuple[str, str]:
    """The free space where the store, the captures and the copies are kept (STATE_DIR, `path`). The
    detail says "where the record is kept", never the path: STATE_DIR is the owner's to choose, and a
    path can carry a name."""
    where = "where the record is kept"
    try:
        st = statvfs(path)
    except OSError as e:
        return WARN, f"cannot read the free space {where}: {e.strerror or type(e).__name__}"
    if st.f_flag & os.ST_RDONLY:
        return FAIL, f"the filesystem {where} is read-only"
    free = st.f_bavail * st.f_frsize
    if free < DISK_FAIL:
        return FAIL, f"{_bytes(free)} free {where}, under {_bytes(DISK_FAIL)}"
    if free < DISK_WARN:
        return WARN, f"{_bytes(free)} free {where}, under {_bytes(DISK_WARN)}"
    return OK, f"{_bytes(free)} free {where}"


def clock_level(run: Runner) -> tuple[str, str]:
    """systemd's word on the clock (the kernel's synchronized flag, set by timesyncd, chrony or ntpd)."""
    said = run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"]).strip()
    if said == "yes":
        return OK, "the system clock is synchronized"
    if said == "no":
        return FAIL, "the system clock is not synchronized"
    return WARN, "timedatectl did not say whether the clock is synchronized"


def backup_level(meta: dict[str, str] | None, now: float, since: float | None = None) -> tuple[str, str]:
    """The newest copy, as `tvgw backup` recorded it (meta.backup_ok_t) or as the backup directory holds
    it (NEWEST_COPY: a copy is named only once it passed its check, so copies made before outcomes were
    recorded count), or the failure recorded after it (meta.backup_error: its time and one of
    backup.FAILURES). Only a copy that failed its integrity check is of FAIL level: the store itself may
    be damaged. With no copy at all, a gateway installed (`since`) under BACKUP_MAX_AGE ago has had no
    daily copy due yet."""
    if meta is None:
        return WARN, "the store could not be read"
    times = [n for n in (_number(meta.get("backup_ok_t")), _number(meta.get(NEWEST_COPY))) if n is not None]
    ok_t = max(times) if times else None
    err = _json(meta.get("backup_error") or "")
    err = err if isinstance(err, dict) else {}
    err_t = _number(err.get("t"))
    if err_t is not None and (ok_t is None or err_t >= ok_t):
        why = err.get("why") if err.get("why") in backup.FAILURES else "it failed"
        level = FAIL if why == backup.CHECK_FAILED else WARN
        return level, f"the last backup, {_ago(now - err_t)} ago, failed: {why}"
    if ok_t is None:
        if since is not None and now - since <= BACKUP_MAX_AGE:
            return OK, f"no backup yet; none was due in the {_ago(now - since)} since the install"
        return WARN, "no backup recorded yet"
    if now - ok_t > BACKUP_MAX_AGE:
        return WARN, f"the newest backup is {_ago(now - ok_t)} old"
    return OK, f"the newest backup is {_ago(now - ok_t)} old"


def ingest_level(
    meta: dict[str, str] | None, now: float, uptime: float | None, since: float | None = None
) -> tuple[str, str]:
    """When the hourly ingest last ran (meta.last_run, its start). Half a day without one is of FAIL level
    only on a gateway that has been up for INGEST_BOOT_GRACE: the timer catches up after a power cut. A
    gateway where no ingest has run yet is measured the same way from its install (`since`), so the first
    two hours are no finding and a first ingest that never comes is."""
    if meta is None:
        return WARN, "the store could not be read"
    last = _number(meta.get("last_run"))
    if last is None:
        if since is None:
            return WARN, "no ingest has run yet"
        age = now - since
        said = f"no ingest has run in the {_ago(age)} since the install"
        if age > INGEST_FAIL_AGE and (uptime is None or uptime > INGEST_BOOT_GRACE):
            return FAIL, said
        if age > INGEST_WARN_AGE:
            return WARN, said
        return OK, f"no ingest has run yet; none was due in the {_ago(age)} since the install"
    age = now - last
    if age > INGEST_FAIL_AGE and (uptime is None or uptime > INGEST_BOOT_GRACE):
        return FAIL, f"the last ingest ran {_ago(age)} ago"
    if age > INGEST_WARN_AGE:
        return WARN, f"the last ingest ran {_ago(age)} ago"
    return OK, f"the last ingest ran {_ago(age)} ago"


def tv_side_level(meta: dict[str, str] | None, now: float) -> tuple[str, str]:
    """(bounds) Lookups from another address on the TV's side, as the last ingest run that saw any counted
    them (ingest.OTHERS_KEY): of FAIL level for TV_SIDE_DAY after that run. AdGuard answers them and the
    record keeps none, so a second device on the TV's cable, or the TV under a second address, looks up
    names nothing shows. The gateway's own address there and the probe's are never counted. Counts and an
    age only: the store keeps no such address."""
    if meta is None:
        return WARN, "the store could not be read"
    seen = _json(meta.get(ingest.OTHERS_KEY) or "")
    seen = seen if isinstance(seen, dict) else {}
    t = _number(seen.get("t"))
    if t is None or now - t >= TV_SIDE_DAY:
        return OK, "no lookup from another address on the TV's side in the last day"
    return FAIL, (
        f"{seen.get('lookups')} lookup(s) came from {seen.get('addresses')} other address(es) on the TV's"
        f" side, counted {_ago(now - t)} ago; they are not in the record"
    )


def uplink_level(run: Runner, wan_if: str, exists: Callable[[str], bool]) -> tuple[str, str]:
    """An IPv4 address of global scope on WAN_IF: the gateway forwards IPv4 only, so an uplink with only
    IPv6, or only a link-local address, leaves the TV with no way out."""
    if not exists(wan_if):
        return FAIL, f"{wan_if} does not exist"
    if has_ipv4(run, wan_if):
        return OK, f"{wan_if} has an IPv4 address"
    return FAIL, f"{wan_if} has no IPv4 address"


def has_ipv4(run: Runner, wan_if: str) -> bool:
    """An IPv4 address of global scope on WAN_IF, outside 169.254.0.0/16 (`ip -j -4 addr show`)."""
    links = _json(run(["ip", "-j", "-4", "addr", "show", "dev", wan_if])) or []
    for link in links if isinstance(links, list) else []:
        for a in link.get("addr_info", []) if isinstance(link, dict) else []:
            local = str(a.get("local", "")) if isinstance(a, dict) else ""
            if a.get("family") == "inet" and a.get("scope") == "global" and not local.startswith("169.254."):
                return True
    return False


def wan_gateway_level(s: Settings, run: Runner, read: Callable[[str], str]) -> tuple[str, str]:
    """(direct mode) Table 100 holds the TV's default route while the uplink has carrier, and, with
    WAN_GW_MODE=literal, WAN_GW is a router WAN_IF's own default route in the main table uses: a router
    that moved to a new address leaves the literal pointing at nothing, and the TV dark at the next apply."""
    up = read(f"/sys/class/net/{s.wan_if}/carrier").strip() == "1"
    table = _json(run(["ip", "-j", "route", "show", "table", RT_TABLE, "default"])) or []
    routed = any(isinstance(x, dict) and x.get("dst") == "default" for x in table if isinstance(table, list))
    if up and not routed:
        return FAIL, f"table {RT_TABLE} has no default route while {s.wan_if} is up"
    if s.wan_gw_mode == "literal":
        try:
            literal = config.parse_conf(read(CONF)).get("WAN_GW", "")
        except ValueError:  # applied_current and every command say what is wrong with the file
            literal = ""
        main = _json(run(["ip", "-j", "route", "show", "default", "dev", s.wan_if])) or []
        via = {x.get("gateway") for x in main if isinstance(x, dict) and x.get("gateway")}
        if not literal:
            return WARN, "WAN_GW is not set in tvgw.conf"
        if via and literal not in via:
            return (
                WARN,
                f"WAN_GW is not the router {s.wan_if}'s own default route uses: did its address change?",
            )
    if not up:
        return OK, f"{s.wan_if} has no carrier; the dispatcher restores table {RT_TABLE} when it comes back"
    return OK, f"table {RT_TABLE} routes the TV out by {s.wan_if}"


# ---- (decision 114) does the home router answer the gateway? ----------------------------------------------
# The one packet tvgw sends on a schedule to anything but its own resolver: one ping every 10 minutes to the
# home router WAN_IF's default route names, never beyond the home. A router whose Wi-Fi link stays up while
# it answers nothing passed every other check for hours on the reference gateway. The detail never holds
# the router's address.
# beside STATUS: the first silent recorded run's time, kept while the router stays silent
ROUTER_SILENT = "router.silent"
# beside STATUS: the time of the first recorded run that found WAN_IF with carrier and no IPv4 address of
# global scope, kept while it has none: the router stopped honouring the lease, and with no address there is
# no route to ask the router by
NO_ADDRESS = "uplink.noaddr"
# the cause of a silence, as the change ledger's spool line ends (SILENT for a line without one)
WHY_SILENT, WHY_NO_ADDRESS = "silent", "no_address"
ANSWERS, THERE, SILENT, NOT_ASKED = "answers", "there", "silent", "not asked"
_RECEIVED = re.compile(r"\b(\d+) (?:packets )?received\b")  # ping's summary: iputils' and busybox's


@dataclass(frozen=True)
class RouterAnswer:
    """What one ask found: the router WAN_IF's default route in the main table goes through (None: none is
    known, and nothing was sent), whether the ping came back, and the states of its neighbour entry after."""

    router: str | None
    answered: bool = False
    states: frozenset[str] = frozenset()


def _listing(text: str) -> list:
    found = _json(text)
    return found if isinstance(found, list) else []


def ask_router(run: Runner, wan_if: str) -> RouterAnswer:
    """One ping to the home router, then its neighbour entry, which the ping wakes: the test `tvgw doctor`
    makes before it judges the lookup checks, and the one `uplink_router` makes. Whether the ping came back
    is read from its own summary (`1 received`), since `run` gives the output alone."""
    routes = _listing(run(["ip", "-j", "route", "show", "default", "dev", wan_if]))
    router = next((r.get("gateway") for r in routes if isinstance(r, dict) and r.get("gateway")), None)
    if not router:
        return RouterAnswer(None)
    said = _RECEIVED.search(run(["ping", "-c", "1", "-W", "2", "-I", wan_if, router]))
    states: set[str] = set()
    for n in _listing(run(["ip", "-j", "neigh", "show", "dev", wan_if, router])):
        st = n.get("state") if isinstance(n, dict) else None
        states |= {st} if isinstance(st, str) else set(st) if isinstance(st, list) else set()
    return RouterAnswer(router, bool(said and int(said[1])), frozenset(states))


@dataclass(frozen=True)
class Router:
    """The home router as one run found it: `state` (ANSWERS, THERE, SILENT or NOT_ASKED), the level and
    detail of `uplink_router`, and `kept`, the first silent run's time ROUTER_SILENT held when it looked;
    `no_address`, WAN_IF with carrier and no IPv4 address of global scope, and `no_address_kept`, the time
    NO_ADDRESS held when it looked."""

    state: str
    level: str
    detail: str
    kept: float | None = None
    no_address: bool = False
    no_address_kept: float | None = None


def router_look(s: Settings, run: Runner, read: Callable[[str], str], now: float) -> Router:
    """`uplink_router`'s finding, and whether WAN_IF has carrier and no IPv4 address (has_ipv4), which no
    check's level shows: it leaves no route to ask the router by, so the check says `not asked`."""
    up = read(f"/sys/class/net/{s.wan_if}/carrier").strip() == "1"
    found = _router_finding(s, run, _number(read(beside(ROUTER_SILENT)).strip()), up)
    bare = up and not has_ipv4(run, s.wan_if)
    return replace(found, no_address=bare, no_address_kept=_number(read(beside(NO_ADDRESS)).strip()))


def _router_finding(s: Settings, run: Runner, kept: float | None, up: bool) -> Router:
    """Not asked, OK, with no link on WAN_IF or no router known on it. Asked: OK when the ping comes back, or
    when it does not but the router's neighbour entry is up (a router that ignores pings). Else the router
    is silent in this run: a WARN the first time; of FAIL level when the recorded run before was silent
    too, which ROUTER_SILENT (`kept`) says, and the detail says since when."""
    if not up:
        return Router(NOT_ASKED, OK, f"not asked: {s.wan_if} has no link", kept)
    asked = ask_router(run, s.wan_if)
    if asked.router is None:
        return Router(NOT_ASKED, OK, f"not asked: no router is known on {s.wan_if}", kept)
    if asked.answered:
        return Router(ANSWERS, OK, "the home router answers", kept)
    if asked.states & NEIGH_STATES:
        return Router(THERE, OK, "the home router is there but does not answer a ping", kept)
    if kept is None:
        return Router(SILENT, WARN, "the home router did not answer", kept)
    since = time.strftime("%H:%M", time.localtime(kept))
    return Router(SILENT, FAIL, f"the home router has not answered since {since}", kept)


def router_after(router: Router, before: str | None, t: float) -> tuple[float | None, list[str]]:
    """What a recorded run at `t` leaves of the router's silence: the time ROUTER_SILENT holds after it (None:
    no file) and the change ledger's line, if any. `before` is `uplink_router`'s level in the recorded run
    before (keep_levels; None when not known).

    Silent: the first silent run keeps its own time, and the run that first reaches FAIL level (the run
    before only warned) notes the silence and its start. Asked and not silent: the file goes, and a silence
    that reached FAIL level notes that it ended and its minutes. Not asked: a silence that reached FAIL level
    goes on through it, since a lease that runs out while the router answers nothing takes the router's
    route with it; after one silent run alone it ends there, with no line."""
    if router.state == SILENT:
        if router.kept is None:
            return t, []
        dead = ["uplink", "dead", f"{router.kept:.0f}", WHY_SILENT]
        return router.kept, (dead if before in (WARN, None) else [])
    if router.kept is None:
        return None, []
    if router.state == NOT_ASKED:
        return (None if before == WARN else router.kept), []
    return None, ([] if before == WARN else ["uplink", "back", f"{(t - router.kept) / 60:.0f}", WHY_SILENT])


def no_address_after(router: Router, t: float) -> tuple[float | None, list[str]]:
    """What a recorded run at `t` leaves of WAN_IF with carrier and no address: the time NO_ADDRESS holds
    after it (None: no file) and the change ledger's line, if any. The first run that finds it keeps its
    own time and notes the start; the first that finds an address, or no carrier, ends it with its minutes."""
    if router.no_address:
        if router.no_address_kept is None:
            return t, ["uplink", "dead", f"{t:.0f}", WHY_NO_ADDRESS]
        return router.no_address_kept, []
    if router.no_address_kept is None:
        return None, []
    return None, ["uplink", "back", f"{(t - router.no_address_kept) / 60:.0f}", WHY_NO_ADDRESS]


def neighbours_level(run: Runner, tv_if: str, tv_mac: str) -> tuple[str, str]:
    """Hardware addresses other than TV_MAC that answered on the TV's port lately (design 4.6): a switch,
    a second device, or a router cable in the TV's port. The detail is a count, never an address."""
    if not tv_mac or tv_mac == config.PLACEHOLDER_MAC:
        return OK, "the TV's hardware address is not recorded yet: not checked"
    entries = _json(run(["ip", "-j", "neigh", "show", "dev", tv_if])) or []
    others = set()
    for e in entries if isinstance(entries, list) else []:
        if not isinstance(e, dict):
            continue
        state = e.get("state")
        states = {state} if isinstance(state, str) else set(state) if isinstance(state, list) else set()
        mac = str(e.get("lladdr") or "").lower()
        if mac and mac != tv_mac.lower() and states & NEIGH_STATES:
            others.add(mac)
    if others:
        n = len(others)
        return WARN, f"{n} other device{'s' if n > 1 else ''} answered on the TV's port"
    return OK, "only the TV answered on the TV's port"


# ---- (depth) other firewalls on the path of the TV's packets (forward_policy, input_policy) ----------
# A packet must be accepted by every base chain on its hook, so a chain of another firewall (ufw, Docker,
# a VPN client's) with policy drop stops the TV unless one of its rules accepts the TV's packets: on the
# TV's port by name, directly or through a jump or goto, or with no condition at all. The rules are read
# from `nft -j list ruleset`; tvgw's own tables (inet tvgw*) are left out. A condition the evaluation does
# not read (a connection state, an address, an extension iptables could not translate) proves an accept
# only on a path that already matched the TV's port. The details count chains and never name one, since a
# VPN client's chains carry its product's name.
@dataclass(frozen=True)
class Want:
    """The TV's packets a path must accept: in on `iface`, and when given, of `proto` to `port`."""

    iface: str
    proto: str | None = None
    port: int | None = None
    label: str = ""


TV_INPUT = (
    Want("", "udp", 67, "DHCP (UDP 67)"),
    Want("", "udp", 53, "DNS (UDP 53)"),
    Want("", "tcp", 53, "DNS (TCP 53)"),
)
_PROTOS = {"tcp": "tcp", "udp": "udp", 6: "tcp", 17: "udp", "6": "tcp", "17": "udp"}
_NEUTRAL = ("counter", "log", "comment", "notrack")  # statements that neither choose packets nor decide
_VERDICTS = ("accept", "drop", "reject", "jump", "goto", "return", "queue", "continue")


def _values(right) -> list | None:
    """The values a match's right side names (a value, a list, a set); None for a named set (`@name`) or
    another form the evaluation does not read."""
    if isinstance(right, dict) and "set" in right:
        right = right["set"]
    if isinstance(right, list):
        return right
    if isinstance(right, (str, int)) and not (isinstance(right, str) and right.startswith("@")):
        return [right]
    if isinstance(right, dict) and "range" in right:
        return [right]
    return None


def _iface_named(right, iface: str) -> bool | None:
    vals = _values(right)
    if vals is None:
        return None
    for v in vals:
        if isinstance(v, str) and (v == iface or (v.endswith("*") and iface.startswith(v[:-1]))):
            return True
    return False


def _port_in(right, port: int) -> bool | None:
    vals = _values(right)
    if vals is None:
        return None
    for v in vals:
        if isinstance(v, dict) and isinstance(v.get("range"), list) and len(v["range"]) == 2:
            lo, hi = v["range"]
            if isinstance(lo, int) and isinstance(hi, int) and lo <= port <= hi:
                return True
        elif (isinstance(v, int) and v == port) or (isinstance(v, str) and v.isdigit() and int(v) == port):
            return True
    return False


@dataclass
class _Rule:
    """One rule read against a Want: whether it can match the TV's packets at all (`excluded`), whether
    it names the TV's port (`tv`), whether it has a condition the evaluation does not read (`other`) or one
    that takes only some of the TV's packets when the Want names no port (`narrow`), and its verdict."""

    excluded: bool = False
    tv: bool = False
    other: bool = False
    narrow: bool = False
    verdict: str = ""
    target: str = ""


def _read_rule(rule: dict, want: Want) -> _Rule:
    out = _Rule()
    for expr in rule.get("expr", []) if isinstance(rule.get("expr"), list) else []:
        if not isinstance(expr, dict) or not expr:
            continue
        key = next(iter(expr))
        body = expr[key]
        if key in _NEUTRAL:
            continue
        if key in _VERDICTS:
            out.verdict = key
            if key in ("jump", "goto") and isinstance(body, dict):
                out.target = str(body.get("target", ""))
            continue
        if key != "match" or not isinstance(body, dict):
            out.other = True  # limit, xt, a set lookup, a mangle: chooses packets by what is not read here
            continue
        left, right, op = body.get("left"), body.get("right"), body.get("op", "==")
        meta = (
            left.get("meta", {}).get("key")
            if isinstance(left, dict) and isinstance(left.get("meta"), dict)
            else None
        )
        payload = (
            left.get("payload") if isinstance(left, dict) and isinstance(left.get("payload"), dict) else None
        )
        if meta in ("iifname", "iif") and op in ("==", "in", "!="):
            named = _iface_named(right, want.iface)
            if named is None:
                out.other = True
            elif (op == "!=") == named:
                out.excluded = True  # names another port, or every port but the TV's
            elif op != "!=":
                out.tv = True
            continue
        proto_match = meta == "l4proto" or (
            payload is not None and payload.get("protocol") == "ip" and payload.get("field") == "protocol"
        )
        if proto_match and op in ("==", "in"):
            vals = _values(right)
            protos = {_PROTOS.get(v) for v in vals} if vals is not None else None
            if want.proto is None:
                out.narrow = True
            elif protos is None:
                out.excluded = True  # cannot show it takes the protocol asked for
            elif want.proto not in protos:
                out.excluded = True
            continue
        if payload is not None and payload.get("field") == "dport" and op in ("==", "in"):
            proto = payload.get("protocol")
            if want.port is None:
                out.narrow = True
            elif (proto in ("tcp", "udp") and want.proto != proto) or _port_in(right, want.port) is not True:
                out.excluded = True
            continue
        out.other = True  # a connection state, an address, oifname: some packets, not provably the TV's
    return out


def _outcomes(
    rules: dict[tuple, list[dict]],
    key: tuple,
    want: Want,
    tv: bool = False,
    narrowed: bool = False,
    depth: int = 0,
    seen: frozenset = frozenset(),
) -> set[str]:
    """What can become of the Want's packets in chain `key`: some set of "accept" (a path accepts them),
    "drop" (a drop, reject or queue ends a path) and "return" (a path falls off the end or returns to the
    caller). A rule with a condition the evaluation does not read takes only some packets, so the rest
    go on to the next rule; a rule with none ends every path through it. A jump or goto is followed, 16
    deep at most and each chain once per path. An accept counts only on a path that matched the TV's port,
    or on one where no condition was left unread."""
    if depth > 16 or key in seen:
        return {"return"}
    out: set[str] = set()
    for rule in rules.get(key, []):
        r = _read_rule(rule, want)
        if r.excluded:
            continue
        on_tv = tv or r.tv
        unread = narrowed or r.other
        whole = not r.other and not r.narrow  # takes every packet of the Want that reached it
        if r.verdict == "accept":
            if on_tv or not unread:
                out.add("accept")
            if whole:
                return out
        elif r.verdict in ("drop", "reject", "queue"):
            if whole:
                return out | {"drop"}
        elif r.verdict == "return":
            out.add("return")
            if whole:
                return out
        elif r.verdict in ("jump", "goto") and r.target:
            sub = _outcomes(rules, (key[0], key[1], r.target), want, on_tv, unread, depth + 1, seen | {key})
            out |= sub - {"return"}
            if "return" in sub and r.verdict == "goto":
                out.add("return")  # a goto's chain returns to this chain's caller, not here
                if whole:
                    return out
            elif "return" not in sub and whole:
                return out  # every packet ended in the called chain
    return out | {"return"}


def _accepts(rules: dict[tuple, list[dict]], key: tuple, want: Want) -> bool:
    """A base chain lets some of the Want's packets through: a return from it is its policy, drop."""
    return "accept" in _outcomes(rules, key, want)


def _drop_chains(doc, hook: str) -> tuple[list[tuple], dict[tuple, list[dict]]]:
    """The base chains on `hook`, outside tvgw's own tables, whose policy is drop, and every rule by its
    (family, table, chain). IPv4 only: families ip and inet."""
    chains, rules = [], {}
    for obj in doc.get("nftables", []) if isinstance(doc, dict) else []:
        if not isinstance(obj, dict):
            continue
        c, rule = obj.get("chain"), obj.get("rule")
        if isinstance(c, dict) and c.get("hook") == hook and c.get("policy") == "drop":
            family, table = c.get("family"), str(c.get("table", ""))
            if family in ("ip", "inet") and not (family == "inet" and table.startswith("tvgw")):
                chains.append((family, table, c.get("name")))
        if isinstance(rule, dict):
            rules.setdefault((rule.get("family"), rule.get("table"), rule.get("chain")), []).append(rule)
    return chains, rules


NO_RULESET = "nft printed no ruleset to read (run as root)"  # both policy checks' word for no listing


def _chains(n: int, hook: str) -> str:
    return f"{n} other {hook}-hook chain{'s' if n > 1 else ''} drop{'' if n > 1 else 's'} by default"


def forward_policy_level(doc, tv_if: str) -> tuple[str, str]:
    """FAIL level when a forward-hook chain of another firewall drops by default and no path through it
    accepts the TV's packets; WARN when every such chain accepts them; OK when there is none."""
    if not isinstance(doc, dict) or not doc.get("nftables"):
        return WARN, NO_RULESET
    chains, rules = _drop_chains(doc, "forward")
    if not chains:
        return OK, "no other forward-hook chain drops by default"
    want = Want(tv_if)
    closed = sum(1 for key in chains if not _accepts(rules, key, want))
    n = len(chains)
    if closed:
        return (
            FAIL,
            f"{_chains(n, 'forward')}; {closed} of them accept{'s' if closed == 1 else ''}"
            " nothing from the TV's port",
        )
    return WARN, f"{_chains(n, 'forward')}; {'it accepts' if n == 1 else 'each accepts'} the TV's port"


def input_policy_level(doc, tv_if: str) -> tuple[str, str]:
    """input_policy, forward_policy's twin at the input hook: the TV's DHCP requests (UDP 67) and its
    lookups (UDP and TCP 53) must each be accepted by every input-hook chain that drops by default."""
    if not isinstance(doc, dict) or not doc.get("nftables"):
        return WARN, NO_RULESET
    chains, rules = _drop_chains(doc, "input")
    if not chains:
        return OK, "no other input-hook chain drops by default"
    missing = []
    for want in TV_INPUT:
        w = Want(tv_if, want.proto, want.port, want.label)
        if any(not _accepts(rules, key, w) for key in chains) and w.label not in missing:
            missing.append(w.label)
    n = len(chains)
    if missing:
        return FAIL, f"{_chains(n, 'input')}; the TV's {', '.join(missing)} is not accepted"
    return WARN, f"{_chains(n, 'input')}; {'it accepts' if n == 1 else 'each accepts'} the TV's DHCP and DNS"


def _uptime(read: Callable[[str], str]) -> float | None:
    return _number((read("/proc/uptime").split() or [None])[0])


PRUNE_LAG = 3600  # the hourly ingest prunes the store, so its oldest rows may be up to this much older


def installed_at(
    meta: dict[str, str] | None, conf_t: float | None, now: float, keep_days: int
) -> float | None:
    """When this gateway was installed, as near as its record says: the first check the store recorded
    (tvgw-verify.timer's first run, minutes after the install), or, before the store holds one, when the
    settings file last changed (setup writes it just before the install). A first check as old as the
    store's retention (DB_DAYS) dates nothing: older checks were pruned, so the gateway is older still."""
    first = _number((meta or {}).get(FIRST_CHECK))
    if first is None:
        return conf_t
    return first if now - first < keep_days * 86400 - PRUNE_LAG else None


# ---- (reliability) the store's version and the gateway's own health (design decision 73) ----------------
def jobs_check(run: Runner, meta: dict[str, str] | None, doh_held: bool = False) -> Check:
    """(decision 92) The last run of each service a timer runs (JOBS), as systemd reports it, from one
    `systemctl show`. A unit that is not loaded is skipped: this gateway does not have it. So is one
    with no result to show, and the DoH refresh while it holds a refresh back (`doh_held`): that job
    exits 1 by design then, and `doh4_held` says so and what to do. A WARN names each job whose last
    run failed. It is of FAIL level when the hourly judge is one of them while the record says it has
    something to do (JUDGE_WORK: a block to judge, a revert AdGuard has not taken), or cannot be read
    to say: a block that harms would then stay. The detail says what the judge has to do and not why
    it failed, which this check cannot know. No answer from systemd (a container, a test) reads as not
    asked."""
    shown = guard.show_blocks(run(list(JOBS_SHOW)))
    if not shown:
        return Check("jobs", True, "not asked: systemd gave no answer")
    last = {unit.get("Id", "?").removesuffix(".service"): unit for unit in shown}
    failed = [
        job
        for job, unit in last.items()
        if unit.get("LoadState") == "loaded"
        and unit.get("Result", "success") != "success"
        and not (job == DOH_JOB and doh_held)
    ]
    if not failed:
        return Check("jobs", True)
    undone = ""  # what a failed judge leaves undone, when it has something to do
    if JUDGE_JOB in failed:
        if meta is None:
            undone = f"the record could not be read to say what {JUDGE_JOB} has to do"
        elif work := [words for key, words in JUDGE_WORK.items() if key in meta]:
            undone = f"{JUDGE_JOB} has " + " and ".join(work)
    detail = "the last run failed: " + ", ".join(failed) + (f"; {undone}" if undone else "")
    return Check("jobs", *held("jobs", FAIL if undone else WARN, detail))


def store_version_check(meta: dict[str, str] | None) -> Check:
    """FAIL when a newer tvgw wrote the store (db.too_new): every writer then refuses it, the ingest, the
    recorded checks and the copies' outcomes with them, so the record has stopped, and nothing else in a
    plain verify would say so. A FAIL at once, not held as the new checks are: a stopped record cannot
    wait seven clean days. OK otherwise, with the version and this tvgw's."""
    if meta is None:
        return Check("store_version", True, "the store could not be read")
    found = meta.get("schema")
    if found is None:
        return Check("store_version", True, "the store records no version yet")
    if db.too_new(found):
        return Check(
            "store_version",
            False,
            f"a newer tvgw wrote the store (schema {found}); this tvgw knows schema {db.SCHEMA_VERSION}"
            " at most and records nothing: install the newer tvgw again, or put back a copy made before it"
            " (tvgw restore --check FILE tests one)",
        )
    return Check("store_version", True, f"schema {found}; this tvgw's is {db.SCHEMA_VERSION}")


# ---- (reliability) the gateway's own health (design decision 73) ------------------------------------------
def store_health(db_path: str, now: float) -> health.Summary | None:
    """The last health.WINDOW of the gateway's samples, from a read-only connection: an empty Summary with
    no store yet, None when the store is there and cannot be read. Never raises."""
    if not os.path.exists(db_path):
        return health.Summary()
    try:
        conn = db.connect(db_path, readonly=True, timeout=10)
        try:
            return health.summarize(conn, now - health.WINDOW, now + 1)
        finally:
            conn.close()
    except sqlite3.Error:
        return None


def health_level(s: Settings, view: health.Summary | None) -> tuple[str, str]:
    """WARN with the findings of the last 24 hours (health.findings), else OK with the temperature and, on a
    computer whose firmware reports it, that nothing slowed it. Counts and fixed words only: no address,
    no host name, nothing of the TV's."""
    if s.ledger != "on":
        return OK, "not sampled (LEDGER=off)"
    if view is None:
        return OK, "the store could not be read"
    if not view.samples:
        return OK, "no gateway samples in the last 24 hours"
    if view.findings:
        return WARN, "in the last 24 hours " + "; ".join(view.findings)
    parts = [f"{view.temp_last:.0f} °C"] if view.temp_last is not None else []
    parts += ["not slowed"] if view.throttle_known else []
    parts.append("no disk errors or USB resets in the last 24 hours")
    return OK, ", ".join(parts)


QUIC_DAYS = 7  # the week the QUIC fallback watch reads
QUIC_SETTLE = 2 * 3600  # an attempt younger than this may have its TCP connection in a pcap not yet read


def store_quic(db_path: str, now: float) -> dict | None:
    """queries.quic_fallback over the QUIC_DAYS before now, the newest QUIC_SETTLE left out, from a read-only
    connection: an empty watch with no store yet, None when the store is there and cannot be read."""
    if not os.path.exists(db_path):
        return {"attempts": 0, "fell_back": 0, "names": [], "never": []}
    try:
        conn = db.connect(db_path, readonly=True, timeout=10)
        try:
            return queries.quic_fallback(conn, now - QUIC_DAYS * 86400, now - QUIC_SETTLE)
        finally:
            conn.close()
    except sqlite3.Error:
        return None


def quic_level(s: Settings, view: dict | None) -> tuple[str, str]:
    """WARN when a name the TV tried QUIC with at least queries.NEVER_MIN times in the week never reached it
    by TCP, saying how many such names and where they are named; never a name or an attempt count here,
    since this detail reaches the public hardware log and the names are a viewing record."""
    if s.block_quic != "yes":
        return OK, "not in use (BLOCK_QUIC=no)"
    if view is None:
        return OK, "the store could not be read"
    if not view["attempts"]:
        return OK, f"no refused QUIC attempt recorded in {QUIC_DAYS} days"
    if view["never"]:
        n = len(view["never"])
        return WARN, (
            f"{n} name{'s' if n > 1 else ''} never fell back to TCP after a refused QUIC attempt in"
            f" {QUIC_DAYS} days; tvgw report --since {QUIC_DAYS}d names {'them' if n > 1 else 'it'}"
        )
    return OK, (
        f"no name the TV tried QUIC with {queries.NEVER_MIN} times or more in {QUIC_DAYS} days"
        " stayed without TCP"
    )


# the kernel's lists of the legacy (x_tables) tables in use, one name a line; empty or absent when none is.
# iptables-nft, Debian's default since 10, puts its rules in nftables and never here
LEGACY_TABLES = ("/proc/net/ip_tables_names", "/proc/net/ip6_tables_names", "/proc/net/arp_tables_names")


def iptables_legacy_level(run: Runner, read: Callable[[str], str]) -> tuple[str, str]:
    """(reliability) WARN when the kernel holds a legacy iptables table, or when `iptables` is the legacy
    variant, so the next rule anything adds lands there: Linux 6.17 made legacy x_tables a build option
    (CONFIG_NETFILTER_XTABLES_LEGACY) that a distribution's kernel may leave out, taking those rules with it,
    a VPN client's kill switch among them. tvgw itself is nftables alone. Names and fixed words only."""
    lines = [line.strip() for path in LEGACY_TABLES for line in read(path).splitlines()]
    tables = sorted({line for line in lines if line})
    version = run(["iptables", "--version"]).strip()
    variant = "legacy" if "(legacy)" in version else "nf_tables" if "(nf_tables)" in version else None
    found = []
    if tables:
        found.append(f"the kernel holds legacy iptables tables ({', '.join(tables)})")
    if variant == "legacy":
        found.append("iptables on this computer is the legacy variant")
    if found:
        return WARN, (
            "; ".join(found) + ": a kernel built without legacy iptables, as from Linux 6.17 a distribution's"
            " may be, would drop those rules; find what made them before a kernel upgrade"
        )
    said = {"nf_tables": "iptables is the nf_tables variant", None: "no iptables command answered"}[variant]
    return OK, f"no legacy iptables table in the kernel; {said}"


def recent_samples(db_path: str, now: float) -> list[ledger.Sample] | None:
    """(uplink quality) The store's gateway samples of the last uplink.RECENT seconds, and those up to
    uplink.MAX_GAP before them, so a drop between the hour's first sample and the one before it counts.
    An empty list without a store (none is created here); None when it cannot be read. Never raises."""
    if not os.path.exists(db_path):
        return []
    try:
        conn = db.connect(db_path, readonly=True, timeout=10)
        try:
            return ledger.samples(conn, now - uplink.RECENT - uplink.MAX_GAP, now + 1)
        finally:
            conn.close()
    except sqlite3.Error:
        return None


def uplink_quality_level(s: Settings, samples: list[ledger.Sample] | None, now: float) -> tuple[str, str]:
    """(uplink quality) The last hour of the uplink, from the gateway's own samples (design decision 78):
    a WARN when at least uplink.RECENT_WEAK of them read a Wi-Fi signal under uplink.WEAK_DBM, or the
    uplink lost its link between two of them. The detail holds counts and the line, never a reading."""
    if s.ledger != "on":
        return OK, "not checked: the gateway keeps no samples (LEDGER=off)"
    if samples is None:
        return OK, "not checked: the store could not be read"
    seen = uplink.recent(samples, now)
    n = seen["samples"]
    if not n:
        return OK, "no samples in the last hour"
    found = []
    if seen["drops"]:
        times = "once" if seen["drops"] == 1 else f"{seen['drops']} times"
        found.append(f"the uplink lost its connection {times} in the last hour")
    if seen["weak"] >= uplink.RECENT_WEAK:
        found.append(
            f"the Wi-Fi signal to the router read under {uplink.WEAK_DBM:g} dBm in {seen['weak']} of the last"
            f" hour's {n} samples"
        )
    if found:
        return WARN, "; ".join(found)
    weak = " and no weak signal" if seen["wireless"] else ""
    return OK, f"no drop{weak} in the last hour's {n} sample{'s' if n > 1 else ''}"


# ---- (updates) what waits to be installed (design decision 77) ------------------------------------------
UPDATES_RECENT = 8 * 86400  # an automatic run that rolled back or failed is a finding this long
REBOOT_WAIT_WARN = 7 * 86400  # a restart the gateway still needs after this long


def _meta_json(meta: dict[str, str] | None, key: str):
    got = _json((meta or {}).get(key) or "")
    return got


def updates_check(
    s: Settings,
    run: Runner,
    mtime: Callable[[str], float | None],
    meta: dict[str, str] | None,
    now: float,
    read: Callable[[str], str] = read_file,
) -> tuple[Check, dict | None]:
    """(updates) The check and the new system reading for the store (None when the stored one stands).
    With installs on, (decision 109) needrestart's file for tvgw is read where needrestart is installed."""
    on = s.update_install != "off"
    needrestart = read(upd.NEEDRESTART_CONF) if on and mtime(upd.NEEDRESTART_DIR) is not None else None
    stored = _meta_json(meta, upd.META_SYSTEM)
    reading, new = upd.system_state(
        stored if isinstance(stored, dict) else None, run, now, mtime, lambda pattern: list_files(pattern)
    )
    runs = _meta_json(meta, upd.META_RUNS)
    found = updates_level(
        s,
        reading,
        _meta_json(meta, upd.META_CHECK),
        [r for r in runs if isinstance(r, dict)] if isinstance(runs, list) else [],
        run(["apt-config", "dump"]) if on else "",
        mtime(upd.UNATTENDED) is not None,
        mtime(upd.REBOOT_FLAG),
        now,
        needrestart,
    )
    return Check("updates", *held("updates", *found)), reading if new else None


def updates_level(
    s: Settings,
    reading: dict | None,
    check: dict | None,
    runs: list[dict],
    apt_dump: str,
    unattended: bool,
    reboot_t: float | None,
    now: float,
    needrestart: str | None = None,
) -> tuple[str, str]:
    """(updates) WARN, never more (decision 58): security updates waiting over 14 days, package lists over
    30 days old, the weekly check failing 4 times in a row, and with UPDATE_INSTALL on: no
    unattended-upgrades, apt's configuration not tvgw's, a recent automatic run rolled back or failed, the
    check after the gateway's own restart failed, or a restart still needed after 7 days; (decision 109) or,
    at once, a restart still needed that the last run to weigh one held back or could not start, and
    needrestart's file for tvgw (`needrestart`, its text, None without needrestart) missing or not tvgw's.
    The detail holds counts, ages, check names and the run's own reason."""
    found: list[str] = []
    said: list[str] = []
    if reading is None:
        found.append("apt did not say whether system updates are waiting")
    else:
        sec, since, lists_t = reading.get("security") or 0, reading.get("since"), reading.get("lists_t")
        # (updates) since when the oldest still waiting has waited (design decision 109)
        waiting = f"{sec} security update{'s' if sec != 1 else ''} waiting"
        dated = isinstance(since, (int, float))
        if sec and dated and now - since > upd.SECURITY_WARN:
            found.append(f"{waiting}, the oldest for {_ago(now - since)}")
        elif sec:
            said.append(f"{waiting}, the oldest since {upd.day(since)}" if dated else waiting)
        else:
            said.append("no security update waiting")
        if not isinstance(lists_t, (int, float)):
            found.append("the age of the package lists is unknown")
        elif now - lists_t > upd.LISTS_WARN:
            found.append(f"the package lists are {_ago(now - lists_t)} old")
        else:
            said.append(f"package lists {_ago(now - lists_t)} old")
    failures = (check or {}).get("failures") if isinstance(check, dict) else None
    if s.update_check == "weekly" and isinstance(failures, int) and failures >= upd.FAILED_CHECKS_WARN:
        found.append(f"the weekly update check failed {failures} times in a row")
    if s.update_install != "off":
        if not unattended:
            found.append("unattended-upgrades is not installed")
        found += upd.apt_conf_problems(apt_dump, s.update_install)
        found += upd.needrestart_problems(needrestart)  # (decision 109)
        recent = [r for r in runs if isinstance(r.get("t"), (int, float)) and now - r["t"] < UPDATES_RECENT]
        last = recent[-1] if recent else {}
        if last.get("result") in (upd.ROLLED_BACK, upd.FAILED):
            what = (
                "the check after the gateway's restart failed"
                if last.get("trigger") == "reboot"
                else (
                    "the last automatic install was rolled back"
                    if last["result"] == upd.ROLLED_BACK
                    else "the last automatic install failed"
                )
            )
            found.append(f"{what} ({_ago(now - last['t'])} ago)")
        if reboot_t is not None and now - reboot_t > REBOOT_WAIT_WARN:
            found.append(f"a restart to finish an update has waited {_ago(now - reboot_t)}")
        weighed = [r for r in recent if r.get("reboot") in ("done", "held", "failed")]
        if reboot_t is not None and weighed and weighed[-1]["reboot"] != "done":
            why = weighed[-1].get("reboot_why")
            found.append(
                f"a restart to finish an update was held back because {why}"
                if weighed[-1]["reboot"] == "held"
                else f"a restart to finish an update did not start ({why})"
            )
    if found:
        return WARN, "; ".join(found)
    return OK, "; ".join(said)


def update_notes(
    s: Settings,
    meta: dict[str, str] | None,
    reading: dict | None,
    mtime: Callable[[str], float | None],
    read: Callable[[str], str],
    now: float,
) -> dict[str, float]:
    """(decision 120) The updates' notes for `tvgw status` (updates.notes), from what the store records (the
    runs, and the system's reading where this run took none), the restart flag and the update guard's
    record of a put-back. It runs no command."""
    runs = _meta_json(meta, upd.META_RUNS)
    stored = _meta_json(meta, upd.META_SYSTEM)
    reading = reading if reading is not None else stored if isinstance(stored, dict) else None
    return upd.notes(
        s,
        [r for r in runs if isinstance(r, dict)] if isinstance(runs, list) else [],
        reading,
        mtime(upd.REBOOT_FLAG),
        read(upd.guard_file(s, upd.GUARD_USED)),
        now,
    )


def record(conn: sqlite3.Connection, r: Result) -> None:
    # the reload pair first, so it sits between the last snapshot and this one in the order taken;
    # once only, and only when newer than every snapshot stored (an apply that ran while the last run
    # took its snapshot must not be stored after it)
    newest = conn.execute("SELECT MAX(t) FROM fw_counters").fetchone()[0]
    conn.executemany(
        "INSERT INTO fw_counters(t, rule, packets, bytes) VALUES (?,?,?,?)",
        [
            (t, rule, p, b)
            for t, counters in r.reloads
            if newest is None or t > newest
            for rule, p, b in counters
        ],
    )
    conn.execute(
        "INSERT OR REPLACE INTO verify(t, ok, failures) VALUES (?,?,?)",
        (r.t, int(r.ok), json.dumps(r.failures)),
    )
    conn.executemany(
        "INSERT INTO fw_counters(t, rule, packets, bytes) VALUES (?,?,?,?)",
        [(r.t, rule, p, b) for rule, p, b in r.counters],
    )
    conn.executemany(
        "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
        [(f"{what}_version", ver) for what, ver in r.versions.items()],
    )
    # (listguard) a held DoH refresh for the brief (queries.doh_hold), kept with the time it ended so the
    # brief of a day it covered still says so
    try:
        prev = json.loads(db.get_meta(conn, "doh_hold") or "null")
    except ValueError:
        prev = None
    if r.doh_hold is not None:
        db.set_meta(conn, "doh_hold", json.dumps({**r.doh_hold, "cleared": None}))
    elif isinstance(prev, dict) and prev.get("cleared") is None:
        db.set_meta(conn, "doh_hold", json.dumps({**prev, "cleared": r.t}))
    if r.system is not None:  # (updates) the system's reading, folded onto the one stored before
        db.set_meta(conn, upd.META_SYSTEM, json.dumps(r.system))
    if r.vpn:  # (events) the brief's Coverage line and the leak red line read it (queries.coverage)
        db.set_meta(conn, "vpn_boundary", json.dumps({**r.vpn, "t": r.t}))
        # the last run that saw a VPN at all: the red line keeps its gate through a run made with the
        # daemon down, when there is no tunnel and piactl answers nothing (queries.VPN_SEEN)
        if r.vpn.get("device") or r.vpn.get("pia"):
            db.set_meta(conn, "vpn_seen_t", repr(float(r.t)))
    conn.commit()


def main(
    s: Settings, profile: Profile, record_to_store: bool = False, as_json: bool = False, quiet: bool = False
) -> int:
    # the module attributes, looked up now rather than bound as check()'s defaults, so tests can patch them
    look = functools.partial(
        check,
        s,
        profile,
        run=run_cmd,
        read=read_file,
        mtime=file_mtime,
        sockets=flowlog.event_sockets,
        statvfs=free_space,
        meta=lambda: store_meta(s.db_path, backup_dir=backup.directory(s.state_dir)),
        sleep=pause,
        # (probe) only the recorded 10-minute run sends the probe's packets, and only when it is on
        # (its connection out only when one is due: probe.path_due); a SIGTERM (the unit stopped, or its
        # timeout) unwinds it as it does `tvgw probe`, so its pair and namespace go with it
        probe=(lambda: tvprobe.unwinding(tvprobe.run, s, profile, connect=None))
        if record_to_store and s.tv_probe == "on"
        else None,
    )
    r = look()
    if record_to_store and not r.ok:
        # (quiet) a recorded failure is looked at once more before anything of it is printed or written: a
        # check wrong for one second of an address change stood in the reports as a red line for days
        # (design decision 111). The second look is the run; `tvgw verify` without --record shows what it sees
        pause(RECHECK_PAUSE)
        first, r = r, look()
        if r.ok:
            note_recheck(s, first)
    # the verdict first: the 10-minute run's only output is the journal, and a store in trouble must
    # not take the checks down with it
    if as_json:
        print(
            json.dumps(
                {"ok": r.ok, "checks": [c.as_dict() for c in r.checks], "counters": r.counters},
                indent=1,
            )
        )
    else:
        # (decision 139) the 10-minute run is told to print only what did not pass: its 51 OK lines a run
        # were more than half the journal's lines, and nothing reads them (the store and the status
        # file keep the run). The lines it does print are the lines it always printed
        for c in r.checks:
            if not quiet or not c.ok or c.warn:
                print(c.line())
    # (plain) the verdict for readers without the store; looked up now, so tests can point it elsewhere
    write_status(r, STATUS)
    ok = r.ok
    if record_to_store:
        smp = gw_sample(s)  # (ledger) before the store is opened: its commands may take seconds
        if smp is not None and r.probe is not None:  # (probe) the series of verdicts beside the samples
            smp.tv_probe = r.probe.compact()
        try:
            conn = db.connect(s.db_path)
            try:
                record(conn, r)
                keep_counting(conn, s, profile, r)  # (counting)
                if smp is not None:  # (ledger) a sample that cannot be stored is not a failed check
                    try:
                        ledger.record_sample(conn, smp)
                    except sqlite3.Error as e:
                        print(f"tvgw verify: could not store the gateway sample: {e}", file=sys.stderr)
            finally:
                conn.close()
        except (sqlite3.Error, OSError) as e:  # stderr keeps --json's stdout parseable
            print(f"tvgw verify: could not record the run: {e}", file=sys.stderr)
            ok = False
        keep_after(s, r)  # (decision 114)
        try:  # (decision 130) what changed since the run before, for tvgw status: never the run's verdict
            from tvgw import since

            since.keep(s, r)
        except Exception as e:
            print(f"tvgw verify: could not keep what changed for tvgw status: {e}", file=sys.stderr)
    return 0 if ok else 1


def note_recheck(s: Settings, first: Result) -> None:
    """(quiet) One line in the change ledger's spool for a recorded run whose failure passed when it looked
    again: `verify recheck`, then the first look's failed check names, one field each (a field is a plain
    word, so the ledger joins them with `,`), never a detail. A spool that cannot be written is a line on
    stderr, never a failed run."""
    try:
        ledger.append_spool(
            ledger.spool_path(s), ["verify", "recheck", *(c.name for c in first.checks if not c.ok)]
        )
    except OSError as e:
        print(f"tvgw verify: could not note the second look in the change ledger: {e}", file=sys.stderr)


# ---- (decision 114) what a recorded run carries to the next one -------------------------------------------
LEVELS_FILE = "check-levels.json"  # in STATE_DIR: the last recorded run's time and each check's level
NOTES = "notes.txt"  # beside STATUS: `<key> <epoch>` for each note that holds, for `tvgw status`
REJOIN_LAST = "rejoin.last"  # beside STATUS: when the gateway last tried to rejoin its Wi-Fi
REJOIN_EVERY = 3600  # seconds: one try an hour at most
REJOIN_WAIT = 60  # seconds: a try that has not ended by then is killed (nmcli itself waits 45)


def beside(name: str) -> str:
    """A file of the recorded runs' beside STATUS, in /run/tvgw: STATUS is looked up now, so a test that
    points it elsewhere moves these with it."""
    return os.path.join(os.path.dirname(STATUS), name)


def level_of(c: Check) -> str:
    """The level a recorded run keeps for a check (LEVELS)."""
    return FAIL if not c.ok else HELD_BACK if c.held else WARN if c.warn else OK


def keep_after(s: Settings, r: Result) -> None:
    """What a recorded run carries to the next one and tells the change ledger: each check's level and its
    changes (keep_levels), the home router's silence (router_after), the notes `tvgw status` reads
    (write_notes), and with UPLINK_REJOIN=on one try to rejoin the Wi-Fi (rejoin). None of it fails the
    run: what cannot be read is not known, and what cannot be written is one line on stderr."""
    levels = {c.name: level_of(c) for c in r.checks}
    before = keep_levels(s, levels, r.t)
    notes: dict[str, float] = {}
    if r.router is not None:
        router = r.router
        silent, line = router_after(router, (before or {}).get("uplink_router"), r.t)
        _keep_time(s, ROUTER_SILENT, silent, router.kept, line, r.t, "the home router's silence")
        bare, line = no_address_after(router, r.t)
        _keep_time(s, NO_ADDRESS, bare, router.no_address_kept, line, r.t, "the uplink with no address")
        if levels.get("uplink_router") in (HELD_BACK, FAIL) and router.kept is not None:
            notes["uplink_router"] = router.kept
        if bare is not None and router.no_address:
            notes["uplink_no_address"] = bare
    write_notes({**notes, **r.update_notes}, beside(NOTES))  # (decision 120) the updates' notes beside them
    if notes:  # after the notes, which a try that takes its minute must not hold back from `tvgw status`
        rejoin(s, r.t)


def _keep_time(
    s: Settings, name: str, now: float | None, was: float | None, line: list[str], t: float, what: str
) -> None:
    """The change ledger's `line`, if any, then `name` beside STATUS left holding `now` (None: removed);
    a time it already holds is not written again."""
    if line:
        _note(s, line, t, what)
    try:
        if now is None:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(beside(name))
        elif now != was:
            guard.write_atomic(beside(name), f"{now:.0f}\n", 0o644)
    except OSError as e:
        print(f"tvgw verify: could not keep {what}: {e}", file=sys.stderr)


def _note(s: Settings, fields: list[str], t: float, what: str) -> None:
    """One `verify` line in the change ledger's spool; one that cannot be written is a line on stderr."""
    try:
        ledger.append_spool(ledger.spool_path(s), ["verify", *fields], t)
    except OSError as e:
        print(f"tvgw verify: could not note {what} in the change ledger: {e}", file=sys.stderr)


def keep_levels(s: Settings, levels: dict[str, str], t: float) -> dict[str, str] | None:
    """Each check's level against the last recorded run's, kept in STATE_DIR's LEVELS_FILE: one change-ledger
    line, `verify level <check> <before> <now>`, for each check whose level changed, then the file replaced
    with this run's time and levels, mode 640 (names and levels only: a detail can hold an interface or a
    path). A check with no level before (a new check, a first run, a file that cannot be read) writes no
    line. Returns the levels before, None when they are not known."""
    path = os.path.join(s.state_dir, LEVELS_FILE)
    kept = _json(read_file(path))
    before = kept.get("levels") if isinstance(kept, dict) else None
    before = before if isinstance(before, dict) else None
    for name, now in levels.items():
        was = (before or {}).get(name)
        if was in LEVELS and was != now:
            _note(s, ["level", name, was, now], t, "a check's new level")
    try:
        guard.write_atomic(path, json.dumps({"t": t, "levels": levels}) + "\n", 0o640)
    except OSError as e:
        print(f"tvgw verify: could not keep the checks' levels: {e}", file=sys.stderr)
    return before


def levels_report(conn: sqlite3.Connection, since: float, now: float) -> list[str]:
    """`tvgw verify --levels`, from the store alone: one line a check, in run order (PLAIN's, then any other
    name the store keeps), with its level now and the time it spent at each level other than ok since
    `since`, from the kept changes (`check_level`), or `quiet the whole <window>` with none. A check whose
    first kept change is younger than the window says `kept since <day>` instead of claiming all of it; so
    does a check with no change kept while the store's first kept change of any check is, since a level that
    never changed is not in the store. Last, the checks FAIL_AFTER would make fail and PROMOTED does not name
    yet that were quiet the whole window. It promotes nothing."""
    try:
        rows = conn.execute(
            "SELECT t, subject, detail FROM changes WHERE kind = 'check_level' AND t < ? ORDER BY t", (now,)
        ).fetchall()
    except sqlite3.OperationalError:  # a store from before the ledger
        rows = []
    kept: dict[str, list[tuple[float, str, str]]] = {}
    for t, name, detail in rows:
        d = _json(detail or "")
        if isinstance(d, dict) and d.get("from") in LEVELS and d.get("to") in LEVELS:
            kept.setdefault(name, []).append((t, d["from"], d["to"]))
    first_any = min((changes[0][0] for changes in kept.values()), default=None)
    window, out, quiet = _span(now - since), [], []
    for name in dict.fromkeys([*PLAIN, *kept]):
        changes = kept.get(name, [])
        first = changes[0][0] if changes else first_any
        if first is None:
            out.append(f"{name}: {OK}; no change kept yet")
            continue
        start = max(since, first)
        level = next((to for t, _, to in reversed(changes) if t <= start), changes[0][1] if changes else OK)
        t0, spent = start, dict.fromkeys(LEVELS, 0.0)
        for t, _, to in changes:
            if t > start:
                spent[level] += t - t0
                level, t0 = to, t
        spent[level] += now - t0
        said = [f"{lv} for {_ago(spent[lv])}" for lv in LEVELS if lv != OK and spent[lv]]
        if start > since:
            said.append(f"kept since {time.strftime('%Y-%m-%d', time.localtime(start))}")
        elif not said:
            said.append(f"quiet the whole {window}")
            quiet += [name] if FAIL_AFTER.get(name) == FAIL and name not in PROMOTED else []
        out.append(f"{name}: {level}; {', '.join(said)}")
    return [*out, f"Quiet for {window} and not yet promoted: {', '.join(quiet) or 'none'}"]


def _span(seconds: float) -> str:
    """A window in whole days, or in hours when it is not whole days: `7 days`, `6 hours`."""
    hours = round(seconds / 3600)
    n, unit = (hours // 24, "day") if hours and hours % 24 == 0 else (hours, "hour")
    return f"{n} {unit}{'' if n == 1 else 's'}"


def write_notes(notes: dict[str, float], path: str) -> None:
    """Replace `path` whole, mode 644, with one line `<key> <epoch>` for each note that holds, and nothing
    when none does: keys and times only, since every account may read it. Never raises, as write_status."""
    try:
        guard.write_atomic(path, "".join(f"{key} {t:.0f}\n" for key, t in notes.items()), 0o644)
    except OSError as e:
        if os.geteuid() == 0:
            print(f"tvgw verify: could not write {path}: {e}", file=sys.stderr)


def run_for(cmd: list[str], timeout: float) -> tuple[int | None, str]:
    """A command's exit status and output; None for one that could not start or was killed at `timeout`."""
    try:
        done = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout
        )
    except (OSError, subprocess.TimeoutExpired):
        return None, ""
    return done.returncode, done.stdout


def rejoin(
    s: Settings,
    t: float,
    run: Callable[[list[str], float], tuple[int | None, str]] = run_for,
    read: Callable[[str], str] = read_file,
    exists: Callable[[str], bool] = os.path.exists,
    which: Callable[[str], str | None] = shutil.which,
) -> str | None:
    """With UPLINK_REJOIN=on, one try to rejoin the gateway's Wi-Fi, from a recorded run in which
    `uplink_router` is of FAIL level, when all hold: WAN_IF is Wi-Fi and has carrier, no try was made in the
    last REJOIN_EVERY seconds (REJOIN_LAST), and NetworkManager manages the device and names its connection.
    The try is `nmcli connection up` of that connection: a fresh association and a fresh lease, and the
    dispatcher's `up` re-applies the firewall as it always does. Its time is kept before it starts, so one
    that hangs (killed at REJOIN_WAIT) counts too. Returns ok or failed, written as one change-ledger line,
    or None when nothing ran and nothing was written."""
    if s.uplink_rejoin != "on":
        return None
    last = _number(read(beside(REJOIN_LAST)).strip())
    if last is not None and t - last < REJOIN_EVERY:
        return None
    uuid = wifi_connection(s.wan_if, run, read, exists, which)
    if uuid is None:
        return None
    try:
        guard.write_atomic(beside(REJOIN_LAST), f"{t:.0f}\n", 0o644)
    except OSError as e:  # the try is not made: without its time kept it could be made every 10 minutes
        print(f"tvgw verify: could not keep the time of a try to rejoin the Wi-Fi: {e}", file=sys.stderr)
        return None
    outcome = connection_up(s.wan_if, uuid, run)
    _note(s, ["uplink", "rejoin", outcome], t, "the try to rejoin the Wi-Fi")
    return outcome


def wifi_connection(
    dev: str,
    run: Callable[[list[str], float], tuple[int | None, str]] = run_for,
    read: Callable[[str], str] = read_file,
    exists: Callable[[str], bool] = os.path.exists,
    which: Callable[[str], str | None] = shutil.which,
) -> str | None:
    """The UUID of the connection a fresh join of `dev` brings up, or None unless all hold: `dev` is Wi-Fi
    and has carrier, and NetworkManager manages it and names its connection (rejoin's inner part, which
    the update guard's one join shares: design decision 120)."""
    if not exists(f"/sys/class/net/{dev}/wireless") or read(f"/sys/class/net/{dev}/carrier").strip() != "1":
        return None
    if which("nmcli") is None:
        return None
    state = run(["nmcli", "-g", "GENERAL.STATE", "device", "show", dev], ledger.CMD_TIMEOUT)[1].strip()
    uuid = run(["nmcli", "-g", "GENERAL.CON-UUID", "device", "show", dev], ledger.CMD_TIMEOUT)[1].strip()
    if not state or "unmanaged" in state or not uuid:
        return None
    return uuid


def connection_up(
    dev: str, uuid: str, run: Callable[[list[str], float], tuple[int | None, str]] = run_for
) -> str:
    """`nmcli connection up` of that connection on `dev`, killed at REJOIN_WAIT: ok or failed."""
    rc, _ = run(["nmcli", "-w", "45", "connection", "up", "uuid", uuid, "ifname", dev], REJOIN_WAIT)
    return "ok" if rc == 0 else "failed"


def fresh_join(
    s: Settings,
    run: Callable[[list[str], float], tuple[int | None, str]] = run_for,
    read: Callable[[str], str] = read_file,
    exists: Callable[[str], bool] = os.path.exists,
    which: Callable[[str], str | None] = shutil.which,
) -> str:
    """(decision 120) The update guard's one fresh join of the Wi-Fi after a restart for an update: rejoin's
    command and time limit on the same conditions, without its once-an-hour file, whatever UPLINK_REJOIN
    says, and with no ledger line (the guard keeps the outcome in its set). ok, failed or not tried."""
    uuid = wifi_connection(s.wan_if, run, read, exists, which)
    return "not tried" if uuid is None else connection_up(s.wan_if, uuid, run)


def router_answers(s: Settings, run: Runner = run_cmd, read: Callable[[str], str] = read_file) -> bool:
    """(decision 120) Whether the home router answers the gateway now, by uplink_router's own test: WAN_IF
    has carrier and a default route, and the router answers a ping or its neighbour entry is up. Anything
    else (no carrier, no route, no answer) is no answer."""
    return router_look(s, run, read, time.time()).state in (ANSWERS, THERE)


# (counting) the file in STATE_DIR whose presence says the live reading stood down: tvlive.STOOD_DOWN_FILE,
# named here as attention.PROFILE names tvlive.PROFILE, so that a recorded run does not read the TV's
# client and an event loop for a file name (tests/unit/test_counting.py holds the two equal)
LIVE_STOOD_DOWN = "tvlive-stood-down"


def keep_counting(conn: sqlite3.Connection, s: Settings, profile: Profile, r: Result) -> None:
    """(counting) What is counting (design decision 72): this run's look at each count-only mechanism, kept
    in the store's meta (`counting.observe`), with the judgement of each run's two weeks once they have
    settled (`keep`, design decision 97), and the runs in `counting.txt` beside STATUS for `tvgw status`.
    A failure is a line on stderr, never a failed check."""
    from tvgw import budget, counting  # here: only the recorded run needs them

    try:
        obs = counting.Observation(
            s,
            {rule for rule, _packets, _bytes in r.counters},
            r.probe is not None,
            os.path.exists(os.path.join(s.state_dir, LIVE_STOOD_DOWN)),
            budget.load(conn),
            tvprobe.applied_clock(tvprobe.Env(applied=SETTINGS_APPLIED)),  # (decision 112)
        )
        counting.observe(conn, obs, r.t)
        conn.commit()
        rows = counting.status(
            conn, r.t, profile=profile, upload_ceiling=s.upload_ceiling, judge=False, keep=True
        )
        conn.commit()
        counting.write_file(rows, counting.file_beside(STATUS))
    except (sqlite3.Error, OSError, ValueError) as e:
        print(f"tvgw verify: could not keep what is counting: {e}", file=sys.stderr)


def gw_sample(s: Settings) -> ledger.Sample | None:
    """(ledger) The gateway's own counters for the change ledger (design decision 48), or None with
    LEDGER=off or when sampling failed: every source is optional, and nothing here may fail verify."""
    if s.ledger != "on":
        return None
    try:
        smp = ledger.sample(s)
    except Exception as e:  # a sampler bug must never take the firewall check down with it
        print(f"tvgw verify: the gateway sample failed: {type(e).__name__}: {e}", file=sys.stderr)
        return None
    try:  # (reliability) the gateway's own health, its kernel lines counted from the previous sample on
        health.read(
            smp,
            s.state_dir,
            health.previous_t(s.db_path),
            run=ledger.run_short,
            read_text=ledger.read_text,
            which=shutil.which,
            listdir=os.listdir,
        )
    except Exception as e:  # nor may a health source take the ledger's sample with it
        print(f"tvgw verify: the gateway's health sample failed: {type(e).__name__}: {e}", file=sys.stderr)
    return smp


# ---- the plain layer: what each check means to someone who is not an engineer -------------------------
# check name -> (what it means, what you notice, the fix), in run order: the words for a reader of setup
# or the doctor, beside a check that did not pass. tests/unit/test_verify_plain.py fails when a check has
# no entry or no group, the way test_deploy_lint.py fails on a KEY_RULES needle tvgw-apply lacks; when a
# fix names a command, a subcommand or a unit this version does not have; and when the plain table in
# docs/reference/verify-checks.md differs from these words. "The filter" is AdGuard Home throughout.
_INSTALLER = "sudo /usr/lib/tvgw/deploy/install.sh (from a source checkout, sudo deploy/install.sh)"
PLAIN: dict[str, tuple[str, str, str]] = {
    "ruleset": (
        "The gateway's firewall is not loaded, or one of its main rules is missing.",
        "Usually the TV has no internet. If the firewall was removed by hand, "
        "the TV may be online unfiltered.",
        "Run sudo systemctl start tvgw, then sudo tvgw-apply, and read any error it prints.",
    ),
    "ruleset_unchanged": (
        "The firewall rules were changed after the gateway last set them.",
        "Nothing on the TV, unless the change lets something through.",
        "Run sudo tvgw-apply. It sets the gateway's own rules again.",
    ),
    "applied_current": (
        "A firewall setting or list was changed, and the gateway has not put the change in force.",
        "Nothing on the TV: the rules from before the change still hold.",
        "Run sudo tvgw-apply, and read any error it prints.",
    ),
    # (revert) the hold tvgw-apply leaves; present while APPLY_CONFIRM is set, or a hold stands
    "apply_held": (
        "The gateway undid its last firewall change, because its own test failed after it, or put back "
        "the rules from before after a change that did not finish.",
        "Nothing on the TV: the rules from before the change hold. The change itself is not in force.",
        "Read the line above: it names what was undone. Change that setting back, or try the same change "
        "again with sudo tvgw-apply --retry. A change that did not finish is tried again on its own once "
        "the gateway's test passes.",
    ),
    "forwarding": (
        "The gateway is not passing the TV's traffic on to the internet.",
        "The TV has no internet.",
        "Run sudo systemctl start tvgw, then sudo tvgw-apply.",
    ),
    "ipv6_off": (
        "IPv6, the newer kind of internet address, is switched on for the TV's port. "
        "The gateway handles only the older kind, so IPv6 must stay off there.",
        "Nothing on the TV. One of the two walls against IPv6 is down.",
        "Run sudo tvgw-apply.",
    ),
    "ipv6_guard": (
        "The second wall against IPv6 on the TV's port is missing. "
        "The first, IPv6 switched off, still holds.",
        "Nothing on the TV.",
        "Check that the TV's cable is plugged in and the TV is on, then run sudo tvgw-apply. "
        "It cannot add this wall while the TV's port is down.",
    ),
    "tv_route": (
        "The TV's traffic has no way out to the internet, or would leave by the wrong connection.",
        "The TV has no internet.",
        "Check that the gateway itself is online, then run sudo tvgw-apply. "
        "It also runs on its own when the gateway's connection comes back.",
    ),
    "gw_reply_route": (
        "The gateway's own answers to the TV, such as the answers to its lookups, "
        "would leave by the wrong connection and never reach it.",
        "The TV gets an address but no answers to its lookups, so it has no internet.",
        "Run sudo tvgw-apply. If it says the TV's port is not up yet, wait a minute: "
        "the gateway puts this right itself once the port is up. "
        f"If the check still fails, run the installer again: {_INSTALLER}.",
    ),
    "policy_rule": (
        "The rule that sends the TV's traffic out by the gateway's direct connection is missing.",
        "The TV's traffic may leave by another route, such as a VPN on the gateway.",
        "Check that the gateway itself is online, then run sudo tvgw-apply.",
    ),
    "vpn_dnat_idle": (
        "Some of the TV's lookups reached the VPN program's own redirect instead of the filter.",
        "Nothing on the TV. Those lookups were not filtered.",
        "Run sudo tvgw-apply. The check passes again once the VPN program reloads its rules, "
        "which starts its count from zero.",
    ),
    "doh4_loaded": (
        "The list of encrypted lookup services the TV may not use is empty or too short.",
        "Nothing on the TV, but it could look names up around the filter.",
        "Run sudo systemctl start tvgw-doh-update, then check again with sudo tvgw verify. "
        "If it still fails, see why with journalctl -u tvgw-doh-update -n 20.",
    ),
    "doh4_fresh": (
        "That list of encrypted lookup services has not been updated for over a week, or is missing.",
        "Nothing on the TV. Services added to the list since then are not blocked.",
        "Run sudo systemctl start tvgw-doh-update. "
        "If it fails, see why with journalctl -u tvgw-doh-update -n 20. "
        "If the gateway held each update back on purpose, as the check of held updates then warns, "
        "take the held update with sudo tvgw-doh-update --accept.",
    ),
    "doh4_held": (
        "An update of the list of encrypted lookup services was held back: "
        "it would have dropped more of the list at once than the gateway allows.",
        "Nothing on the TV. The gateway keeps blocking what it blocked before, "
        "and blocks what the update adds.",
        "If the list's source meant the change, take it with sudo tvgw-doh-update --accept. "
        "A hold does not end on its own once the source has moved that far: a week after the last update "
        "the gateway took, the check of the list's age fails.",
    ),
    "resolver_rewrite": (
        "The filter does not send the TV's requests for its maker's file service "
        "to the gateway's web filter.",
        "App installs and updates may fail, or those requests go out unchecked.",
        "Run sudo tvgw adguard apply, then check again with sudo tvgw verify.",
    ),
    "resolver_must_allow": (
        "A name the TV needs, such as its clock or its app store, is blocked or gets no answer.",
        "The TV may show the wrong time or certificate errors, apps may not load, "
        "or it may say it has no internet.",
        "Right after setup or a restart, wait 5 minutes and check again with sudo tvgw verify. "
        "If it still fails, check that the gateway is online, then run sudo tvgw adguard apply.",
    ),
    "services": (
        "One of the gateway's programs or scheduled jobs is not running. "
        "Its name is on this check's line in the output of sudo tvgw verify.",
        "It depends on which. If tvgw itself or the filter stopped, the TV has no internet. "
        "If the program that gives the TV its address stopped, the TV loses the internet "
        "the next time it asks for an address. If a scheduled job stopped, the brief stops updating.",
        "Start it with sudo systemctl start <name>, or for a name ending in .timer, "
        "sudo systemctl enable --now <name>. Then see why it stopped with journalctl -u <name> -n 20.",
    ),
    "tv_paths": (
        "The TV reports a second connection, such as Wi-Fi or Wi-Fi Direct, that goes around the gateway. "
        "As a warning: the TV no longer accepts the gateway's key, "
        "so nothing has been read from it since the date shown.",
        "Nothing on the TV. Whatever it sends that way is neither filtered nor recorded.",
        "On the TV, switch Wi-Fi off, forget every saved network, "
        "and switch off Wi-Fi Direct and any tethering. "
        "Then see what the TV reports now with sudo tvgw tvcheck. "
        "This check clears with the next hourly reading. "
        "For the warning, with the TV on, accept the prompt on the TV after running sudo tvgw tv pair.",
    ),
    "adguard_version": (
        "The filter (AdGuard Home) is missing, older than the release with the 2026 security fixes, "
        "or does not say which version it is.",
        "If it is missing, the TV gets no answers to its lookups. "
        "If it is old, it has a known security hole.",
        "Install or update it with the command on this check's line in the output of sudo tvgw verify, "
        "then check again with sudo tvgw verify. "
        "If the line names no command, ask for help on the project's issue tracker.",
    ),
    "list_sentinels": (
        "The filter has not loaded one of its blocklists, or a list arrived empty. "
        "A warning that says paused means the shared lists are switched off for a few minutes.",
        "Nothing on the TV. The trackers on that list are not refused.",
        "Right after setup, wait 5 minutes: the lists may still be downloading. "
        "Then check again with sudo tvgw verify. "
        "If it still fails, see why a download failed with journalctl -u AdGuardHome -n 50. "
        "A pause ends on its own at the time shown. To end it now, run sudo tvgw pause --end.",
    ),
    "adguard_pinned": (
        "The filter (AdGuard Home) could replace itself with a new version that tvgw has not checked.",
        "Nothing on the TV.",
        "Run sudo tvgw adguard service.",
    ),
    "dnsgate": (
        "The gateway's count of connections to addresses the TV never looked up is missing. "
        "A warning instead says its list is more than half full.",
        "Nothing on the TV. Without the count, the brief cannot show those connections.",
        "Run sudo tvgw-apply. A warning alone needs no fix: the TV, or the program that fills the list, "
        "is doing something new.",
    ),
    "dnsgate_inpath": (
        "The part that holds each of the TV's lookup answers until its addresses are on the gateway's "
        "list is switched on in the settings but is not working.",
        "Nothing on the TV: its lookups are answered as before. "
        "The gateway's second count of connections to addresses the TV never looked up is wrong meanwhile.",
        "Run sudo tvgw-apply, then sudo systemctl restart tvgw-dnsgate-inpath. "
        "If the warning stays, see why with journalctl -u tvgw-dnsgate-inpath -n 20.",
    ),
    "names_tap": (
        "The part that checks the name in each of the TV's secure connections against its lookups, as "
        "they happen, is switched on in the settings but is not working.",
        "Nothing on the TV: this part only reads copies. The brief still checks the names from the "
        "gateway's record each hour.",
        "Run sudo tvgw-apply, then sudo systemctl restart tvgw-names. "
        "If the warning stays, see why with journalctl -u tvgw-names -n 20.",
    ),
    "attention": (
        "The gateway's count of what the TV reaches while its screen saver is on, or an input is in front, "
        "is switched on in the settings but is not working.",
        "Nothing on the TV: nothing is stopped either way. "
        "The brief's Attention section is missing or short meanwhile.",
        "Run sudo tvgw-apply, then sudo systemctl restart tvgw-attention. "
        "If the warning stays, see why with journalctl -u tvgw-attention -n 20.",
    ),
    "capture": (
        "The recording of the TV's traffic is set up wrong: two recorders run at once, "
        "or the one in use receives nothing.",
        "Nothing on the TV. The brief counts some connections twice, or the recording stays empty.",
        "Run sudo systemctl restart tvgw-pcap, then sudo tvgw-apply.",
    ),
    "guard_present": (
        "The gateway's second firewall, which keeps the TV away from this computer's own services, "
        "is missing or changed.",
        "Nothing on the TV. If the main firewall also goes, "
        "the TV could reach this computer's other services.",
        "Run sudo systemctl reload-or-restart tvgw-guard.",
    ),
    "guard_quiet": (
        "The second firewall stopped traffic from the TV that the main firewall let through: "
        "the two disagree.",
        "Nothing on the TV: the second firewall held.",
        "Run sudo tvgw-apply. If the warning comes back, ask for help on the project's issue tracker.",
    ),
    "cotenants_denied": (
        "Another program on this computer is kept from the TV only by the firewall, not also by a setting "
        "of its own. Or a program kept away from the gateway's record can still see it until it restarts.",
        "Nothing on the TV.",
        f"Run the installer again, which adds that setting: {_INSTALLER}. When the line says a program is "
        "kept out only after its next restart, restart it when it suits you: sudo systemctl restart <name>.",
    ),
    # (decision 129) a warning at most (FAIL_AFTER)
    "listeners": (
        "A program on this computer listens on the home network, and nothing but the firewall keeps the TV "
        "away from it.",
        "Nothing on the TV.",
        "Add the service the line names to the gateway's list of other services in its settings file, then "
        f"run the installer again: {_INSTALLER}.",
    ),
    # (decision 140) a warning at most (FAIL_AFTER)
    "home_wall": (
        "The wall that closes this computer to the home network is not as its setting asks: not up, up "
        "but not yet confirmed, holding other rules than the settings give, or loaded though switched off.",
        "Nothing on the TV.",
        "Run sudo tvgw home, which says where the wall stands. To put it up, run sudo tvgw home try, then, "
        "from a new ssh connection, sudo tvgw home confirm. If you switched it off, run the installer again: "
        f"{_INSTALLER}.",
    ),
    "dnsmasq_caps": (
        "The program that gives the TV its address kept a permission it does not need, "
        "one that could change the firewall.",
        "Nothing on the TV.",
        f"Run the installer again: {_INSTALLER}. "
        "If the warning stays, ask for help on the project's issue tracker.",
    ),
    # (web) the page on the home network; a warning at most while it is new (FAIL_AFTER)
    "web": (
        "The page that shows the brief on your phone is not as it should be. It may not run, "
        "its certificate may be ending, its password may be missing, or it may be open toward the TV.",
        "Nothing on the TV. You may not be able to open the page on your phone.",
        "Run sudo tvgw web status, which says what is wrong. For the certificate, run sudo tvgw web cert. "
        "For the password, run sudo tvgw web password. Otherwise run sudo systemctl restart tvgw-web.",
    ),
    "cast": (
        "Casting from your phone is switched on in the settings, but the gateway is not announcing the TV "
        "on your home network.",
        "Nothing on the TV's own connections. Your phone may not list the TV as a place to cast to.",
        "Switch the TV on, then run sudo tvgw cast --refresh. If it says the TV did not answer, check that "
        "AirPlay is on in the TV's settings. If avahi-daemon is not running, run "
        "sudo systemctl restart avahi-daemon.",
    ),
    "flowlog_events": (
        "The gateway's log of the TV's connections is not recording, "
        "or it hears every connection on this computer instead of the TV's alone.",
        "Nothing on the TV. The brief misses connections, "
        "or the log can lose some when this computer is busy.",
        "Run sudo tvgw-apply, then sudo systemctl start tvgw-flowlog. "
        "Check again with sudo tvgw verify: this check needs root.",
    ),
    # (bounds) a warning at most while it is new (FAIL_AFTER)
    "tv_side_others": (
        "Another device on the TV's cable, or the TV under a second address, looked up names through the "
        "gateway in the last day. The record keeps none of those lookups.",
        "Nothing on the TV. The daily brief does not show what that device or address looked up.",
        "Check that only the TV is plugged in on the gateway's TV side. If it is, restart the TV, "
        "so that it asks the gateway for its address again.",
    ),
    # (depth) the gateway's blind spots, each a warning at most while it is new (FAIL_AFTER)
    # (reliability) a store a newer version wrote, after a downgrade
    "store_version": (
        "The gateway's record was written by a newer version of tvgw than the one installed now, "
        "so this version records nothing more in it.",
        "Nothing on the TV: it keeps its filtering. The daily brief stops at the day of the change.",
        "Install the newer version of tvgw again. If you went back on purpose, put back a copy of the "
        "record made before the newer version, as the backup steps describe.",
    ),
    "jobs": (
        "One of the gateway's scheduled jobs failed the last time it ran. "
        "Its name is on this check's line in the output of sudo tvgw verify.",
        "Nothing on the TV. What the job keeps up stops being kept up: the daily brief, the copies of "
        "the record, the lists, or the hourly judging of a block the gateway made on its own.",
        "See why with journalctl -u <name> -n 20, then run it again with sudo systemctl start <name>.",
    ),
    "disk": (
        "The disk where the gateway keeps its record is nearly full, or it can no longer be written to.",
        "Nothing on the TV at first. When the disk is full, the record and the daily brief stop.",
        "Run sudo tvgw doctor, which can delete old recordings and old copies of the record. "
        "If the disk cannot be written to at all, the memory card or disk may be failing.",
    ),
    "clock_synced": (
        "This computer's clock is not set from the internet, so it may be wrong.",
        "The TV may lose its lookups: with a wrong clock the gateway cannot check its secure connections. "
        "The brief's times may be off.",
        "Check that the gateway is online: the clock sets itself within a few minutes once it is. "
        "Then check again with sudo tvgw verify.",
    ),
    "store_backup": (
        "The daily copy of the gateway's record is missing, old, or failed its check.",
        "Nothing on the TV. Without a recent copy, a failing disk would take the record with it.",
        "Run sudo tvgw backup, and read what it prints. If it says the copy did not pass its check, "
        "the record itself may be damaged: ask for help on the project's issue tracker.",
    ),
    "ingest_fresh": (
        "The gateway has not added the TV's recent traffic to its record for a while.",
        "Nothing on the TV. The daily brief is missing the latest hours.",
        "Run sudo tvgw ingest, and read any error it prints. "
        "Then make sure the hourly job runs with sudo systemctl enable --now tvgw-analyze.timer.",
    ),
    "uplink_ipv4": (
        "This computer's connection to your router has no address of the older kind (IPv4), "
        "the only kind the gateway passes on.",
        "The TV has no internet.",
        "Check that the gateway is connected to your router, by its cable or its Wi-Fi. "
        "If your router gives out only the newer kind of address, the gateway cannot work with it yet.",
    ),
    # (decision 114) a WARN the first time; of FAIL level, held while the check is new, the second in a row
    "uplink_router": (
        "Your router did not answer this computer, though this computer's connection to it is up.",
        "The TV has no internet.",
        "Restart your router. If the TV is still offline after that, restart the gateway.",
    ),
    "wan_gateway": (
        "The gateway's note of your router's address does not match the router this computer uses, "
        "or the TV's way out to the router is missing.",
        "The TV may lose the internet, at once or the next time the gateway sets its rules.",
        "Run sudo tvgw-apply. If the warning stays, your router's address changed, as it can with a new "
        "router. Run sudo tvgw setup. When it asks for the home router's address, "
        "type the address of your router's settings page.",
    ),
    "forward_policy": (
        "Another firewall on this computer, such as ufw or Docker's, "
        "blocks the traffic this computer passes on.",
        "If it does not let the TV's traffic through, the TV has no internet. "
        "A warning means it lets the TV's traffic through.",
        "Run sudo tvgw doctor, which says what to change in that firewall. "
        "The gateway does not change another firewall itself.",
    ),
    "input_policy": (
        "Another firewall on this computer, such as ufw, blocks requests to this computer.",
        "If it blocks the TV's requests for its address or its lookups, the TV has no internet. "
        "A warning means it lets them through.",
        "Run sudo tvgw doctor, which says what to open in that firewall. "
        "The gateway does not change another firewall itself.",
    ),
    "tv_port_neighbours": (
        "A device other than the TV answered on the gateway's port for the TV.",
        "Nothing on the TV. If a cable there leads to your home network, "
        "phones and laptops may get addresses from the gateway and lose their internet.",
        "Make sure only the TV's cable is in the gateway's port for the TV. "
        "If you replaced the TV, run sudo tvgw setup.",
    ),
    # (uplink quality) the last hour of the gateway's own link to the router; a warning at most
    "uplink_quality": (
        "This computer's connection to your router was weak, or it dropped, in the last hour.",
        "Streams on the TV may buffer, or stop for a moment. With the TV off, nothing.",
        "Move the gateway closer to your router, or connect it to the router by cable. "
        "If the connection keeps dropping, restart the router. "
        "To see the figures day by day, run sudo tvgw uplink.",
    ),
    # (updates) design decision 77: a warning at most
    "updates": (
        "Updates for the gateway are waiting too long,"
        " or the way it installs them is not set up as tvgw sets it.",
        "Nothing on the TV. A gateway without its security updates is easier to break into.",
        "Run sudo tvgw updates, which says what is waiting and why. To install it now, while nobody is"
        " watching the TV, run sudo tvgw updates --now.",
    ),
    # (reliability) the gateway's own hardware, from its samples
    "gateway_health": (
        "The gateway's own hardware reported trouble in the last day: it slowed itself down for low power "
        "or heat, a disk in it reported read or write errors, or a USB device kept resetting.",
        "Apps on the TV may be slow, or lose their connection for a moment. "
        "Errors on the card that holds the record can stop the record and the gateway with it.",
        "Run sudo tvgw doctor, which says what was found. For low power, use the power supply made for this "
        "computer. For heat, give it air or a fan. For errors on the card, copy the record to another "
        "computer and replace the card. For another disk, unplug it if you can spare it.",
    ),
    # (reliability) the refusal that keeps the TV's server names visible, and the apps it could break
    "quic_fallback": (
        "An app on the TV kept trying a kind of connection the gateway refuses, "
        "and never switched to the kind the gateway lets through.",
        "That app may not start or play, or may take longer to.",
        "Run sudo tvgw report --since 7d, which names the service. "
        "If an app on the TV stopped working, report it on the project's issue tracker with that name.",
    ),
    # (reliability) platform readiness before a kernel upgrade
    "iptables_legacy": (
        "A program on this computer still uses the older Linux firewall system, "
        "which newer Linux kernels may no longer include.",
        "Nothing today. After a system update to such a kernel, that program's own rules stop: "
        "for a VPN app, possibly the part that keeps traffic inside the tunnel.",
        "Before the next system update, find the program: often a VPN app or a container tool. "
        "Ask its maker how to move it to the newer firewall system. The gateway itself does not use the "
        "older one.",
    ),
    # (probe) the test from the TV's position; present only in the recorded run of a gateway with TV_PROBE=on
    "tv_probe": (
        "The gateway's own test did not pass. A test client beside the TV's port, which is not the TV, "
        "found the gateway's path for the TV broken at one step, or was not refused where it must be. "
        "As a warning that says unknown, the test could not tell, for example while your internet was down.",
        "If the test failed, the TV may have no internet, or one of the walls around it is open.",
        "Run sudo tvgw probe. It says which step fails. Then run sudo tvgw verify, "
        "and follow the fix of any check that fails there. "
        "If your home internet was down, wait until it is back, then check again with sudo tvgw probe.",
    ),
}
# plain sentence -> the checks it stands for, in the order setup prints them (design 4.4). A check in
# no group would vanish from setup's summary, so the test above fails on one
GROUPS: dict[str, tuple[str, ...]] = {
    "the TV's cable leads to the internet only through this computer": (
        "ruleset",
        "ruleset_unchanged",
        "applied_current",
        "apply_held",  # (revert)
        "forwarding",
        "ipv6_off",
        "ipv6_guard",
        "tv_route",
        "gw_reply_route",
        "policy_rule",
        "guard_present",
        "guard_quiet",
        "cotenants_denied",
        "listeners",  # (decision 129)
        "home_wall",  # (decision 140)
        "dnsmasq_caps",
        "web",  # (web)
        "cast",  # (cast)
        "forward_policy",  # (depth)
        "input_policy",
        "tv_port_neighbours",
        "tv_probe",  # (probe)
        "quic_fallback",  # (reliability)
    ),
    "the TV's lookups go through the filter": (
        "vpn_dnat_idle",
        "resolver_rewrite",
        "resolver_must_allow",
        "list_sentinels",
        "doh4_loaded",
        "doh4_fresh",
        "doh4_held",  # (listguard)
        "adguard_version",
        "adguard_pinned",
        "dnsgate",
        "dnsgate_inpath",  # (inpath)
        "names_tap",  # (namebound)
    ),
    # (attention) attention; (bounds) tv_side_others
    "recording what the TV does": ("capture", "flowlog_events", "tv_side_others", "attention"),
    "every service is running": (
        "services",
        "store_version",  # (reliability)
        "jobs",  # (decision 92)
        "disk",  # (depth)
        "clock_synced",
        "store_backup",
        "ingest_fresh",
        "uplink_ipv4",
        "uplink_router",  # (decision 114)
        "wan_gateway",
        "gateway_health",  # (reliability)
        "iptables_legacy",
        "uplink_quality",  # (uplink quality)
        "updates",  # (updates)
    ),
    "the TV has no second way out": ("tv_paths",),
}
UNGROUPED = "other checks"  # by_group()'s heading for a check GROUPS does not name
# the checks that can fail for a few minutes after an install or a restart and then pass on their own:
# the blocklists and the DoH list still downloading, the services and the capture still starting, the
# flow log not yet listening. They are worth waiting on before a FAIL is reported (design 4.4); a FAIL of
# any other check is real at once
SETTLING = frozenset(
    {
        "list_sentinels",
        "doh4_loaded",
        "doh4_fresh",
        "services",
        "capture",
        "flowlog_events",
        "resolver_must_allow",
        # (decision 120) the same resolver, still starting: a boot's first verify found it not answering yet
        "resolver_rewrite",
    }
)


def by_group(r: Result) -> list[tuple[str, list[Check]]]:
    """The run's checks under GROUPS' sentences, in GROUPS' order and each group in run order; a group
    with no check in the run is left out. A check GROUPS does not name comes last under UNGROUPED, so a
    summary never hides it."""
    group = {name: sentence for sentence, names in GROUPS.items() for name in names}
    out: dict[str, list[Check]] = {}
    for sentence in (*GROUPS, UNGROUPED):
        members = [c for c in r.checks if group.get(c.name, UNGROUPED) == sentence]
        if members:
            out[sentence] = members
    return list(out.items())


def settling_failures(r: Result) -> list[str]:
    """The names of the run's failed checks that SETTLING says may still pass on their own, in run order."""
    return [c.name for c in r.checks if not c.ok and c.name in SETTLING]


# ---- the status file: the last run's verdict for readers without the store --------------------------
# One line, `ok <epoch> <checks run>`, `ok <epoch> <checks run> held <names>` (decision 92: a run that
# passed with findings held back as warnings) or `fail <epoch> <failed check names>`, mode 644. Check
# names only, never a detail: a detail can carry an interface, an address or a host name, and this file
# is readable by every account on the gateway. A WARN counts as passed, as in the exit status
STATUS = "/run/tvgw/status.txt"


def status_line(r: Result) -> str:
    """The run for `tvgw status`: `fail <t> <names>`, or `ok <t> <checks run>`, and (decision 92) after
    it `held <names>` when a passing run holds findings of FAIL level back (`Check.held`)."""
    failed = [c.name for c in r.checks if not c.ok]
    if failed:
        return f"fail {int(r.t)} {' '.join(failed)}\n"
    held_back = [c.name for c in r.checks if c.held]
    return f"ok {int(r.t)} {len(r.checks)}" + (f" held {' '.join(held_back)}" if held_back else "") + "\n"


def write_status(r: Result, path: str) -> None:
    """Replace `path` with the run's status line, whole (guard.write_atomic: a temporary file beside it,
    fsynced and renamed over it). Never raises: a status that cannot be written must not change verify's
    verdict. Root says why on stderr; any other account cannot replace root's file and says nothing, so
    an unprivileged `tvgw verify` leaves the last root run's status in place."""
    try:
        guard.write_atomic(path, status_line(r), 0o644)
    except OSError as e:
        if os.geteuid() == 0:
            print(f"tvgw verify: could not write {path}: {e}", file=sys.stderr)
