"""The deploy tree as a system: contracts between files that only the live gateway used to check.

Nothing under deploy/ runs in CI, so the first run of a changed heredoc, unit or workflow was on
the production gateway. These read the files as text: shell syntax, the rule text three consumers
match on (`queries.FW_LINES` has its own test in test_fw_lines.py), the start timeout every oneshot
needs, the workflow's shape, the one rsync list, and the defaults `tvgw-apply` and `config.Settings`
must share."""

import ast
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from conftest import ROOT, UNITS

from tvgw import config, verify

APPLY = (ROOT / "deploy" / "nftables" / "tvgw-apply").read_text()
SCRIPTS = (
    "deploy/install.sh",
    "deploy/sync-install.sh",
    "deploy/nftables/tvgw-apply",
    "deploy/bin/tvgw-analyze",
    "deploy/bin/tvgw-doh-update",
    "deploy/networkmanager/90-tvgw-dispatcher",
)
ONESHOT = sorted(p.name for p in UNITS.glob("*.service") if "Type=oneshot" in p.read_text().splitlines())


def hardware_literal(name: str):
    """A module-level literal of tests/hardware/test_gateway.py, which cannot be imported here: it
    skips itself off the gateway."""
    tree = ast.parse((ROOT / "tests" / "hardware" / "test_gateway.py").read_text())
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == name for t in node.targets
        ):
            return ast.literal_eval(node.value)
    raise AssertionError(f"{name} is not a module-level literal of the hardware suite")


@pytest.mark.parametrize("script", SCRIPTS)
def test_shell_syntax(script):
    """`-n` with the shell the shebang names; on ubuntu-latest `sh` is dash, which parses the
    dispatcher as the POSIX script it must be."""
    path = ROOT / script
    shell = Path(path.read_text().splitlines()[0].removeprefix("#!").split()[0]).name
    exe = shutil.which(shell)
    if exe is None:
        pytest.skip(f"{shell} is not installed here")
    out = subprocess.run([exe, "-n", str(path)], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr


def make_list(name: str) -> list[str]:
    """A Makefile variable's words, with its continued lines joined."""
    text = (ROOT / "Makefile").read_text().replace("\\\n", " ")
    (value,) = re.findall(rf"^{name} :?= (.*)$", text, re.M)
    return value.split()


def test_every_posix_script_is_shellchecked_by_the_gate():
    """`make gate` runs `shellcheck -s sh` over SH_PATHS when shellcheck is installed (it is on CI's
    runners). The maintainer scripts, the dispatcher and the installer run under dash on a gateway, where
    a bashism is a failure at install time, and so does the container tier's DHCP hook, inside the TV's
    namespace; a new one is listed or this fails."""
    listed = make_list("SH_PATHS")
    found = sorted(
        str(path.relative_to(ROOT))
        for top in ("deploy", "packaging", "tests/container")
        for path in (ROOT / top).rglob("*")
        if path.is_file() and path.read_bytes()[:10] == b"#!/bin/sh\n"
    )
    assert found and sorted(listed) == found
    assert "shellcheck -s sh -S warning $(SH_PATHS)" in (ROOT / "Makefile").read_text()


def test_the_key_rules_verify_looks_for_are_in_the_script():
    """verify.KEY_RULES are substrings of the live listing; the script spells the gateway address
    $TV_ADDR. A reworded rule fails here, not on the gateway ten minutes after the deploy."""
    for needle in (*verify.KEY_RULES, *verify.QUIC_RULE):
        assert needle.replace("GW_IP", "$TV_ADDR") in APPLY, needle


def test_the_ipv6_guard_verify_looks_for_is_the_scripts_wire_drop():
    assert f'ether type ip6 counter drop comment "{verify.IPV6_GUARD}"' in APPLY


def test_the_key_rules_the_hardware_suite_looks_for_are_in_the_script():
    for needle in hardware_literal("KEY_RULES"):
        assert needle.replace("10.10.10.1", "$TV_ADDR") in APPLY, needle


def test_the_hardware_suite_compares_files_that_exist():
    """A renamed deploy file would otherwise fail its byte comparison only after the deploy."""
    for source, installed in hardware_literal("INSTALLED").items():
        assert (ROOT / source).is_file(), source
        assert installed.startswith("/"), installed
    for template in (
        "dnsmasq/tvgw.conf.template",
        "nginx/tvgw-gfts.conf",
        "nginx/stream.conf",
        "networkmanager/90-tvgw.conf",
    ):
        assert (ROOT / "deploy" / template).is_file(), template


@pytest.mark.parametrize("unit", ONESHOT)
def test_every_oneshot_unit_has_a_start_timeout(unit):
    """A oneshot has no start timeout by default: a hung tvgw-apply at boot would hold
    multi-user.target and dnsmasq for ever, and a hung verify would end the 10-minute snapshots."""
    assert any(line.startswith("TimeoutStartSec=") for line in (UNITS / unit).read_text().splitlines()), unit


def test_the_oneshot_list_is_what_the_tree_holds():
    assert ONESHOT == [
        "tvgw-act@.service",  # (web)
        "tvgw-analyst-weekly.service",
        "tvgw-analyst.service",
        "tvgw-analyze.service",
        "tvgw-backup.service",
        "tvgw-cast.service",  # (cast)
        "tvgw-doh-update.service",
        "tvgw-guard.service",  # (guard)
        "tvgw-heal.service",  # (heal)
        "tvgw-home-refresh.service",  # (home)
        "tvgw-home.service",  # (home)
        "tvgw-pause-fallback.service",  # (pause)
        "tvgw-prune.service",
        "tvgw-update-boot.service",  # (updates)
        "tvgw-update.service",
        "tvgw-verify.service",
        "tvgw-vpnseal.service",  # (reliability)
        "tvgw-walls.service",  # (ports)
        "tvgw-watch.service",  # (watch)
        "tvgw.service",
    ]


# ---- (sandbox) the units that ran as root with no sandbox line (design decision 122) ------------------

# a line of a unit's sandbox: who its processes are, what they may hold, call, see, reach and write, and
# the memory and file modes they get (StateDirectory= and RuntimeDirectory= are a unit's own directories)
SANDBOX_LINE = re.compile(
    r"^(User|Group|DynamicUser|AmbientCapabilities|CapabilityBoundingSet|NoNewPrivileges|Private\w+|"
    r"ProcSubset|Protect\w+|Restrict\w+|LockPersonality|MemoryDenyWriteExecute|SystemCall\w+|IPAddress\w+|"
    r"SocketBind\w+|Device\w+|ReadWritePaths|ReadOnlyPaths|InaccessiblePaths|MemoryMax|UMask)=(.*)$"
)


def sandbox(unit: str) -> dict[str, str]:
    """The unit's sandbox lines, by key; none of these units gives a key twice."""
    lines = (UNITS / unit).read_text(encoding="utf-8").splitlines()
    found = [m.groups() for line in lines if (m := SANDBOX_LINE.match(line))]
    assert len(dict(found)) == len(found), f"{unit} gives a sandbox key twice"
    return dict(found)


# the sandbox prune, flowlog and guard start from: what the threat lists' downloader held (design decision
# 141 removed it), which needed no capability, no write path and only sockets to the internet
MODEL = {
    "CapabilityBoundingSet": "",
    "NoNewPrivileges": "yes",
    "PrivateTmp": "yes",
    "PrivateDevices": "yes",
    "ProtectHome": "yes",
    "ProtectSystem": "strict",
    "ProtectProc": "invisible",
    "ProtectKernelTunables": "yes",
    "ProtectKernelModules": "yes",
    "ProtectKernelLogs": "yes",
    "ProtectControlGroups": "yes",
    "ProtectHostname": "yes",
    "ProtectClock": "yes",
    "RestrictRealtime": "yes",
    "RestrictNamespaces": "yes",
    "RestrictSUIDSGID": "yes",
    "LockPersonality": "yes",
    "RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6",
    "SystemCallArchitectures": "native",
    "SystemCallFilter": "@system-service",
    "SystemCallErrorNumber": "EPERM",
    "MemoryMax": "128M",
    "UMask": "0027",
}
STATE = config.Settings().state_dir
# the sandbox the six jobs over the record start from (design decision 150): MODEL's, which writes the state
# directory and may map no memory both writable and executable. No ProtectProc= and no MemoryMax=
RECORD = {
    **{key: value for key, value in MODEL.items() if key not in ("ProtectProc", "MemoryMax")},
    "ReadWritePaths": STATE,
    "MemoryDenyWriteExecute": "yes",
}
ANALYST: dict[str, tuple[str | None, str]] = {
    "CapabilityBoundingSet": (
        "CAP_CHOWN CAP_DAC_OVERRIDE",
        "AdGuard Home's settings stay its own user's (design decision 165), and its directory, and the owner's"
        " rules file, may be another account's",
    ),
    "ReadWritePaths": (
        f"{STATE} {Path(config.Settings().adguard_yaml).parent}",
        "the store and the gateway's own blocks, and AdGuard Home's config (design decision 157)",
    ),
    "ReadOnlyPaths": (
        "/run",
        "systemd 257 leaves it writable beside ProtectControlGroups= (design decision 164)",
    ),
    "SystemCallArchitectures": (
        None,
        "AdGuard Home's binary checks the config, whatever it was built for",
    ),
}
# the sandbox the five daemons on the packet path start from (design decision 154): MODEL's, which sees no
# more of /proc than processes, may map no memory both writable and executable, and reaches no address.
# With a /proc of its own a unit finds /run writable under ProtectSystem=strict (systemd 257), so /run is named
PACKET_PATH = {
    **MODEL,
    "ReadOnlyPaths": "/run",
    "ProcSubset": "pid",
    "MemoryDenyWriteExecute": "yes",
    "IPAddressDeny": "any",
}

NO_CAP = "it never had one, and the reference gateway's kernel would not show what one does"


def capture_departs(capability: str, takes: str, families: str) -> dict[str, tuple[str | None, str]]:
    """The two captures depart from PACKET_PATH alike, but for the source each reads its packets from."""
    given = (capability, f"{takes}, and dumpcap's account has only what the unit gives it")
    return {
        "User": ("tvgw-pcap", "dumpcap parses what the TV sent, and never as root"),
        "Group": ("nogroup", "the extractor, nobody, reads the files through it"),
        "CapabilityBoundingSet": given,
        "AmbientCapabilities": given,
        "ReadWritePaths": (config.Settings().pcap_dir, "the capture's ring"),
        "RestrictAddressFamilies": (families, f"{takes}; it lists the interfaces with the other two"),
        "MemoryMax": (None, NO_CAP),
    }


EARLY = "a mount or namespace of its own, which nothing shows to hold before local-fs.target"
# Where each unit's sandbox starts, and each line where it departs from that start: the value it holds
# instead (None: no such line) and the step of its work that decides it. A later tightening or loosening
# of any unit is a change to this table. tvgw-update and tvgw-update-boot stay bare: they run apt, replace
# AdGuard Home's binary and restart the computer.
SANDBOXES: dict[str, tuple[dict[str, str], dict[str, tuple[str | None, str]]]] = {
    "tvgw-prune.service": (
        MODEL,
        {
            "CapabilityBoundingSet": (
                "CAP_DAC_OVERRIDE CAP_SYS_PTRACE",
                "lists and deletes in tvgw-pcap's 2750 directory, lists the capture's /proc/<pid>/fd and"
                " reads where each descriptor points",
            ),
            "ReadWritePaths": (f"-{config.Settings().pcap_dir}", "the finished captures it deletes"),
            "ProtectProc": (None, "CAP_SYS_PTRACE sees every process past it, so it would hide nothing"),
            "RestrictAddressFamilies": ("none", "it opens no socket"),
        },
    ),
    "tvgw-flowlog.service": (
        MODEL,
        {
            "CapabilityBoundingSet": ("CAP_NET_ADMIN", "conntrack joins netfilter's event groups"),
            "ReadWritePaths": (str(Path(config.Settings().flows_log).parent), "the flow log it appends to"),
            "RestrictAddressFamilies": ("AF_NETLINK", "conntrack's event socket, and nothing else"),
        },
    ),
    "tvgw-guard.service": (
        MODEL,
        {
            "CapabilityBoundingSet": ("CAP_NET_ADMIN", "nft loads the table"),
            "RestrictAddressFamilies": (
                "AF_NETLINK AF_UNIX",
                "nft's netlink, and glibc's user and interface lookups",
            ),
            "PrivateTmp": (
                None,
                "orders a unit after systemd-tmpfiles-setup.service, so after local-fs.target",
            ),
            "ProtectSystem": (
                None,
                f"{EARLY}; and strict leaves /run read-only, where the listing makes /run/tvgw at boot, which no"
                " ReadWritePaths= can name before it exists",
            ),
            "ProtectHome": (None, EARLY),
            "PrivateDevices": (None, EARLY),
            "ProtectProc": (None, EARLY),
            "ProtectHostname": (None, EARLY),
            "ProtectKernelTunables": (None, EARLY),
            "ProtectKernelModules": (None, EARLY),
            "ProtectKernelLogs": (None, EARLY),
            "ProtectControlGroups": (None, EARLY),
            "MemoryMax": (None, "a cap that stopped the load would leave the computer open to the TV"),
            "UMask": (None, "guard.applied keeps the mode it had"),
        },
    ),
    # (home) the guard's sandbox line for line: one table loaded with CAP_NET_ADMIN, nothing written
    "tvgw-home.service": (sandbox("tvgw-guard.service"), {}),
    # (web) design decision 149: root for one pause or one allow, so the pause's hourly check and more
    "tvgw-act@.service": (
        MODEL,
        {
            "CapabilityBoundingSet": (
                "CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER",
                "the files it replaces keep their owner, group and mode",
            ),
            "ReadWritePaths": (
                "/var/lib/tvgw /opt/AdGuardHome /etc/tvgw",
                "the store, AdGuard Home's config and the owner's rules file",
            ),
            "SystemCallArchitectures": (
                None,
                "it runs AdGuard Home's binary, of whatever architecture it was installed for",
            ),
            "SocketBindDeny": ("any", "nothing it does listens"),
            "MemoryDenyWriteExecute": ("yes", "neither Python nor AdGuard Home's check of a config needs it"),
            "InaccessiblePaths": (
                "-/var/lib/tvgw/pcap -/var/lib/tvgw/backup -/var/lib/tvgw/probe -/var/lib/tvgw/reports"
                " -/var/lib/tvgw/lgtv-keys.sqlite -/etc/tvgw/claude.key -/etc/tvgw/adguard-admin"
                " -/etc/tvgw/web-key.pem -/etc/tvgw/web-password",
                "neither action reads a capture, a report or another service's secret",
            ),
            "MemoryMax": (
                None,
                "a run killed in the middle of an apply would leave the TV without its filter",
            ),
        },
    ),
    "tvgw-cast.service": (
        MODEL,
        {
            "ReadWritePaths": ("-/etc/avahi/services", "the announcement it writes for avahi"),
            "RestrictAddressFamilies": ("AF_UNIX AF_INET", "its one question to the TV, over IPv4"),
            "IPAddressDeny": ("any", "it reaches the TV alone, which install.sh's IPAddressAllow= names"),
        },
    ),
    # (sandbox) the firewall's apply, the check and the gateway's own fixes (design decision 164), from the
    # sandbox of the DoH refresh, which ends in the same apply
    "tvgw.service": (
        sandbox("tvgw-doh-update.service"),
        {
            "CapabilityBoundingSet": (
                "CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN CAP_SYS_MODULE CAP_SYS_PTRACE CAP_DAC_OVERRIDE",
                "the apply's and its probe's; the list whose group takes CAP_CHOWN is the refresh's",
            ),
            "ReadWritePaths": (
                f"-{STATE} /run",
                "the firewall loads, and the TV is not left dark, where the state directory is missing",
            ),
        },
    ),
    # (ports) the same apply as tvgw.service's (design decision 160)
    "tvgw-walls.service": (sandbox("tvgw.service"), {}),
    "tvgw-verify.service": (
        sandbox("tvgw.service"),
        {
            "CapabilityBoundingSet": (
                "CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN CAP_SYS_PTRACE CAP_DAC_OVERRIDE",
                "it applies nothing, so it loads no module",
            ),
            "ProtectKernelModules": ("yes", "it applies nothing, so it loads no module"),
            "SystemCallFilter": ("@system-service @mount", "`ip netns` mounts; it loads no module"),
            "PrivateDevices": (None, "vcgencmd asks a Raspberry Pi's firmware through a device"),
            "DevicePolicy": ("closed", "every real device but the firmware's stays out of reach"),
            "DeviceAllow": ("/dev/vcio rw", "vcgencmd asks a Raspberry Pi's firmware through it"),
            "SystemCallArchitectures": (
                None,
                "it runs AdGuard Home's binary and piactl, each of whatever architecture it was installed for",
            ),
            "MemoryDenyWriteExecute": (None, "nothing shows that piactl does without such memory"),
        },
    ),
    # (heal) the same checks and the same apply, for the checks that failed (design decision 156)
    "tvgw-heal.service": (
        sandbox("tvgw-verify.service"),
        {
            "CapabilityBoundingSet": (
                sandbox("tvgw.service")["CapabilityBoundingSet"] + " CAP_CHOWN",
                "the apply's modprobe, and AdGuard Home's settings given to the user it runs as",
            ),
            "ProtectKernelModules": (None, "it hides the modules from the apply's modprobe"),
            "SystemCallFilter": ("@system-service @mount @module", "the apply's modprobe loads"),
            "ReadWritePaths": (
                f"-{STATE} /run -{Path(config.Settings().adguard_yaml).parent} /etc/systemd/system"
                " -/etc/avahi/services",
                "its fixes write AdGuard Home's config and drop-in, and the announcement avahi reads",
            ),
        },
    ),
    # (home) what listens, and whose it is, and one table loaded: no apply, so less than tvgw-walls holds
    "tvgw-home-refresh.service": (
        RECORD,
        {
            "CapabilityBoundingSet": (
                "CAP_NET_ADMIN CAP_SYS_PTRACE CAP_DAC_READ_SEARCH",
                "nft loads the table, and ss names the program behind each socket, whoever's it is",
            ),
            "ReadWritePaths": (
                f"{STATE} -/run/tvgw",
                "home.used and the decision; the install lock and the table's listing",
            ),
            "ReadOnlyPaths": ANALYST["ReadOnlyPaths"],
            "RestrictAddressFamilies": ("AF_UNIX AF_NETLINK", "ss and nft ask the kernel over netlink"),
            "IPAddressDeny": ("any", "it reaches no address"),
        },
    ),
    # (sandbox) the six jobs that read what the TV sent (design decision 150)
    "tvgw-analyze.service": (
        RECORD,
        {
            "CapabilityBoundingSet": (
                "CAP_DAC_READ_SEARCH CAP_SYS_PTRACE CAP_CHOWN CAP_FSETID",
                "lists tvgw-pcap's directory and its /proc/<pid>/fd, reads where each descriptor points, and"
                " sets the group and the setgid bit of the reports' directories",
            ),
            "ReadWritePaths": (
                f"{STATE} /run/lock -/run/tvgw",
                "the store, the reports, the script's lock, and its request to tvgw-watch (design decision 158)",
            ),
            "RestrictSUIDSGID": (None, "`install -d -m 2750` sets the bit, and would end the run"),
        },
    ),
    "tvgw-analyst.service": (RECORD, ANALYST),
    "tvgw-analyst-weekly.service": (RECORD, ANALYST),
    "tvgw-watch.service": (  # (watch) it takes back what the analyst's units add
        RECORD,
        {
            **ANALYST,
            "ReadWritePaths": (
                f"{ANALYST['ReadWritePaths'][0]} -/run/tvgw",
                "what the analyst's units write, the place it stopped reading at, and the hourly job's request",
            ),
        },
    ),
    "tvgw-backup.service": (
        RECORD,
        {
            "RestrictAddressFamilies": ("none", "it opens no socket"),
            "PrivateNetwork": ("yes", "it opens no socket"),
        },
    ),
    "tvgw-pause-fallback.service": (
        RECORD,
        {
            "CapabilityBoundingSet": (
                "CAP_CHOWN CAP_DAC_OVERRIDE",
                "AdGuard Home's settings stay its own user's (design decision 165), and its directory may be"
                " another account's",
            ),
            "ReadWritePaths": (
                f"{STATE} {Path(config.Settings().adguard_yaml).parent}",
                "the store, and AdGuard Home's config",
            ),
            "SystemCallArchitectures": (
                None,
                "AdGuard Home's binary checks the config, whatever it was built for",
            ),
        },
    ),
    "tvgw-doh-update.service": (
        RECORD,
        {
            "CapabilityBoundingSet": (
                "CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN CAP_SYS_MODULE CAP_SYS_PTRACE CAP_CHOWN CAP_DAC_OVERRIDE",
                "the apply's nft, ip, sysctl and modprobe, its probe's ping and namespace, and the list's group",
            ),
            "ReadWritePaths": (f"{STATE} /run", "the apply's records and lock, and /run/netns"),
            "RestrictAddressFamilies": (
                "AF_UNIX AF_INET AF_INET6 AF_NETLINK",
                "the download, and the apply's nft, ip, probe and systemd-run",
            ),
            "RestrictNamespaces": ("net mnt", "`ip netns` makes the probe's namespace"),
            "SystemCallFilter": ("@system-service @mount @module", "`ip netns` mounts, and modprobe loads"),
            "ProtectKernelTunables": (None, "the apply sets the TV port's switches under /proc/sys"),
            "ProtectKernelModules": (None, "it hides the modules from modprobe, which ends the apply"),
            "UMask": (None, "the apply's records under /run/tvgw keep the mode every apply gives them"),
        },
    ),
    # (sandbox) the five daemons on the packet path (design decision 154)
    "tvgw-dnsgate.service": (
        PACKET_PATH,
        {
            "CapabilityBoundingSet": ("CAP_NET_RAW CAP_NET_ADMIN", "tcpdump's packet socket, and nft"),
            "AmbientCapabilities": ("CAP_NET_RAW CAP_NET_ADMIN", "tcpdump's packet socket, and nft"),
            "RestrictAddressFamilies": (
                "AF_PACKET AF_NETLINK AF_UNIX",
                "tcpdump's packets, nft's netlink, and glibc's user lookup",
            ),
        },
    ),
    "tvgw-names.service": (
        PACKET_PATH,
        {
            "CapabilityBoundingSet": (
                "CAP_NET_ADMIN CAP_DAC_READ_SEARCH",
                "it binds an NFLOG group, and reads the query log of AdGuard Home's own user",
            ),
            "AmbientCapabilities": ("CAP_NET_ADMIN", "it binds an NFLOG group"),
            "RestrictAddressFamilies": (
                "AF_INET AF_NETLINK AF_UNIX",
                "a question to the gateway's resolver, the log group, and systemd's notify socket",
            ),
            "IPAddressAllow": ("localhost", "the gateway's resolver is on 127.0.0.1"),
        },
    ),
    "tvgw-pcap.service": (
        PACKET_PATH,
        capture_departs("CAP_NET_RAW", "a packet socket", "AF_PACKET AF_NETLINK AF_INET"),
    ),
    "tvgw-pcap-headers.service": (
        PACKET_PATH,
        capture_departs("CAP_NET_ADMIN", "an NFLOG group", "AF_NETLINK AF_INET"),
    ),
    "tvgw-vpnseal.service": (
        PACKET_PATH,
        {
            "CapabilityBoundingSet": ("CAP_NET_ADMIN", "nft loads the table"),
            "ReadWritePaths": ("-/run/tvgw", "the hold's period file"),
            "RestrictAddressFamilies": ("AF_NETLINK AF_UNIX", "nft's netlink, and glibc's user lookups"),
            "ProcSubset": (None, "the tunnel is up when /proc/sys/net/ipv4/conf names it"),
            "MemoryMax": (None, NO_CAP),
        },
    ),
    "tvgw-update.service": ({}, {}),
    "tvgw-update-boot.service": ({}, {}),
}


def test_the_drop_in_that_takes_the_sandbox_out_takes_out_every_line_of_it():
    """install.sh writes it where the sandbox stops the firewall's apply: a line it left would stop it again."""
    assert set(sandbox("tvgw.service")) <= set(sandbox("unconfined.conf"))


@pytest.mark.parametrize("unit", sorted(SANDBOXES))
def test_each_unit_holds_where_its_sandbox_starts_less_only_what_its_work_needs(unit):
    """Until design decision 122 the first six of these ran as root with no sandbox line at all (the flow
    log had its umask). Each now holds its start with its departures and nothing else, and a departure
    that departs from nothing, or gives no reason, is a stale row of the table."""
    start, departs = SANDBOXES[unit]
    want = {**start, **{key: value for key, (value, _why) in departs.items()}}
    assert sandbox(unit) == {key: value for key, value in want.items() if value is not None}
    assert all(start.get(key) != value and why for key, (value, why) in departs.items())


def test_a_newer_push_replaces_only_the_older_run_of_the_same_job_and_pages_alone_run_none():
    """Each cell of the unit matrix is a group of its own: without the time zone in the group the two
    3.13 cells would cancel each other, and the same cell on two runners would too. The package build is one group per ref. A push of pages alone
    runs no unit tests, and no step hands the runner's environment to root. Nothing in CI deploys
    (design decision 83): test_supply_chain.py holds every job to GitHub's own runners."""
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())
    jobs = wf["jobs"]
    assert {name: job.get("concurrency") for name, job in jobs.items()} == {
        "test": {
            "group": "test-${{ github.ref }}-${{ matrix.python }}-${{ matrix.tz }}-${{ matrix.runner }}",
            "cancel-in-progress": True,
        },
        "deb-build": {"group": "deb-build-${{ github.ref }}", "cancel-in-progress": True},
        "mutation": None,
    }
    assert "**/*.md" in wf[True]["push"]["paths-ignore"]  # PyYAML reads the `on` key as the boolean True
    runs = [step.get("run", "") for job in jobs.values() for step in job["steps"]]
    assert not any("sudo -E" in run for run in runs), "the runner's whole environment handed to root"


def test_both_deploy_paths_use_the_one_rsync_exclude_list():
    assert "--exclude-from=deploy/rsync.exclude" in (ROOT / "Makefile").read_text()  # to the staging copy
    assert '--exclude-from="$SRC/deploy/rsync.exclude"' in (ROOT / "deploy" / "sync-install.sh").read_text()
    assert {".git", "*.db"} <= set((ROOT / "deploy" / "rsync.exclude").read_text().split())


def test_the_rsync_list_leaves_out_everything_git_ignores():
    """`make deploy` copies the working tree, so what git ignores is local: a virtualenv, pcaps and logs,
    the site settings in deploy/local/ (the TV's MAC and LAN addresses), .pi, the store copies in
    backups/. Left off this list, each went to /opt/tvgw/src with the workstation's modes."""
    rsync = {line.rstrip("/") for line in (ROOT / "deploy" / "rsync.exclude").read_text().split()}
    for line in (ROOT / ".gitignore").read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            assert line.strip().rstrip("/") in rsync, line


def test_every_deploy_and_suite_run_holds_the_install_lock():
    """The lock lived inside install.sh, after the tree had already been rsynced into /opt/tvgw/src, and
    was released before a suite ran from that tree: two deploys could mix two trees, and one during the
    suite left a pass certifying a commit that was not what was tested. Only sync-install.sh writes
    /opt/tvgw/src, and it holds the lock through install.sh and whatever command follows it; `make
    hardware` takes the same lock. No workflow deploys (design decision 83), so the Makefile's two
    targets are every route."""
    make = (ROOT / "Makefile").read_text()
    assert "ssh $(PI) 'sudo tvgw-deploy/deploy/sync-install.sh'" in make
    assert "sudo flock -w 600 /run/tvgw/install.lock /opt/tvgw-venv/bin/python -m pytest -m hardware" in make
    assert "/opt/tvgw/src/\n" not in make and ":/opt/tvgw/src" not in make, "an rsync outside the lock"
    for path in sorted((ROOT / ".github" / "workflows").glob("*.y*ml")):
        text = path.read_text(encoding="utf-8")
        assert "/opt/tvgw/src" not in text and "tvgw-deploy" not in text, (
            f"{path.name} reaches a gateway's tree"
        )


def test_the_example_conf_reads_the_same_in_the_shell_and_in_python():
    """install.sh, tvgw-apply and tvgw-doh-update source the conf under `set -eu`. An unquoted
    `ANALYST_WEEKLY_SCHEDULE=Mon 04:10` ran `04:10` as a command, so a fresh install stopped at the
    line that reads the settings while config.load, which took the value whole, passed."""
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is not installed here")
    example = ROOT / "deploy" / "tvgw.conf.example"
    conf = config.parse_conf(example.read_text())
    script = '. "$1"; shift; for k; do printf "%s=%s\\n" "$k" "${!k}"; done'
    out = subprocess.run([bash, "-euc", script, "_", str(example), *conf], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert dict(line.split("=", 1) for line in out.stdout.splitlines()) == conf


def test_apply_defaults_and_choices_are_those_of_settings():
    """tvgw-apply defaults a missing switch (`${KEY:=value}`) and checks it with an exact `case`;
    config.load must accept exactly the same values, or apply and verify disagree about the gateway."""
    defaults = dict(re.findall(r"\$\{([A-Z_]+):=([^}]*)\}", APPLY))
    assert {"UPLINK", "WAN_IF", "BLOCK_QUIC", "STRICT_PORTS"} <= set(defaults)
    s = config.Settings()
    for key, value in defaults.items():
        if key in config.CONF_KEYS:
            assert value == str(getattr(s, config.CONF_KEYS[key])), key
    arms = re.findall(r"^\s*([a-z]+(?: \| [a-z]+)*)\)", APPLY, re.M)  # "yes | no", "direct", "vpn"
    named = {value for arm in arms for value in arm.split(" | ")}
    for key, allowed in config.CHOICES.items():
        assert set(allowed) <= named, f"{key}: {allowed} vs the script's case arms {sorted(named)}"


DEFAULT = re.compile(r"\$\{([A-Z][A-Z0-9_]*):=([^}]*)\}")  # `${KEY:=value}`, the shell's default


@pytest.mark.parametrize("script", SCRIPTS)
def test_every_script_defaults_a_setting_as_settings_does(script):
    """A script that defaults a key `config.Settings` reads must default it to the same value, or the
    shell and Python disagree about a file without it (install.sh's own defaults were checked only for
    the TV side)."""
    s = config.Settings()
    for key, value in DEFAULT.findall((ROOT / script).read_text()):
        if key in config.CONF_KEYS:
            assert value == str(getattr(s, config.CONF_KEYS[key])), f"{script}: {key}"


@pytest.mark.parametrize(
    ("conf", "said"),
    [
        ("STATE_DIR=/var/lib/tvgw\nDB_PATH=/var/lib/tvgw/tvgw.db\nREPORTS_DIR=\n", []),
        ("", []),
        (
            "STATE_DIR=/srv/tvgw\nDB_PATH=/srv/tvgw/t.db\n",
            [
                "STATE_DIR=/srv/tvgw in /etc/tvgw/tvgw.conf is no longer read: tvgw keeps the state directory"
                " in /var/lib/tvgw, where the units and scripts always had it. Remove the line.",
                "DB_PATH=/srv/tvgw/t.db in /etc/tvgw/tvgw.conf is no longer read: tvgw keeps the store in"
                " /var/lib/tvgw/tvgw.db, where the units and scripts always had it. Remove the line.",
            ],
        ),
    ],
)
def test_install_says_once_for_each_path_a_conf_still_moves_and_stops_for_none(conf, said, tmp_path):
    """The three paths stopped being settings (decision 145): a conf that holds one elsewhere is told so
    by install.sh as a warning, and a conf at the default or without the line hears nothing."""
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is not installed here")
    text = (ROOT / "deploy" / "install.sh").read_text()
    start = text.index("moved_path() {")
    end = text.index("moved_path REPORTS_DIR")
    body = text[start : text.index("\n", end) + 1]
    (tmp_path / "tvgw.conf").write_text(conf)
    script = f'set -euo pipefail\n. "$1"\n{body}'
    out = subprocess.run(
        [bash, "-c", script, "_", str(tmp_path / "tvgw.conf")], capture_output=True, text=True
    )
    assert out.returncode == 0, out.stderr
    assert out.stderr.splitlines() == [f"tvgw: WARNING: {line}" for line in said]


def test_every_action_is_pinned_by_commit_with_its_version_named():
    import re

    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    uses = [line.strip() for line in text.splitlines() if "uses:" in line]
    assert uses, "no actions in the workflow?"
    for line in uses:
        # `owner/repo`, or `owner/repo/path` for an action in a sub-folder of its repository; a step's
        # `uses:` is a list item only when it is the step's first key
        assert re.fullmatch(r"(- )?uses: [\w.-]+/[\w.-]+(/[\w./-]+)?@[0-9a-f]{40} # v\d+\.\d+\.\d+", line), (
            line
        )
    assert (ROOT / ".github" / "dependabot.yml").exists()


def test_the_apply_never_churns_a_policy_route_that_is_already_right():
    """Deleting and re-adding rule 60, or replacing an unchanged table-100 route, destroyed the conntrack
    entry of a connection with data in flight at every DHCP renewal and DoH refresh (2026-10-30,
    reproduced with a client namespace). The script compares before it touches either."""
    text = (ROOT / "deploy" / "nftables" / "tvgw-apply").read_text()
    # every delete of the rule sits inside the mismatch branch of the comparison, never ahead of it
    assert (
        text.index("want_rule=") < text.index('case "$have_rule" in') < text.index("ip rule del priority 60")
    )
    assert 'want_rule="from $TV_NET lookup $RT_TABLE"' in text
    # (uplink) the router WAN_GW_MODE resolved (wan_router): WAN_GW itself unless the mode is auto
    assert 'want_route="default via $WAN_GW_USED dev $WAN_IF"' in text
    assert text.index("want_rule=") < text.index("ip rule add priority 60")
    routing = text[text.index("# Policy routing: in direct mode") :]
    assert routing.index("want_route=") < routing.index("ip route replace default")
    # (revert) a held apply writes no route of its own: it hands restore_state, which compares each route
    # before it writes one, last-good's table 100 with the router auto reads now (held_table100)
    held = text[text.index("held_table100() {") : text.index("\nHOLD=no ")]
    assert "ip route" not in held
    assert 'restore_state "$LAST_GOOD" "$LAST_GOOD/table100.now"' in held
    # the TV subnet in table 100 (design decision 49), compared the same way before it is written
    assert 'want_net="$TV_NET dev $TV_IF scope link src $GW_IP"' in text
    assert '"$want_net" | "$want_net "*) ;;' in text
    assert (
        text.index("want_net=")
        < text.index('case "$have_net" in')
        < text.index('ip route replace "$TV_NET" dev "$TV_IF" scope link src "$GW_IP" table "$RT_TABLE" ||')
    )
