"""`tvgw verify` against a scripted gateway: every command and file is faked, nothing touches the host."""

import dataclasses
import json
import os
import sqlite3
import time

import pytest
from conftest import NOW, pin_paths, plan, statements

from tvgw import config, db, dnsq, flowlog, guard, health, ingest, inpath, probe, queries, updates, verify
from tvgw.config import Settings


def no_kernel_lines(since):
    return []  # the DNS gate's kernel log: nothing, unless a test says otherwise


S = Settings(tv_ip="10.10.10.17", gw_ip="10.10.10.1", wan_if="wlan0", uplink="direct", block_quic="yes")
DOH4 = f"{S.state_dir}/doh4.txt"

RULESET = """table inet tvgw {
	chain ct_events {
		iifname "eth0" ip saddr 10.10.10.0/24 ct state new ct event set destroy comment "flow log: TV connections only"
	}
	chain pre_nat {
		iifname "eth0" ip daddr != 10.10.10.1 udp dport 53 counter dnat ip to 10.10.10.1:53 comment "TV DNS aimed elsewhere -> AdGuard"
	}
	chain forward { ct state invalid counter drop comment "invalid: would leave un-NATed" }
	chain tv_out {
		ip daddr @lan4 counter drop comment "TV may not reach the home LAN"
		meta l4proto { tcp, udp } th dport { 784, 853, 8853 } counter reject comment "DoT/DoQ"
		udp dport 443 counter reject comment "QUIC: force TCP+TLS so SNI is visible"
		tcp dport 443 ip daddr @doh4 counter reject with tcp reset comment "DoH resolvers"
	}
	chain post_nat { oifname "wlan0" ip saddr 10.10.10.0/24 masquerade }
}
"""
TABLE_JSON = json.dumps(
    {
        "nftables": [
            {"metainfo": {}},
            {"table": {"family": "inet", "name": "tvgw"}},
            {
                "rule": {
                    "chain": "tv_out",
                    "comment": "DoT/DoQ",
                    "expr": [{"match": {}}, {"counter": {"packets": 12, "bytes": 960}}, {"reject": None}],
                }
            },
            {
                "rule": {
                    "chain": "tv_out",
                    "comment": "QUIC: force TCP+TLS so SNI is visible",
                    "expr": [{"counter": {"packets": 3, "bytes": 300}}],
                }
            },
            {
                "rule": {
                    "chain": "tv_out",
                    "expr": [{"counter": {"packets": 99, "bytes": 1}}, {"accept": None}],
                }
            },  # no comment: not recorded
        ]
    }
)
RULESET_JSON = json.dumps(
    {
        "nftables": [
            {
                "rule": {
                    "family": "ip",
                    "table": "nat",
                    "chain": "piavpn.r.80.fwdSplitDNS",
                    "expr": [{"counter": {"packets": 0, "bytes": 0}}],
                }
            },
            {
                "rule": {
                    "family": "ip",
                    "table": "nat",
                    "chain": "piavpn.r.80.fwdSplitDNS",
                    "expr": [{"counter": {"packets": 0, "bytes": 0}}],
                }
            },
        ]
    }
)
NETDEV_JSON = json.dumps(
    {
        "nftables": [
            {"table": {"family": "netdev", "name": "tvgw_l2"}},
            {
                "rule": {
                    "family": "netdev",
                    "table": "tvgw_l2",
                    "chain": "in",
                    "comment": "no IPv6 from the TV",
                    "expr": [{"match": {}}, {"counter": {"packets": 5, "bytes": 430}}, {"drop": None}],
                }
            },
        ]
    }
)
DOH_JSON = json.dumps({"nftables": [{"set": {"name": "doh4", "elem": [f"1.0.0.{i}" for i in range(60)]}}]})
GATE_TABLE = """table inet tvgw_gate {
	set resolved4 {
		type ipv4_addr
		flags timeout
		size 65536
	}
	chain forward {
		type filter hook forward priority filter - 5; policy accept;
		iifname "eth0" ip saddr 10.10.10.0/24 ct state new ip daddr != 10.10.10.1 ip daddr != @resolved4 counter packets 0 bytes 0 limit rate 6/minute log prefix "tvgw-gate: " comment "TV to an address DNS never returned"
	}
}
"""
# (inpath) inet tvgw_gate as nft lists it after an apply with DNSGATE_FILL=inpath, the filler live
INPATH_TABLE = (
    GATE_TABLE[: GATE_TABLE.rindex("}")]
    + """	set resolved4_inpath {
		type ipv4_addr
		size 65536
		flags timeout
	}
	set inpath_live {
		type inet_service
		elements = { 53 }
	}
	chain answers {
		type filter hook output priority filter + 5; policy accept;
		oifname "eth0" ip daddr 10.10.10.0/24 udp sport @inpath_live counter packets 41 bytes 4100 queue flags bypass to 53053 comment "in-path: UDP answers offered to the filler"
		oifname "eth0" ip daddr 10.10.10.0/24 tcp sport @inpath_live tcp flags & (syn | rst) == 0 counter packets 1 bytes 90 queue flags bypass to 53053 comment "in-path: TCP answers offered to the filler"
	}
	chain forward_inpath {
		type filter hook forward priority filter - 4; policy accept;
		iifname "eth0" ip saddr 10.10.10.0/24 ct state new ip daddr != 10.10.10.1 ip daddr != @resolved4_inpath counter packets 2 bytes 120 limit rate 6/minute log prefix "tvgw-inpath: " comment "in-path: TV to an address the filler never added"
	}
}
"""
)
GATE_SET_JSON = json.dumps(
    {
        "nftables": [
            {"metainfo": {"version": "1.1.3"}},
            {
                "set": {
                    "family": "inet",
                    "name": "resolved4",
                    "table": "tvgw_gate",
                    "type": "ipv4_addr",
                    "flags": ["timeout"],
                    "elem": [
                        {"elem": {"val": f"203.0.113.{i}", "timeout": 86400, "expires": 1000}}
                        for i in range(3)
                    ],
                }
            },
        ]
    }
)


# (guard) the guard table as `nft -s list` prints it, and its counters as `nft -j list` does
GUARD_LISTING = """table inet tvgw_guard {
	chain input {
		type filter hook input priority filter + 10; policy accept;
		iifname != "eth0" accept
		ip saddr != { 0.0.0.0, 10.10.10.0/24 } counter drop comment "guard: spoofed source"
		ip daddr != 10.10.10.1 counter drop comment "guard: the gateway address only (weak host)"
		counter drop comment "guard: TV may not reach other Pi services"
	}
	chain forward {
		type filter hook forward priority filter + 10; policy accept;
		iifname "eth0" ip daddr { 10.0.0.0/8 } counter drop comment "guard: TV never to the LAN"
	}
	chain output {
		type filter hook output priority filter + 10; policy accept;
		oifname "eth0" ip daddr 10.10.10.0/24 tcp dport { 3000, 3001 } meta skuid != 0 counter drop comment "guard: TV API from root only"
	}
}
"""


def guard_json(final: int = 0) -> str:
    rules = (("guard: spoofed source", 1), (guard.FINAL_DROP, final))
    return json.dumps(
        {
            "nftables": [
                {"table": {"family": "inet", "name": "tvgw_guard"}},
                *(
                    {
                        "rule": {
                            "chain": "input",
                            "comment": c,
                            "expr": [{"counter": {"packets": n, "bytes": 0}}, {"drop": None}],
                        }
                    }
                    for c, n in rules
                ),
            ]
        }
    )


# the default list and (decision 129) the torrent client's plain units guard.ALWAYS adds; its template's
# instances are asked for with list-units, which finds none here
PLAIN_COTENANTS = [u for u in guard.wanted_units(config.co_tenants(S.co_tenant_units)) if not u.endswith("@")]
COTENANT_NAMES = [
    *(f"{u}.service" for u in PLAIN_COTENANTS),
    *(f"{u}.socket" for u in PLAIN_COTENANTS),
    verify.WEB_UNIT,  # (web) the page's own filter is read beside the co-tenants'
]
SHOW = (
    "systemctl",
    "show",
    *("-p", "Id", "-p", "LoadState", "-p", "ActiveState", "-p", "IPAddressDeny", "-p", "IPAddressAllow"),
    # (decision 129) whether each running one is kept out of tvgw's files yet
    *("-p", "SubState", "-p", "User", "-p", "InaccessiblePaths", "-p", "NoNewPrivileges"),
    *("-p", "ExecMainStartTimestampMonotonic", "--"),
)
# two co-tenants installed and filtered, ssh.socket installed but not in use, the rest not installed
COTENANTS_SHOWN = "\n\n".join(
    f"Id={u}\nLoadState={'loaded' if u in ('smbd.service', 'xrdp.service', 'ssh.socket') else 'not-found'}\n"
    f"ActiveState={'active' if u.endswith('.service') else 'inactive'}\n"
    f"IPAddressDeny={'10.10.10.0/24' if u.endswith('.service') and u in ('smbd.service', 'xrdp.service') else ''}"
    for u in COTENANT_NAMES
)
DNSMASQ_PID = ("systemctl", "show", "-p", "MainPID", "--value", "dnsmasq.service")
# the route of what the gateway itself sends to the TV, from GW_IP (design decision 49)
REPLY_ROUTE = ("ip", "-j", "route", "get", "10.10.10.17", "from", "10.10.10.1")
EXEC_START = (  # (lists)
    "{ path=/opt/AdGuardHome/AdGuardHome ; argv[]=/opt/AdGuardHome/AdGuardHome -s run --no-check-update ;"
    " ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n"
)


def vfs(free: int, flag: int = 0) -> os.statvfs_result:
    """(depth) What os.statvfs returns for a filesystem with `free` bytes available, in 4 KiB blocks."""
    blocks = free // 4096
    return os.statvfs_result((4096, 4096, blocks * 4, blocks, blocks, 1000, 900, 900, flag, 255))


ROUTER = "198.51.100.1"  # (depth) the router WAN_GW names, an RFC 5737 address
WAN_ADDR = json.dumps(
    [
        {
            "ifname": "wlan0",
            "addr_info": [{"family": "inet", "local": "198.51.100.2", "prefixlen": 24, "scope": "global"}],
        }
    ]
)
DEFAULT_VIA_ROUTER = json.dumps([{"dst": "default", "gateway": ROUTER, "dev": "wlan0", "flags": []}])
# (decision 114) uplink_router's one ping to the router, as iputils prints its summary when the router answers
PING_ROUTER = ("ping", "-c", "1", "-W", "2", "-I", "wlan0", ROUTER)
ANSWERED = "1 packets transmitted, 1 received, 0% packet loss, time 0ms\n"
# (updates) apt-get -s with nothing to install, as Debian 13 prints it
APT_NOTHING = (
    "NOTE: This is only a simulation!\n      apt-get needs root privileges for real execution.\n"
    "Reading package lists...\nBuilding dependency tree...\nReading state information...\n"
    "Calculating upgrade...\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
)
HEALTHY_META = {"last_run": str(NOW - 600), "backup_ok_t": str(NOW - 6 * 3600)}  # (depth)


QUIC_WEEK = {
    "attempts": 12,
    "fell_back": 12,
    "names": [{"name": "example.com", "attempts": 12, "fell_back": 12}],
    "never": [],
}


# (one listing) what check() reads out of the one `nft -j list ruleset` of its run, where it once asked
# again: a gateway's whole listing holds its tables, so the scripted gateway's holds these
WHOLE = ("nft", "-j", "list", "ruleset")
SHARED = (
    ("table", "netdev", "tvgw_l2"),
    ("set", "inet", "tvgw", "doh4"),
    ("set", "inet", "tvgw_gate", "resolved4"),
    ("set", "inet", "tvgw_gate", inpath.SET),
    ("table", "inet", "tvgw_guard"),
)


def asked(part):
    """The command that lists one of SHARED by itself."""
    return ("nft", "-j", "list", *part)


def whole_ruleset(cmds):
    """`nft -j list ruleset` on a gateway whose commands answer as `cmds` says: what `cmds` gives for the
    whole listing (the other tenants' rules), then each of SHARED that answers by itself, as nft lists it
    there: after its table's own entry, every object naming its family and table. A whole listing that is
    not one (a test's empty or unreadable listing) stays as the test gave it."""
    try:
        out = list(json.loads(cmds.get(WHOLE, ""))["nftables"])
    except (ValueError, TypeError, KeyError):
        return cmds.get(WHOLE, "")
    tables = set()
    for part in SHARED:
        _kind, family, table = part[:3]
        try:
            objs = json.loads(cmds.get(asked(part), ""))["nftables"]
        except (ValueError, TypeError, KeyError):
            continue
        if (family, table) not in tables:
            tables.add((family, table))
            out.append({"table": {"family": family, "name": table}})
        out += [
            {what: {**body, "family": family, "table": table}}
            for obj in objs
            for what, body in obj.items()
            if what not in ("metainfo", "table")
        ]
    return json.dumps({"nftables": out})


def gateway(
    overrides=None,
    files=None,
    mtimes=None,
    free=50 * 2**30,
    meta=None,
    pauses=None,
    health_view=None,
    quic_view=None,
    samples=None,
):
    """The `run`, `read` and `mtime` seams of check() describing a healthy gateway, with per-test
    overrides; pass them with `**gateway(...)`. (depth) `free` is the state directory's free space (a
    statvfs_result for a read-only one), `meta` the store's meta values (HEALTHY_META when None, and a
    store that cannot be read with "unreadable"), and `pauses` collects the pauses check() asks for.
    (uplink quality) `samples` are the store's gateway samples of the last hour, none when None."""
    cmds = {
        ("nft", "-s", "list", "table", "inet", "tvgw"): RULESET,
        ("nft", "-j", "list", "table", "inet", "tvgw"): TABLE_JSON,
        ("nft", "-j", "list", "ruleset"): RULESET_JSON,
        ("nft", "-j", "list", "table", "netdev", "tvgw_l2"): NETDEV_JSON,
        ("nft", "-j", "list", "set", "inet", "tvgw", "doh4"): DOH_JSON,
        ("ip", "-j", "route", "get", "1.1.1.1", "from", "10.10.10.17", "iif", "eth0"): json.dumps(
            [{"dst": "1.1.1.1", "dev": "wlan0", "table": "100"}]
        ),
        REPLY_ROUTE: json.dumps(
            [
                {
                    "dst": "10.10.10.17",
                    "from": "10.10.10.1",
                    "dev": "eth0",
                    "table": "100",
                    "prefsrc": "10.10.10.1",
                }
            ]
        ),
        ("ip", "-j", "rule"): json.dumps(
            [{"priority": 50, "table": "main"}, {"priority": 60, "table": "100"}]
        ),
        ("systemctl", "is-active", *verify.SERVICES): "active\n" * len(verify.SERVICES),
        verify.JOBS_SHOW: "\n\n".join(
            f"Id={j}.service\nLoadState=loaded\nResult=success" for j in verify.JOBS
        ),
        ("systemctl", "is-active", *verify.SERVICES, "tvgw-dnsgate"): "active\n" * (len(verify.SERVICES) + 1),
        ("nft", "list", "table", "inet", "tvgw_gate"): GATE_TABLE,
        ("nft", "-j", "list", "set", "inet", "tvgw_gate", "resolved4"): GATE_SET_JSON,
        ("/opt/AdGuardHome/AdGuardHome", "--version"): "AdGuard Home, version v0.107.79\n",
        # (guard)
        ("nft", "-s", "list", "table", "inet", "tvgw_guard"): GUARD_LISTING,
        ("nft", "-j", "list", "table", "inet", "tvgw_guard"): guard_json(),
        (*SHOW, *COTENANT_NAMES): COTENANTS_SHOWN,
        DNSMASQ_PID: "4242\n",
        # (events) the flow logger's main process, whose event socket `sockets` below describes
        ("systemctl", "show", "-p", "MainPID", "--value", "tvgw-flowlog"): "4242\n",
        # (lists) the effective ExecStart, as `systemctl show -P ExecStart` prints it
        ("systemctl", "show", "-P", "ExecStart", "AdGuardHome"): EXEC_START,
        ("systemctl", "show", "-P", "MainPID", "AdGuardHome"): "812\n",  # and the process it started
        # (depth) the clock, the uplink's address, table 100 and the main table's default, the TV's port
        ("timedatectl", "show", "-p", "NTPSynchronized", "--value"): "yes\n",
        ("iptables", "--version"): "iptables v1.8.11 (nf_tables)\n",  # (reliability)
        ("ip", "-j", "-4", "addr", "show", "dev", "wlan0"): WAN_ADDR,
        ("ip", "-j", "route", "show", "table", "100", "default"): DEFAULT_VIA_ROUTER,
        ("ip", "-j", "route", "show", "default", "dev", "wlan0"): DEFAULT_VIA_ROUTER,
        PING_ROUTER: ANSWERED,  # (decision 114)
        ("ip", "-j", "neigh", "show", "dev", "eth0"): json.dumps(
            [{"dst": "10.10.10.17", "lladdr": "00:00:5e:00:53:17", "state": ["REACHABLE"]}]
        ),
        # (updates) apt's simulation with nothing waiting (design decision 77)
        updates.APT_SIM: APT_NOTHING,
    }
    cmds.update(overrides or {})
    cmds[WHOLE] = whole_ruleset(cmds)  # (one listing)
    fs = {
        "/proc/sys/net/ipv4/ip_forward": "1\n",
        "/proc/sys/net/ipv4/conf/eth0/forwarding": "1\n",
        "/proc/sys/net/ipv4/conf/wlan0/forwarding": "1\n",
        "/proc/sys/net/ipv6/conf/eth0/disable_ipv6": "1\n",
        "/proc/sys/net/ipv6/conf/all/disable_ipv6": "0\n",  # a kernel that has IPv6
        verify.EVENTS_KEY: "0\n",  # (events)
        verify.APPLIED: RULESET,
        # (guard) it dropped them all, under the drop-in's bounding set (chown dac_override setgid setuid
        # net_bind_service)
        "/proc/4242/status": "Name:\tdnsmasq\nCapEff:\t0000000000000000\nCapBnd:\t00000000000004c3\n",
        "/proc/812/cmdline": "/opt/AdGuardHome/AdGuardHome\0-s\0run\0--no-check-update\0",  # (lists)
        "/sys/class/net/wlan0/carrier": "1\n",  # (depth)
        verify.CONF: f"WAN_IF=wlan0\nWAN_GW={ROUTER}\n",
        "/proc/uptime": "86400.00 170000.00\n",
    }
    fs.update(files or {})
    # applied half an hour ago from inputs edited an hour ago; the DoH list was refreshed yesterday
    ages = {verify.APPLIED: NOW - 1800, verify.CONF: NOW - 3600, S.block4: NOW - 3600, DOH4: NOW - 86400}
    ages[updates.LISTS] = NOW - 6 * 3600  # (updates) the package lists fetched this morning
    ages.update(mtimes or {})
    return {
        "run": lambda cmd: cmds.get(tuple(cmd), ""),
        "read": lambda path: fs.get(path, ""),
        "mtime": lambda path: ages.get(path),
        # (events) the logger holds one event socket that has dropped 7 events since it started
        "sockets": lambda pid: (
            [flowlog.NetlinkSocket(inode=900, protocol=12, portid=pid, groups=4, drops=7)]
            if pid == 4242
            else []
        ),
        # (depth)
        "statvfs": lambda path: free if isinstance(free, os.statvfs_result) else vfs(free),
        "meta": lambda: None if meta == "unreadable" else dict(HEALTHY_META if meta is None else meta),
        "sleep": (pauses if pauses is not None else []).append,
        # (reliability) by default a day of samples from a Pi at 52 degrees that nothing slowed
        "health_view": lambda: (
            health_view or health.Summary(samples=144, temp_last=52.0, temp_max=58.0, throttle_known=True)
        ),
        # (reliability) a week in which every name the TV tried QUIC with fell back to TCP
        "quic_view": lambda: quic_view or dict(QUIC_WEEK),
        # (uplink quality) the store's gateway samples of the last hour: none unless a test gives some
        "samples": lambda: list(samples or []),
    }


def resolver(answers=None):
    answers = answers or {}

    def resolve(name):
        if name in answers:
            return answers[name]
        if "gfts" in name:
            return ["10.10.10.1"]
        if name.startswith("h4g3z1-"):  # (lists) the list sentinels, blocked
            return ["0.0.0.0"]
        return ["23.0.0.1"]

    return resolve


def test_healthy_gateway_passes_every_check(lg):
    host = gateway()
    r = verify.check(S, lg, **host, resolve=resolver())
    assert r.ok, r.failures
    names = [c.name for c in r.checks]
    assert names == [
        "ruleset",
        "ruleset_unchanged",
        "applied_current",
        "forwarding",
        "ipv6_off",
        "ipv6_guard",
        "tv_route",
        "gw_reply_route",
        "policy_rule",
        "vpn_dnat_idle",
        "doh4_loaded",
        "doh4_fresh",
        "doh4_held",  # (listguard) OK while no DoH refresh is held back
        "resolver_rewrite",
        "resolver_must_allow",
        "services",
        "tv_paths",
        "adguard_version",
        "list_sentinels",  # (lists)
        "adguard_pinned",
        "dnsgate",
        "dnsgate_inpath",  # (inpath) OK, "not in use", on a gateway that never asked for it
        "names_tap",  # (namebound) OK, "not in use", likewise
        "capture",
        "guard_present",  # (guard)
        "guard_quiet",
        "cotenants_denied",
        "listeners",  # (decision 129)
        "home_wall",  # (decision 140) off: no table loaded
        "dnsmasq_caps",
        "web",  # (web) off: nothing listens on its port
        "flowlog_events",  # (events)
        "tv_side_others",  # (bounds) no lookup from another address on the TV's side
        "store_version",  # (reliability)
        "jobs",  # (decision 92)
        "disk",  # (depth)
        "clock_synced",
        "store_backup",
        "ingest_fresh",
        "uplink_ipv4",
        "uplink_router",  # (decision 114) the home router answers its ping
        "wan_gateway",
        "forward_policy",
        "input_policy",
        "tv_port_neighbours",
        "uplink_quality",  # (uplink quality)
        "updates",  # (updates)
        "gateway_health",  # (reliability)
        "quic_fallback",
        "iptables_legacy",
    ]
    assert not any(c.warn for c in r.checks), [c.line() for c in r.checks if c.warn]
    assert r.versions == {"adguard": "v0.107.79"}
    assert [c.detail for c in r.checks if c.name == "dnsgate"] == ["3 addresses in the set"]
    assert not any(c.warn for c in r.checks)
    assert r.counters == [
        ("DoT/DoQ", 12, 960),
        ("QUIC: force TCP+TLS so SNI is visible", 3, 300),
        ("no IPv6 from the TV", 5, 430),
        ("guard: spoofed source", 1, 0),  # (guard) stored beside inet tvgw's
        (guard.FINAL_DROP, 0, 0),
        (flowlog.DROPS_RULE, 7, 0),  # (events) the event socket's drops, a series of its own
    ]
    assert r.vpn == {"vpn_if": "auto", "device": None, "pia": None}


def test_each_failure_is_named(lg):
    host = gateway(
        {
            ("nft", "-j", "list", "ruleset"): json.dumps(
                {
                    "nftables": [
                        {
                            "rule": {
                                "chain": "piavpn.r.80.fwdSplitDNS",
                                "expr": [{"counter": {"packets": 7, "bytes": 1}}],
                            }
                        }
                    ]
                }
            ),
            ("ip", "-j", "rule"): "[]",
            ("systemctl", "is-active", *verify.SERVICES, "tvgw-dnsgate"): "active\ninactive\nactive\n",
            ("nft", "-j", "list", "set", "inet", "tvgw", "doh4"): json.dumps(
                {"nftables": [{"set": {"name": "doh4", "elem": ["1.1.1.1"]}}]}
            ),
        },
        {"/proc/sys/net/ipv4/ip_forward": "0\n", verify.APPLIED: RULESET + "\n# edited by hand\n"},
    )
    bad = resolver({"ngfts.lge.com": ["0.0.0.0"], "us.lgtvsdp.com": None, "snu.lge.com": ["0.0.0.0"]})
    r = verify.check(S, lg, **host, resolve=bad)
    failed = {c.name: c.detail for c in r.checks if not c.ok}
    assert "ip_forward=0" in failed["forwarding"]
    assert failed["ruleset_unchanged"] == "differs from the last apply"
    assert "7 TV DNS packets" in failed["vpn_dnat_idle"]
    assert failed["doh4_loaded"] == "1 addresses"
    assert "ngfts.lge.com->['0.0.0.0']" in failed["resolver_rewrite"]
    assert (
        "us.lgtvsdp.com->no answer" in failed["resolver_must_allow"]
        and "snu.lge.com->blocked" in failed["resolver_must_allow"]
    )
    assert "policy_rule" in failed
    assert (
        failed["services"].startswith("down: ")
        and "dnsmasq" in failed["services"]
        and "tvgw-flowlog" in failed["services"]
    )


def test_an_empty_answer_for_a_must_allow_name_fails(lg):
    """AdGuard's nxdomain and refused blocking modes, and an upstream outage, answer with no records
    rather than 0.0.0.0; the hardware suite already demands a real address for every must-allow name."""
    host = gateway()
    r = verify.check(S, lg, **host, resolve=resolver({"us.lgtvsdp.com": []}))
    must_allow = next(c for c in r.checks if c.name == "resolver_must_allow")
    assert not must_allow.ok and "us.lgtvsdp.com->empty answer" in must_allow.detail


def test_a_loaded_table_without_its_apply_baseline_fails(lg):
    host = gateway(files={verify.APPLIED: ""})
    r = verify.check(S, lg, **host, resolve=resolver())
    unchanged = next(c for c in r.checks if c.name == "ruleset_unchanged")
    assert not unchanged.ok and unchanged.detail.startswith("no baseline: /run/tvgw/ruleset.applied missing")
    assert "applied_current" not in [c.name for c in r.checks]  # nothing to compare the inputs against


def named(check: str, lg, **host) -> verify.Check:
    """One check of a healthy gateway with `gateway(**host)` overrides."""
    return next(
        c for c in verify.check(S, lg, **gateway(**host), resolve=resolver()).checks if c.name == check
    )


V6_PORT, V6_KERNEL = (f"/proc/sys/net/ipv6/conf/{dev}/disable_ipv6" for dev in ("eth0", "all"))


@pytest.mark.parametrize(
    ("port", "kernel", "ok", "detail"),
    [
        ("1\n", "0\n", True, ""),
        ("0\n", "0\n", False, "disable_ipv6=0 on eth0"),
        ("", "0\n", False, "disable_ipv6=? on eth0"),  # the port's switch gone on a kernel that has IPv6
        ("", "", True, "this kernel has no IPv6"),  # started with ipv6.disable=1: no switch on any interface
    ],
)
def test_ipv6_is_off_on_the_tvs_port_or_the_kernel_has_none(lg, port, kernel, ok, detail):
    check = named("ipv6_off", lg, files={V6_PORT: port, V6_KERNEL: kernel})
    assert (check.ok, check.detail) == (ok, detail)


def test_an_input_edited_after_the_last_apply_fails_until_it_is_applied(lg):
    """Reproduced: a block4.txt line nft rejects leaves the old set loaded and ruleset.applied
    unwritten, so ruleset_unchanged kept passing while every later apply failed only in the journal."""
    stale = named("applied_current", lg, mtimes={verify.CONF: NOW - 600})
    assert not stale.ok and stale.detail == "changed after the last apply: tvgw.conf"
    both = named("applied_current", lg, mtimes={S.block4: NOW - 300, DOH4: NOW - 200})
    assert both.detail == "changed after the last apply: block4.txt, doh4.txt"
    # tvgw-doh-update writes the list and then applies; an operator mid-edit gets the same grace
    assert named("applied_current", lg, mtimes={verify.CONF: NOW - 30}).ok
    assert named("applied_current", lg, mtimes={verify.CONF: None}).ok  # unreadable: not judged


def test_a_conf_edit_to_a_key_tvgw_apply_never_reads_needs_no_apply(lg):
    """Reproduced: changing ANALYST_EFFORT, which the docs say takes effect at the next analyst run,
    failed applied_current on every 10-minute run and put a firewall red line in the brief until some
    unrelated apply. tvgw-apply records the settings it used; only a difference in those counts."""
    used = "UPLINK=direct\nWAN_IF=wlan0\nWAN_GW=203.0.113.1\nBLOCK_QUIC=yes\nSTRICT_PORTS=no\nDNSGATE=count\n"
    conf = "WAN_GW=203.0.113.1\nANALYST_EFFORT=medium\nTV_NAME=lounge\n"  # the rest at their defaults
    files = {verify.SETTINGS_APPLIED: used, verify.CONF: conf}
    assert named("applied_current", lg, files=files, mtimes={verify.CONF: NOW - 600}).ok
    files[verify.CONF] = conf + "STRICT_PORTS=yes\n"
    stale = named("applied_current", lg, files=files, mtimes={verify.CONF: NOW - 600})
    assert not stale.ok and stale.detail == "changed after the last apply: tvgw.conf"


def test_a_doh_list_the_updater_stopped_refreshing_fails(lg):
    assert named("doh4_fresh", lg).detail == "1.0 days old"
    assert named("doh4_fresh", lg, mtimes={DOH4: NOW - 7 * 86400}).ok
    old = named("doh4_fresh", lg, mtimes={DOH4: NOW - 9 * 86400})
    assert not old.ok and old.detail == "9.0 days old"
    missing = named("doh4_fresh", lg, mtimes={DOH4: None})
    assert not missing.ok and missing.detail == "doh4.txt missing"


def test_while_refreshes_are_held_back_the_doh_list_ages_from_the_last_refresh_taken(lg):
    """(listguard) A held refresh still writes the list in force (it adds the refresh's new entries), so the
    file's time says nothing: doh4_fresh measures the last refresh taken, from the hold's record, and fails
    a week after it, which is when the doctor offers to take the held refresh."""
    held = f"{S.state_dir}/{verify.DOH_HELD}"
    record = {"since": NOW - 8 * 86400, "t": NOW - 3600, "accepted": NOW - 9 * 86400}
    record |= {"in_force": 1493, "fetched": 600, "dropped": 900, "max": 20}
    files = {held: json.dumps(record)}
    fresh = named("doh4_fresh", lg, files=files, mtimes={DOH4: NOW - 3600})
    assert not fresh.ok and fresh.detail.startswith(
        "9.0 days old (the last refresh taken); refreshes held back"
    )
    warn = named("doh4_held", lg, files=files)
    assert warn.ok and warn.warn and "they stay blocked and its new entries are added" in warn.detail
    from tvgw import doctor

    plan = doctor.plan_for(fresh, S, lg, None, {})
    assert plan.fixes[0].steps[0].argv == (doctor.DOH_UPDATE, "--accept")
    record["accepted"] = NOW - 2 * 86400
    assert named("doh4_fresh", lg, files={held: json.dumps(record)}, mtimes={DOH4: NOW - 3600}).ok


@pytest.mark.parametrize(
    ("record", "said"),
    [
        (None, ""),
        ('{"spared": 2, "t": 1}', "; 2 listed networks left out: the TV fetches from them"),
        ('{"spared": 1, "t": 1}', "; 1 listed network left out: the TV fetches from it"),
        ('{"spared": 0, "t": 1}', ""),
        ('{"t": 1}', "; doh4.spared cannot be read"),
        ("[2]", "; doh4.spared cannot be read"),
        ('{"spared": 2', "; doh4.spared cannot be read"),  # cut off while written: no JSON at all
        *(
            (f'{{"spared": {n}}}', "; doh4.spared cannot be read")
            for n in ('"two"', "1e999", "2.5", "-1", "true")
        ),
    ],
)
def test_the_doh_list_says_how_many_networks_it_left_out_because_the_tv_fetches_from_them(lg, record, said):
    """(dohguard) Keeping a listed network open for the TV is never quiet, and never a warning either: it
    is what the gateway means to do (design decision 95)."""
    files = {} if record is None else {f"{S.state_dir}/{verify.DOH_SPARED}": record}
    check = named("doh4_loaded", lg, files=files)
    assert (check.ok, check.warn, check.detail) == (True, False, f"60 addresses{said}")


def test_the_netdev_ipv6_drop_is_a_counter_series_too(lg):
    netdev = json.dumps(
        {
            "nftables": [
                {"table": {"family": "netdev", "name": "tvgw_l2"}},
                {
                    "rule": {
                        "chain": "in",
                        "comment": "no IPv6 from the TV",
                        "expr": [{"match": {}}, {"counter": {"packets": 41, "bytes": 3526}}, {"drop": None}],
                    }
                },
            ]
        }
    )
    host = gateway({("nft", "-j", "list", "table", "netdev", "tvgw_l2"): netdev})
    r = verify.check(S, lg, **host, resolve=resolver())
    # (guard) the guard's two series follow it, then (events) the flow log's drops
    assert r.counters[-4] == ("no IPv6 from the TV", 41, 3526) and len(r.counters) == 6
    host = gateway({("nft", "-j", "list", "table", "netdev", "tvgw_l2"): ""})  # eth0 down: not loaded
    assert len(verify.check(S, lg, **host, resolve=resolver()).counters) == 5


def test_a_missing_ipv6_wire_guard_fails(lg):
    """Reproduced: with netdev tvgw_l2 deleted (by hand, or a load that failed while eth0 was up: the
    apply only warns) every check passed and the brief's IPv6 series simply vanished. disable_ipv6
    still drops IPv6, so this is the second wall and its evidence, not an open path."""
    netdev = ("nft", "-j", "list", "table", "netdev", "tvgw_l2")
    gone = named("ipv6_guard", lg, overrides={netdev: ""})
    assert not gone.ok and gone.detail == "netdev tvgw_l2 is not dropping IPv6 on eth0"
    accepting = NETDEV_JSON.replace('{"drop": null}', '{"accept": null}')
    assert not named("ipv6_guard", lg, overrides={netdev: accepting}).ok
    assert named("ipv6_guard", lg).ok


def ran(host):
    """`host` with its `run` recording every command it is asked, in order: (host, the commands)."""
    calls, real = [], host["run"]
    return {**host, "run": lambda cmd: calls.append(tuple(cmd)) or real(cmd)}, calls


def filled(overrides=None):
    """(inpath) A gateway whose in-path filler is bound, live and wrote its status a moment ago, so its
    check reaches the fill of its set: (the settings, the scripted gateway)."""
    files = {
        inpath.PROC_QUEUES: f"{inpath.QUEUE}   4242     0 2 65531     0     0     1234  1\n",
        inpath.STATUS: json.dumps({"t": NOW - 5, "started": NOW - 3600, "live": True, "stats": {}}),
    }
    fill = json.dumps({"nftables": [{"set": {"name": inpath.SET, "size": 65536, "elem": ["203.0.113.1"]}}]})
    cmds = {("nft", "list", "table", "inet", "tvgw_gate"): INPATH_TABLE, asked(SHARED[3]): fill}
    return dataclasses.replace(S, dnsgate_fill="inpath"), gateway({**cmds, **(overrides or {})}, files=files)


def test_the_whole_listing_answers_for_a_table_it_holds_and_asks_for_any_other():
    """(one listing) `Listing` gives a table's and a set's part of `nft -j list ruleset`, in the listing's
    order and from that table alone; what the listing does not hold it asks nft for, as before."""
    drop = {"rule": {"family": "inet", "table": "a", "chain": "c", "comment": "x", "expr": [{"drop": None}]}}
    twin = {"rule": {"family": "ip", "table": "a", "chain": "c", "comment": "x", "expr": [{"accept": None}]}}
    mine = {"set": {"family": "inet", "table": "a", "name": "s", "elem": ["192.0.2.1"]}}
    other = {"set": {"family": "inet", "table": "b", "name": "s", "elem": ["192.0.2.2", "192.0.2.3"]}}
    named = {"set": {"family": "inet", "table": "a", "name": "t", "elem": []}}
    objs = [
        {"metainfo": {"version": "1.1.3"}},
        {"table": {"family": "inet", "name": "a", "handle": 1}},
        mine,
        named,
        {"chain": {"family": "inet", "table": "a", "name": "c"}},
        drop,
        {"table": {"family": "ip", "name": "a", "handle": 2}},
        twin,
        {"table": {"family": "inet", "name": "b", "handle": 3}},
        other,
        {"rule": {"family": "inet", "table": "gone", "chain": "c", "comment": "x", "expr": []}},
    ]
    calls = []
    whole = verify.Listing(json.dumps({"nftables": objs}), lambda cmd: calls.append(cmd) or "alone")
    assert whole.doc == {"nftables": objs}
    assert whole.table("inet", "a") == {"nftables": objs[1:6]}
    assert whole.table("ip", "a") == {"nftables": objs[6:8]}  # a family is part of a table's name
    assert whole.set("inet", "a", "s") == {"nftables": [mine]} and whole.set("inet", "b", "s") == {
        "nftables": [other]
    }
    assert whole.set("inet", "a", "none") == {"nftables": []}  # the table is there, so nft would list no set
    assert verify.set_fill(whole.set("inet", "b", "s")) == (2, verify.GATE_SIZE) and calls == []
    # a table the listing does not name, though a rule of it is there: nft is asked, and its text is the answer
    assert whole.table("inet", "gone") == "alone" and whole.set("inet", "gone", "s") == "alone"
    assert whole.table("netdev", "a") == "alone"
    assert calls == [
        ["nft", "-j", "list", "table", "inet", "gone"],
        ["nft", "-j", "list", "set", "inet", "gone", "s"],
        ["nft", "-j", "list", "table", "netdev", "a"],
    ]
    for unreadable in (
        "",
        "junk",
        "[]",
        '{"nftables": 7}',
        '{"nftables": [7, {"table": 7}, {"table": {"name": "a"}}]}',
    ):
        calls.clear()
        whole = verify.Listing(unreadable, lambda cmd: calls.append(cmd) or "alone")
        assert (
            whole.table("inet", "a") == "alone" and whole.set("inet", "a", "s") == "alone" and len(calls) == 2
        )


def test_a_run_lists_the_ruleset_once_and_asks_again_only_for_what_it_does_not_hold(lg):
    """(one listing) A healthy run asks nft for the whole ruleset once and for none of the tables and sets
    that listing holds. With a listing that cannot be read, each is asked for by itself, in the order it
    is needed, and every check that reads one of them says what it said."""
    shared = [asked(part) for part in SHARED]
    on, host = filled()
    host, calls = ran(host)
    healthy = verify.check(on, lg, **host, resolve=resolver())
    assert healthy.ok and calls.count(WHOLE) == 1 and not set(shared) & set(calls)
    assert "bound and holding" in next(c.detail for c in healthy.checks if c.name == "dnsgate_inpath")
    for unreadable in ("", "junk"):
        host, calls = ran(filled({WHOLE: unreadable})[1])
        alone = verify.check(on, lg, **host, resolve=resolver())
        assert [c for c in calls if c in shared] == shared and calls.count(WHOLE) == 1
        assert alone.counters == healthy.counters
        # all but the three checks that read the whole listing itself, which say it could not be read
        its_own = {"vpn_dnat_idle", "forward_policy", "input_policy"}
        assert [c.line() for c in alone.checks if c.name not in its_own] == [
            c.line() for c in healthy.checks if c.name not in its_own
        ]
        assert {c.name for c in alone.checks if c.line() not in [h.line() for h in healthy.checks]} <= its_own


def test_another_tables_rule_or_set_is_never_read_as_the_tables_own(lg):
    """(one listing) The whole listing holds every tenant's tables. A drop with the wire guard's comment, a
    set named doh4 or resolved4 and a counter with the guard's last comment, each in a table that is not
    the one the check reads, change nothing: each check reads its own table's part."""
    foreign = [
        {"table": {"family": "inet", "name": "other"}},
        {
            "set": {
                "family": "inet",
                "table": "other",
                "name": "doh4",
                "elem": [f"192.0.2.{i}" for i in range(99)],
            }
        },
        {
            "set": {
                "family": "inet",
                "table": "other",
                "name": "resolved4",
                "size": 4,
                "elem": ["192.0.2.1"] * 4,
            }
        },
        {
            "rule": {
                "family": "inet",
                "table": "other",
                "chain": "in",
                "comment": verify.IPV6_GUARD,
                "expr": [{"counter": {"packets": 9, "bytes": 9}}, {"drop": None}],
            }
        },
        {
            "rule": {
                "family": "inet",
                "table": "other",
                "chain": "in",
                "comment": guard.FINAL_DROP,
                "expr": [{"counter": {"packets": 77, "bytes": 0}}],
            }
        },
    ]
    accepting = NETDEV_JSON.replace('{"drop": null}', '{"accept": null}')
    thirty = json.dumps({"nftables": [{"set": {"name": "doh4", "elem": [f"1.0.0.{i}" for i in range(30)]}}]})
    overrides = {
        WHOLE: json.dumps({"nftables": foreign}),
        asked(SHARED[0]): accepting,
        asked(SHARED[1]): thirty,
    }
    after = {verify.RELOADS[0]: guard_json(), verify.RELOADS[1]: guard_json()}
    host, calls = ran(
        gateway(overrides, files=after, mtimes={verify.RELOADS[0]: NOW - 1800, verify.RELOADS[1]: NOW - 1799})
    )
    r = verify.check(S, lg, **host, resolve=resolver())
    said = {c.name: c for c in r.checks}
    assert not said["ipv6_guard"].ok and said["doh4_loaded"].detail == "30 addresses"
    assert said["dnsgate"].line() == "OK   dnsgate: 3 addresses in the set"
    assert said["guard_quiet"].line() == "OK   guard_quiet: nothing past inet tvgw since the last apply"
    assert (guard.FINAL_DROP, 0, 0) in r.counters and (guard.FINAL_DROP, 77, 0) not in r.counters
    assert not {asked(part) for part in SHARED} & set(calls)  # and none of it was asked for again


def test_the_counters_are_still_listed_at_the_end_of_the_run_after_what_it_sends(lg):
    """(one listing) The snapshot's counters are not read out of the early listing: inet tvgw and the gate's
    table are listed where they always were, after the run's own lookups and its ping to the home router,
    so a packet the run itself causes is counted in the run that sent it. (decision 146) The retired clock
    servers' table is listed no more."""
    lookups = []
    answer = resolver()
    host, calls = ran(gateway())
    r = verify.check(S, lg, **host, resolve=lambda name: lookups.append(len(calls)) or answer(name))
    assert r.ok and PING_ROUTER in calls
    late = [calls.index(("nft", "-j", "list", "table", "inet", t)) for t in ("tvgw", "tvgw_gate")]
    assert min(late) > calls.index(PING_ROUTER) and min(late) >= max(lookups)
    assert not [c for c in calls if "tvgw_ntp" in c]
    assert calls.index(WHOLE) < min(lookups)  # the one listing comes before anything the run sends


def test_doh_set_is_measured_in_addresses_not_merged_elements(lg):
    """nft's auto-merge folds neighbouring addresses into prefixes and ranges, so a healthy list of
    hundreds of resolvers can be a few dozen elements."""
    merged = json.dumps(
        {
            "nftables": [
                {
                    "set": {
                        "name": "doh4",
                        "elem": [f"1.0.0.{i}" for i in range(10)]
                        + [{"prefix": {"addr": "1.2.3.0", "len": 26}}, {"range": ["5.5.5.1", "5.5.5.2"]}],
                    }
                }
            ]
        }
    )
    host = gateway({("nft", "-j", "list", "set", "inet", "tvgw", "doh4"): merged})
    doh = next(c for c in verify.check(S, lg, **host, resolve=resolver()).checks if c.name == "doh4_loaded")
    assert doh.ok and doh.detail == "76 addresses"
    thirty = json.dumps({"nftables": [{"set": {"name": "doh4", "elem": [f"1.0.0.{i}" for i in range(30)]}}]})
    host = gateway({("nft", "-j", "list", "set", "inet", "tvgw", "doh4"): thirty})
    doh = next(c for c in verify.check(S, lg, **host, resolve=resolver()).checks if c.name == "doh4_loaded")
    assert not doh.ok and doh.detail == "30 addresses"


def test_missing_table_and_missing_key_rules(lg):
    host = gateway({("nft", "-s", "list", "table", "inet", "tvgw"): ""})
    r = verify.check(S, lg, **host, resolve=resolver())
    assert next(c for c in r.checks if c.name == "ruleset").detail == "table inet tvgw is not loaded"
    assert "ruleset_unchanged" not in [c.name for c in r.checks]
    host = gateway(
        {
            ("nft", "-s", "list", "table", "inet", "tvgw"): RULESET.replace("@lan4", "@nope").replace(
                "udp dport 443", "udp dport 444"
            )
        }
    )
    r = verify.check(S, lg, **host, resolve=resolver())
    detail = next(c for c in r.checks if c.name == "ruleset").detail
    assert "home LAN isolated" in detail and "QUIC rejected" in detail
    quiet = Settings(**{**S.__dict__, "block_quic": "no"})
    r = verify.check(quiet, lg, **host, resolve=resolver())
    assert "QUIC" not in next(c for c in r.checks if c.name == "ruleset").detail


def test_interface_forwarding_off_is_the_outage_we_had(lg):
    host = gateway(files={"/proc/sys/net/ipv4/conf/eth0/forwarding": "0\n"})
    r = verify.check(S, lg, **host, resolve=resolver())
    fwd = next(c for c in r.checks if c.name == "forwarding")
    assert not fwd.ok and fwd.detail == "eth0 not forwarding (TV offline)"


def test_vpn_uplink_expects_tun0_and_no_policy_rule(lg):
    vpn = Settings(**{**S.__dict__, "uplink": "vpn"})
    host = gateway()
    r = verify.check(vpn, lg, **host, resolve=resolver())
    route = next(c for c in r.checks if c.name == "tv_route")
    assert not route.ok and "expected tun0" in route.detail
    assert "policy_rule" not in [c.name for c in r.checks]
    # the gateway's own answers to the TV are checked in vpn mode too, and pass by the main table
    assert next(c for c in r.checks if c.name == "gw_reply_route").ok


def reply_check(r: verify.Result) -> verify.Check:
    return next(c for c in r.checks if c.name == "gw_reply_route")


def test_the_gateways_answers_to_the_tv_must_leave_by_the_tv_port(lg):
    """Design decision 49: rule 60 also sends what the gateway itself sends to the TV, from GW_IP, into
    table 100. With only the default route there those answers leave by the uplink, and the TV has an
    address and no DNS while every other check passes. No route at all (GW_IP on no port, an `ip` that
    printed an error) is no answer either. The detail names interfaces, never the route's addresses."""
    healthy = reply_check(verify.check(S, lg, **gateway(), resolve=resolver()))
    assert healthy.ok and not healthy.warn
    assert healthy.detail == "the gateway's answers to the TV leave by eth0, expected eth0"
    by_uplink = json.dumps(
        [
            {
                "dst": "10.10.10.17",
                "from": "10.10.10.1",
                "gateway": "198.51.100.1",
                "dev": "wlan0",
                "table": "100",
            }
        ]
    )
    for out, dev in ((by_uplink, "wlan0"), ("", "nothing"), ("[]", "nothing"), ('[{"dev": 7}]', "nothing")):
        r = verify.check(S, lg, **gateway({REPLY_ROUTE: out}), resolve=resolver())
        check = reply_check(r)
        assert not check.ok and not check.warn and not r.ok, out
        assert check.detail == f"the gateway's answers to the TV leave by {dev}, expected eth0"
        assert "198.51.100.1" not in check.line() and "10.10.10." not in check.line()


def test_the_reply_route_is_asked_for_the_tv_side_the_settings_name():
    site = Settings(
        **{
            **S.__dict__,
            "tv_if": "enp1s0",
            "tv_net": "10.20.30.0/24",
            "gw_ip": "10.20.30.1",
            "tv_ip": "10.20.30.17",
        }
    )
    asked: list[list[str]] = []

    def run(cmd: list[str]) -> str:
        asked.append(cmd)
        return '[{"dst": "10.20.30.17", "dev": "enp1s0"}]'

    check = verify.gw_reply_route_check(site, run)
    assert asked == [["ip", "-j", "route", "get", "10.20.30.17", "from", "10.20.30.1"]]
    assert check.ok and check.detail == "the gateway's answers to the TV leave by enp1s0, expected enp1s0"
    assert not verify.gw_reply_route_check(site, lambda cmd: '[{"dev": "eth0"}]').ok


def test_record_and_fw_activity_handle_resets(gateway, lg):
    conn = db.connect(gateway.db_path)
    r1 = verify.Result(checks=[verify.Check("x", True)], counters=[("DoT/DoQ", 10, 1)], t=1000.0)
    r2 = verify.Result(checks=[verify.Check("x", True)], counters=[("DoT/DoQ", 15, 1)], t=2000.0)
    r3 = verify.Result(
        checks=[verify.Check("x", False, "boom")], counters=[("DoT/DoQ", 2, 1)], t=3000.0
    )  # re-apply reset
    r4 = verify.Result(checks=[verify.Check("x", True)], counters=[("DoT/DoQ", 6, 1)], t=4000.0)
    for r in (r1, r2, r3, r4):
        verify.record(conn, r)
    assert queries.fw_activity(conn, 1500, 5000) == [("DoT/DoQ", 5 + 2 + 4)]  # 10->15, reset to 2, 2->6
    assert queries.fw_activity(conn, 0, 5000) == [
        ("DoT/DoQ", 5 + 2 + 4)
    ]  # first sample is a baseline, not a delta
    vs = queries.verify_summary(conn, 0, 5000)
    assert (vs["runs"], vs["failed"], vs["last_failures"]) == (4, 1, ["FAIL x: boom"])
    conn.close()


def test_counters_from_table_ignores_uncommented_rules_and_garbage():
    assert verify.counters_from_table("not json") == []
    assert verify.counters_from_table(TABLE_JSON)[0] == ("DoT/DoQ", 12, 960)


DNS_REDIRECT = "TV DNS aimed elsewhere -> AdGuard"  # the UDP and TCP redirects in tvgw-apply share it


def listing(*rules: tuple[str, int, int]) -> str:
    """An `nft -j list table` document with one counted, commented rule per (comment, packets, bytes)."""
    return json.dumps(
        {
            "nftables": [
                {"rule": {"chain": "c", "comment": c, "expr": [{"counter": {"packets": p, "bytes": b}}]}}
                for c, p, b in rules
            ]
        }
    )


def test_counters_from_table_sums_rules_sharing_a_comment_in_first_seen_order():
    doc = listing(("DoT/DoQ", 12, 960), (DNS_REDIRECT, 100, 1), ("QUIC", 3, 300), (DNS_REDIRECT, 5, 2))
    assert verify.counters_from_table(doc) == [
        ("DoT/DoQ", 12, 960),
        (DNS_REDIRECT, 105, 3),
        ("QUIC", 3, 300),
    ]


def test_rules_sharing_a_comment_are_one_series(tmp_path):
    """Reproduced: summed per row, the (udp, tcp) pairs read as 100, 5, 130, 5, 160, 6: a reset at every
    snapshot and 296 packets where 61 were counted."""
    conn = db.connect(str(tmp_path / "v.db"))
    for t, udp, tcp in ((1000.0, 100, 5), (1600.0, 130, 5), (2200.0, 160, 6)):
        counters = verify.counters_from_table(listing((DNS_REDIRECT, udp, 0), (DNS_REDIRECT, tcp, 0)))
        verify.record(conn, verify.Result(counters=counters, t=t))
    assert queries.fw_activity(conn, 0, 3000) == [(DNS_REDIRECT, 61)]
    # the baseline is the snapshot before the window, so the window's first step is a delta too
    assert queries.fw_activity(conn, 2000, 3000) == [(DNS_REDIRECT, 31)]
    rows_per_snapshot = conn.execute(
        "SELECT COUNT(*) FROM fw_counters WHERE rule=? GROUP BY t", (DNS_REDIRECT,)
    ).fetchall()
    assert rows_per_snapshot == [(1,)] * 3


def test_legacy_duplicate_rows_are_folded_per_snapshot(tmp_path):
    """The live store holds two rows per (t, comment) from before the fold; the window query sums them."""
    conn = db.connect(str(tmp_path / "v.db"))
    conn.executemany(
        "INSERT INTO fw_counters(t, rule, packets, bytes) VALUES (?,?,?,0)",
        [
            (t, DNS_REDIRECT, p)
            for t, pair in ((1000, (100, 5)), (1600, (130, 5)), (2200, (160, 6)))
            for p in pair
        ],
    )
    assert queries.fw_activity(conn, 0, 3000) == [(DNS_REDIRECT, 61)]


def test_snapshots_are_compared_in_the_order_taken_not_by_the_clock(tmp_path):
    """fake-hwclock steps the clock back after a power loss: a snapshot stamped earlier than its
    predecessor is still the next reading, not a reset (which would have counted 160)."""
    conn = db.connect(str(tmp_path / "v.db"))
    for t, packets in ((1000.0, 100), (1600.0, 130), (900.0, 131), (2800.0, 160)):
        verify.record(conn, verify.Result(counters=[("DoT/DoQ", packets, 0)], t=t))
    assert queries.fw_activity(conn, 0, 3000) == [("DoT/DoQ", 60)]


def test_fw_activity_reads_through_the_time_index_on_a_fresh_store(tmp_path):
    """Reproduced: the per-rule baseline was a correlated scan, 0.1 s at 100 days and linear in history."""
    conn = db.connect(str(tmp_path / "v.db"))
    ran = statements(conn, lambda: queries.fw_activity(conn, 1000, 2000))
    assert len(ran) == 2  # the baseline and the window
    for sql in ran:
        assert "fw_counters_t" in plan(conn, sql) and "SCAN" not in plan(conn, sql), sql


def test_dns_question_and_answer_decoding():
    q = dnsq.question("us.lgtvsdp.com", qid=0x1234)
    assert q[:2] == b"\x12\x34" and q.endswith(b"\x02us\x07lgtvsdp\x03com\x00\x00\x01\x00\x01")
    # a response: question echoed, one A record 10.10.10.1 via a compression pointer
    resp = (
        b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
        + b"\x05ngfts\x03lge\x03com\x00\x00\x01\x00\x01"
        + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x0a\x0a\x01"
    )
    from tvgw import dnsmsg

    assert [a.value for a in dnsmsg.decode_answers(resp) if a.rtype == "A"] == ["10.10.10.1"]


def test_cli_verify_uses_the_store_when_recording(gateway, lg, monkeypatch, capsys, tmp_path):
    from tvgw import cli

    ingest.run(
        gateway, lg, extract=lambda p: [], oddport_lines=lambda s: [], gate_lines=no_kernel_lines, lock=False
    )
    commands = []
    monkeypatch.setattr(verify, "run_cmd", lambda cmd: commands.append(cmd) or "")
    monkeypatch.setattr(verify, "read_file", lambda path: "")
    monkeypatch.setattr(verify, "file_mtime", lambda path: None)
    monkeypatch.setattr(dnsq, "a_records", lambda name, server, timeout=4.0: None)
    conf = tmp_path / "tvgw.conf"
    pin_paths(monkeypatch, db_path=str(gateway.db_path))
    conf.write_text(f"TV_IP={gateway.tv_ip}\n")
    assert cli.main(["--conf", str(conf), "verify", "--record"]) == 1
    out = capsys.readouterr().out
    assert "FAIL ruleset: table inet tvgw is not loaded" in out
    assert ["nft", "-s", "list", "table", "inet", "tvgw"] in commands  # the seam: no real nft was run
    conn = db.connect(gateway.db_path, readonly=True)
    assert conn.execute("SELECT ok FROM verify").fetchone() == (0,)


def patch_gateway(monkeypatch, host):
    """main() reads the host through the module's run_cmd, read_file, file_mtime and dnsq.a_records."""
    monkeypatch.setattr(verify, "run_cmd", host["run"])
    monkeypatch.setattr(verify, "read_file", host["read"])
    monkeypatch.setattr(verify, "file_mtime", host["mtime"])
    monkeypatch.setattr(flowlog, "event_sockets", host["sockets"])  # (events)
    monkeypatch.setattr(dnsq, "a_records", lambda name, server, timeout=4.0: resolver()(name))
    monkeypatch.setattr(verify, "free_space", host["statvfs"])  # (depth)
    monkeypatch.setattr(
        verify, "store_meta", lambda path, keys=verify.META_KEYS, backup_dir=None: host["meta"]()
    )
    monkeypatch.setattr(verify, "pause", host["sleep"])
    monkeypatch.setattr(verify, "store_health", lambda path, now: host["health_view"]())  # (reliability)
    monkeypatch.setattr(verify, "store_quic", lambda path, now: host["quic_view"]())
    monkeypatch.setattr(verify, "recent_samples", lambda path, now: host["samples"]())  # (uplink quality)


def test_a_run_that_cannot_be_recorded_still_prints_every_check_and_exits_1(
    lg, monkeypatch, capsys, tmp_path
):
    """Reproduced: with the directory missing, the checks printed and nothing said the run was lost;
    with record() raising, a traceback replaced the checks."""
    patch_gateway(monkeypatch, gateway())
    s = Settings(**{**S.__dict__, "db_path": str(tmp_path / "no-such-dir" / "tvgw.db")})
    assert verify.main(s, lg, record_to_store=True) == 1
    out, err = capsys.readouterr()
    lines = out.splitlines()
    # every check but tv_probe, which only a recorded run with TV_PROBE=on makes, (revert) apply_held,
    # which only a gateway with APPLY_CONFIRM set runs, and (cast) cast, which only CAST=airplay runs
    assert len(lines) == len(verify.PLAIN) - 3 and all(ln.startswith("OK   ") for ln in lines)
    assert err.startswith("tvgw verify: could not record the run: ")


def test_a_locked_store_is_reported_after_the_checks(lg, monkeypatch, capsys, tmp_path):
    patch_gateway(monkeypatch, gateway())

    def locked(conn, r):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(verify, "record", locked)
    # (decision 114) what a recorded run keeps beside the store has its own tests, in test_uplink_router.py
    monkeypatch.setattr(verify, "keep_after", lambda s, r: None)
    s = Settings(**{**S.__dict__, "db_path": str(tmp_path / "tvgw.db")})
    assert verify.main(s, lg, record_to_store=True) == 1
    out, err = capsys.readouterr()
    assert out.splitlines()[0] == "OK   ruleset" and len(out.splitlines()) == len(verify.PLAIN) - 3  # (cast)
    assert err == "tvgw verify: could not record the run: database is locked\n"
    assert verify.main(s, lg, record_to_store=True, as_json=True) == 1
    out, err = capsys.readouterr()
    doc = json.loads(out)  # stdout stays parseable
    assert set(doc) == {"ok", "checks", "counters"} and doc["ok"] is True and "could not record" in err
    assert (
        doc["checks"][0] == {"name": "ruleset", "ok": True, "detail": ""}  # (events) warn only where set
        and doc["counters"][0][0] == "DoT/DoQ"
    )


def test_an_old_or_unreadable_adguard_fails_the_version_floor(lg):
    exe = ("/opt/AdGuardHome/AdGuardHome", "--version")
    old = verify.check(S, lg, **gateway({exe: "AdGuard Home, version v0.107.70\n"}), resolve=resolver())
    assert old.failures == [
        "FAIL adguard_version: v0.107.70 is below v0.107.79, the release with the 2026 DoH and DoQ fixes;"
        " download the new release and run: sudo tvgw adguard upgrade <its AdGuardHome binary>"
    ]
    assert old.versions == {"adguard": "v0.107.70"}  # still recorded: the brief says what is running
    there = gateway({exe: ""}, mtimes={exe[0]: 1.0})  # the binary is there but says nothing usable
    mute = verify.check(S, lg, **there, resolve=resolver())
    assert mute.failures == [
        "FAIL adguard_version: could not read it from /opt/AdGuardHome/AdGuardHome --version"
    ]
    assert mute.versions == {}


def test_a_gateway_one_release_behind_the_pin_passes_both_adguard_checks(lg):
    """(pass 4) The pin moved to v0.107.80 on 2026-11-05 and the floor stayed at v0.107.79, so the reference
    gateway runs a release behind the pin until its owner upgrades. adguard_version judges the floor
    alone and adguard_pinned only that AdGuard cannot update itself: neither may FAIL, nor WARN, a
    working gateway for being behind the pin, or every gateway would turn red on the day a pin moves."""
    from tvgw import aghinstall

    behind = verify.ADGUARD_MIN
    if behind >= aghinstall.pin_version():  # a floor raised to the pin leaves no gateway behind it
        pytest.skip("the floor is the pin: no working gateway runs a release behind it")
    line = f"AdGuard Home, version v{'.'.join(map(str, behind))}\n"
    r = verify.check(
        S, lg, **gateway({("/opt/AdGuardHome/AdGuardHome", "--version"): line}), resolve=resolver()
    )
    by = {c.name: c for c in r.checks}
    for name in ("adguard_version", "adguard_pinned"):
        assert by[name].ok and not by[name].warn, by[name].line()
    assert by["adguard_version"].detail == "v" + ".".join(map(str, behind))
    assert r.ok, r.failures


def test_a_missing_adguard_is_named_with_the_install_hint(lg):
    """(packaging) AdGuard Home is a checked dependency, never bundled: when the binary is not there at
    all the line says so and how to install it, instead of a version it could not read."""
    gone = verify.check(
        S, lg, **gateway({("/opt/AdGuardHome/AdGuardHome", "--version"): ""}), resolve=resolver()
    )
    (line,) = [f for f in gone.failures if "adguard_version" in f]
    assert line.startswith(
        "FAIL adguard_version: AdGuard Home is not installed (/opt/AdGuardHome/AdGuardHome missing);"
    )
    assert "install it with sudo tvgw adguard install, which fetches the release tvgw pins" in line
    assert gone.versions == {}


def test_record_stores_the_versions_for_the_brief(lg, tmp_path):
    from tvgw import db, queries

    r = verify.check(S, lg, **gateway(), resolve=resolver())
    conn = db.connect(str(tmp_path / "t.db"))
    verify.record(conn, r)
    assert conn.execute("SELECT value FROM meta WHERE key='adguard_version'").fetchone() == ("v0.107.79",)
    cov = queries.coverage(conn, r.t - 60, r.t + 60, now=r.t + 60)
    assert cov["adguard_version"] == "v0.107.79"


def test_the_dns_gate_is_checked_only_while_on_and_its_structure_is_the_check(lg):
    from dataclasses import replace

    off = verify.check(replace(S, dnsgate="off"), lg, **gateway(), resolve=resolver())
    assert "dnsgate" not in [c.name for c in off.checks] and off.ok
    gone = verify.check(
        S, lg, **gateway({("nft", "list", "table", "inet", "tvgw_gate"): ""}), resolve=resolver()
    )
    assert gone.failures == ["FAIL dnsgate: missing: set, counting rule"]
    down = gateway(
        {
            ("systemctl", "is-active", *verify.SERVICES, "tvgw-dnsgate"): "active\n" * len(verify.SERVICES)
            + "inactive\n"
        }
    )
    assert verify.check(S, lg, **down, resolve=resolver()).failures == ["FAIL services: down: tvgw-dnsgate"]
    assert verify.set_size(GATE_SET_JSON) == 3 and verify.set_size("") == 0 and verify.set_size("junk") == 0


GATE = "TV to an address DNS never returned"


def reload_files(before: int, after: int, t: float) -> tuple[dict, dict]:
    """tvgw-apply's counter listings either side of a reload at `t`: (files, mtimes) for gateway()."""
    files = {
        verify.RELOADS[0]: listing((GATE, before, 0)) + "\n",
        verify.RELOADS[1]: listing((GATE, after, 0)),
    }
    return files, {verify.RELOADS[0]: t, verify.RELOADS[1]: t + 0.05}


def test_a_reload_between_two_snapshots_loses_nothing(lg, tmp_path):
    """Reproduced on the live store: ten applies a day each zeroed every counter, and a step that
    accrued since the last 10-minute snapshot was lost at each one (the gate read 3 with 11 samples
    logged). The listings tvgw-apply takes either side of its reload are stored as snapshots of their
    own, once, so fw_activity sees the reset itself."""
    conn = db.connect(str(tmp_path / "v.db"))
    verify.record(conn, verify.Result(counters=[(GATE, 100, 0)], t=NOW - 600))
    files, mtimes = reload_files(130, 0, NOW - 300)  # 30 more before the reload, then zero
    host = gateway(
        {("nft", "-j", "list", "table", "inet", "tvgw_gate"): listing((GATE, 20, 0))}, files, mtimes
    )
    r = verify.check(S, lg, **host, resolve=resolver())
    assert [t for t, _ in r.reloads] == [NOW - 300, NOW - 299.95]
    verify.record(conn, r)
    assert dict(queries.fw_activity(conn, NOW - 3600, NOW + 1))[GATE] == 30 + 20  # was 20: the 30 were lost
    verify.record(conn, verify.check(S, lg, **host, resolve=resolver()))  # the same pair again: stored once
    assert conn.execute("SELECT COUNT(*) FROM fw_counters WHERE t < ?", (NOW - 200,)).fetchone() == (3,)


def test_a_reload_pair_older_than_the_last_snapshot_or_half_written_is_not_stored(lg, tmp_path):
    """An apply that ran while the last run was taking its snapshot, or a pair caught between its two
    renames, would read as a reset that never happened: counted twice is worse than lost."""
    conn = db.connect(str(tmp_path / "v.db"))
    verify.record(conn, verify.Result(counters=[(GATE, 100, 0)], t=NOW - 600))
    files, mtimes = reload_files(130, 0, NOW - 900)
    verify.record(conn, verify.check(S, lg, **gateway(files=files, mtimes=mtimes), resolve=resolver()))
    assert conn.execute("SELECT COUNT(*) FROM fw_counters WHERE t < ?", (NOW - 600,)).fetchone() == (0,)
    files, mtimes = reload_files(130, 0, NOW - 300)
    mtimes[verify.RELOADS[1]] = NOW - 900  # the after listing is the previous apply's
    assert verify.check(S, lg, **gateway(files=files, mtimes=mtimes), resolve=resolver()).reloads == []
    only_before = gateway(files={verify.RELOADS[0]: files[verify.RELOADS[0]]}, mtimes=mtimes)
    assert verify.check(S, lg, **only_before, resolve=resolver()).reloads == []


def test_a_second_network_path_in_the_tv_reading_fails_verify_and_an_unknown_one_does_not(lg):
    """Design decision 40. verify reads the last hourly TV reading file, never the TV."""
    reading = "read 2026-10-26T15:20:00-05:00\noption.livePlus = off\n"
    good = reading + "network.wired.state = connected\nnetwork.wifi.state = disconnected\n"
    good += "network.wifiDirect.state = disconnected\n"
    good += "network.wifi.tethering = off\nnetwork.bluetooth.tethering = off\npower = Active\n"
    r = verify.check(S, lg, **gateway(files={S.tvcheck_txt: good}), resolve=resolver())
    (c,) = [c for c in r.checks if c.name == "tv_paths"]
    assert c.ok and c.detail == (
        "wired connected, Wi-Fi disconnected, Wi-Fi Direct disconnected (read 2026-10-26T15:20:00-05:00)"
    )
    bad = good.replace("network.wifi.state = disconnected", "network.wifi.state = connected").replace(
        "network.bluetooth.tethering = off", "network.bluetooth.tethering = on"
    )
    r = verify.check(S, lg, **gateway(files={S.tvcheck_txt: bad}), resolve=resolver())
    (c,) = [c for c in r.checks if c.name == "tv_paths"]
    assert not c.ok and not r.ok
    # a failure's detail is kept in the verify history: it names no time of the reading (decision 90)
    assert c.detail == "second path: Wi-Fi connected, Bluetooth tethering on"
    # no reading, a reading without the keys, and a reading with a read error all pass and say why
    for text, detail in (
        ("", "no TV reading yet"),
        (reading, "the reading at 2026-10-26T15:20:00-05:00 has no network paths"),
        (
            reading + "network.paths = ERR RuntimeError 404\n",
            "the reading at 2026-10-26T15:20:00-05:00 has no network paths",
        ),
    ):
        r = verify.check(S, lg, **gateway(files={S.tvcheck_txt: text}), resolve=resolver())
        (c,) = [c for c in r.checks if c.name == "tv_paths"]
        assert c.ok and c.detail == detail, (text, c.detail)
    assert verify.reading_paths("garbage\nnetwork.wifi.state = connected\n") == ("", {})


# ---- (events) the flow log, the gate's fill and the VPN boundary (design decisions 43 and 44) ----


def flowlog_check(files=None, cmds=None, sockets=None, ruleset=RULESET):
    host = gateway(cmds, files)
    return verify.flowlog_check(host["run"], host["read"], ruleset, sockets or host["sockets"])


def test_the_flow_log_hears_the_tv_and_its_drop_count_is_a_counter_series(lg):
    check, drops = flowlog_check()
    assert check.ok and not check.warn and drops == 7
    assert check.detail == "TV connections only; 7 events dropped since the logger started"
    # two event sockets (a logger that subscribed twice) are summed
    two = [flowlog.NetlinkSocket(900 + i, 12, 1, 4, 3) for i in range(2)]
    assert flowlog_check(sockets=lambda pid: two)[1] == 6


def test_events_off_without_the_rule_is_a_flow_log_that_records_nothing():
    """nf_conntrack_events=0 gives events only to connections a rule marks: with the rule gone (a
    hand-edited table, an old tvgw-apply after a rollback) the logger runs and hears nothing."""
    bare = RULESET.replace("ct event set destroy", "accept")
    check, drops = flowlog_check(ruleset=bare)
    assert not check.ok and "no ct_events rule" in check.detail and drops is None
    # with the table not loaded at all the ruleset check is the one that fails; this one goes on
    assert flowlog_check(ruleset="")[0].ok


def test_events_at_the_kernel_default_work_but_warn():
    check, drops = flowlog_check(files={verify.EVENTS_KEY: "2\n"})
    assert check.ok and check.warn and drops == 7
    assert "nf_conntrack_events=2: every connection on the box" in check.detail
    assert check.line().startswith("WARN flowlog_events: ")


@pytest.mark.parametrize(
    ("pid", "sockets", "says"),
    [
        ("0\n", None, "has no running process"),
        ("", None, "has no running process"),
        ("4242\n", lambda pid: [], "holds no conntrack event socket"),
    ],
)
def test_a_logger_without_an_event_socket_fails(pid, sockets, says):
    cmds = {("systemctl", "show", "-p", "MainPID", "--value", "tvgw-flowlog"): pid}
    check, drops = flowlog_check(cmds=cmds, sockets=sockets)
    assert not check.ok and says in check.detail and drops is None


def test_descriptors_verify_may_not_read_say_so():
    def denied(pid):
        raise PermissionError(13, "Permission denied")

    check, drops = flowlog_check(sockets=denied)
    assert not check.ok and check.detail == "cannot read /proc/4242/fd (run as root)" and drops is None


def test_no_drop_snapshot_is_stored_when_no_socket_was_read(lg):
    cmds = {("systemctl", "show", "-p", "MainPID", "--value", "tvgw-flowlog"): "0\n"}
    r = verify.check(S, lg, **gateway(cmds), resolve=resolver())
    assert flowlog.DROPS_RULE not in [rule for rule, _, _ in r.counters]  # unknown, not zero


def test_the_flow_log_check_reads_a_real_proc_tree(lg, tmp_path):
    """main() hands check() flowlog.event_sockets; with a fake /proc it finds the logger's socket."""
    from test_flowlog import fake_proc

    proc = fake_proc(tmp_path)
    host = {**gateway(), "sockets": lambda pid: flowlog.event_sockets(pid, proc)}
    r = verify.check(S, lg, **host, resolve=resolver())
    assert (flowlog.DROPS_RULE, 31, 0) in r.counters


def gate_listing(n: int, size: int | None) -> str:
    s = {"name": "resolved4", "elem": [{"elem": {"val": f"203.0.113.{i}"}} for i in range(n)]}
    if size is not None:
        s["size"] = size
    return json.dumps({"nftables": [{"set": s}]})


def test_a_gate_set_over_half_full_warns_and_never_fails(lg):
    """A set near its size loses addresses; with the refresh it holds a day of distinct answers, so
    half full is the TV or the feeder doing something new. A warning: nothing about it is an outage."""
    key = ("nft", "-j", "list", "set", "inet", "tvgw_gate", "resolved4")
    full = verify.check(S, lg, **gateway({key: gate_listing(3, 4)}), resolve=resolver())
    gate = next(c for c in full.checks if c.name == "dnsgate")
    assert full.ok and gate.ok and gate.warn
    assert gate.detail == "3 of 4 addresses in the set, over 50%: what is the TV resolving?"
    half = verify.check(S, lg, **gateway({key: gate_listing(2, 4)}), resolve=resolver())
    assert not next(c for c in half.checks if c.name == "dnsgate").warn  # exactly half: no
    assert verify.set_fill(gate_listing(5, None)) == (5, verify.GATE_SIZE)  # size not printed
    assert verify.set_fill("") == (0, verify.GATE_SIZE)


def test_a_warning_reaches_the_json_and_a_plain_check_keeps_its_old_shape(lg, monkeypatch, capsys):
    key = ("nft", "-j", "list", "set", "inet", "tvgw_gate", "resolved4")
    patch_gateway(monkeypatch, gateway({key: gate_listing(3, 4)}))
    assert verify.main(S, lg, as_json=True) == 0
    checks = {c["name"]: c for c in json.loads(capsys.readouterr().out)["checks"]}
    assert checks["dnsgate"]["warn"] is True and "warn" not in checks["ruleset"]


def test_the_vpn_uplink_follows_the_tunnel_vpn_if_finds(lg):
    """PIA 3.8.0 makes WireGuard the default: with wgpia0 there and no tun0, auto expects wgpia0; a
    named tunnel is expected whether or not it is up."""
    vpn = Settings(**{**S.__dict__, "uplink": "vpn"})
    wg = {"/proc/sys/net/ipv4/conf/wgpia0/forwarding": "1\n"}
    route = {
        ("ip", "-j", "route", "get", "1.1.1.1", "from", "10.10.10.17", "iif", "eth0"): '[{"dev": "wgpia0"}]'
    }
    r = verify.check(vpn, lg, **gateway(route, wg), resolve=resolver())
    assert next(c for c in r.checks if c.name == "tv_route").ok
    assert next(c for c in r.checks if c.name == "forwarding").ok
    assert r.vpn == {"vpn_if": "auto", "device": "wgpia0", "pia": None}
    named = Settings(**{**vpn.__dict__, "vpn_if": "wg0"})
    r = verify.check(named, lg, **gateway(route, wg), resolve=resolver())
    assert "expected wg0" in next(c for c in r.checks if c.name == "tv_route").detail
    assert r.vpn["device"] == "wg0"


def test_pia_state_is_read_when_the_tool_answers_and_recorded_for_the_brief(lg, tmp_path):
    host = gateway(
        {tuple(verify.PIA_STATE): "Connected\n"}, {"/proc/sys/net/ipv4/conf/tun0/forwarding": "0\n"}
    )
    r = verify.check(S, lg, **host, resolve=resolver())
    assert r.vpn == {"vpn_if": "auto", "device": "tun0", "pia": "Connected"}
    assert verify.PIA_STATE[:2] == ["timeout", "5"]  # a daemon that hangs cannot hold the run
    conn = db.connect(str(tmp_path / "v.db"))
    verify.record(conn, r)
    assert queries.vpn_boundary(conn) == {**r.vpn, "t": r.t, "seen_t": r.t}
    # no tool: nothing to say, and the brief says nothing
    r = verify.check(S, lg, **gateway(), resolve=resolver())
    assert r.vpn["pia"] is None


@pytest.mark.parametrize(
    "out",
    [
        "Error: unable to connect to the daemon\n",
        "usage: piactl [options] command\n",
        "Private Internet Access 3.8.0\nConnected\n",  # a banner first is not a state
        "connected\n",
        "",
    ],
)
def test_only_a_state_piactl_knows_is_recorded_as_pias(lg, out):
    """An error, a usage message or a banner on stdout would otherwise read as PIA's state on the
    Coverage line, and turn on the leak red line's gate."""
    host = gateway({tuple(verify.PIA_STATE): out}, {"/proc/sys/net/ipv4/conf/tun0/forwarding": "0\n"})
    assert verify.check(S, lg, **host, resolve=resolver()).vpn["pia"] is None


def test_every_state_piactl_prints_is_kept(lg):
    for state in sorted(verify.PIA_STATES):
        assert verify.pia_state(f"  {state}\n") == state


def test_a_run_that_sees_a_vpn_marks_the_store_as_having_one_and_a_run_that_does_not_keeps_it(lg, tmp_path):
    conn = db.connect(str(tmp_path / "v.db"))
    host = gateway(
        {tuple(verify.PIA_STATE): "Connected\n"}, {"/proc/sys/net/ipv4/conf/tun0/forwarding": "0\n"}
    )
    seen = verify.check(S, lg, **host, resolve=resolver())
    verify.record(conn, seen)
    # the daemon down: no tunnel, and piactl answers nothing
    down = verify.check(S, lg, **gateway(), resolve=resolver())
    down.t = seen.t + 600
    verify.record(conn, down)
    boundary = queries.vpn_boundary(conn)
    assert boundary["device"] is None and boundary["pia"] is None
    assert boundary["seen_t"] == seen.t


# ---- (reliability) store_version ------------------------------------------------------------------------
def test_a_store_a_newer_tvgw_wrote_fails_the_run_plainly_and_names_both_ways_out(lg):
    """A rollback deploy's own verify used to pass while every writer refused the store and the record had
    stopped."""
    newer = str(db.SCHEMA_VERSION + 1)
    r = verify.check(S, lg, **gateway(meta={**HEALTHY_META, "schema": newer}), resolve=resolver())
    (c,) = [c for c in r.checks if c.name == "store_version"]
    assert not c.ok and not r.ok and not c.warn
    assert c.detail == (
        f"a newer tvgw wrote the store (schema {newer}); this tvgw knows schema {db.SCHEMA_VERSION} at most and"
        " records nothing: install the newer tvgw again, or put back a copy made before it (tvgw restore"
        " --check FILE tests one)"
    )
    assert "store_version" not in verify.FAIL_AFTER  # never held at WARN as the new checks are


@pytest.mark.parametrize(
    ("meta", "ok", "detail"),
    [
        ({"schema": "13"}, True, f"schema 13; this tvgw's is {db.SCHEMA_VERSION}"),
        (
            {"schema": str(db.SCHEMA_VERSION)},
            True,
            f"schema {db.SCHEMA_VERSION}; this tvgw's is {db.SCHEMA_VERSION}",
        ),
        ({}, True, "the store records no version yet"),
        (None, True, "the store could not be read"),
        ({"schema": "x"}, False, None),
    ],
)
def test_the_store_version_check_passes_any_version_this_tvgw_can_write(meta, ok, detail):
    c = verify.store_version_check(meta)
    assert c.ok is ok and (detail is None or c.detail == detail)


def test_the_check_reads_the_version_through_store_meta(tmp_path):
    path = tmp_path / "tvgw.db"
    db.connect(str(path)).close()
    assert verify.store_meta(str(path))["schema"] == str(db.SCHEMA_VERSION)


# ---- (revert) the hold tvgw-apply leaves (design decision 65, its note of 2026-11-08) ----------------------


def held_reader(line: str):
    path = f"{S.state_dir}/{verify.HELD_FILE}"
    return lambda p: line if p == path else ""


def test_an_undone_apply_fails_and_names_what_is_not_in_force():
    """The restore copies the files ruleset_unchanged and applied_current compare back, so both read clean
    while the rules from before run. apply_held says what was undone, when, at which step, and what of
    the settings is therefore not in force, in words a person reads and with no address in them."""
    at = int(time.mktime((2026, 11, 8, 21, 14, 0, 0, 0, -1)))
    c = verify.apply_held_check(S, held_reader(f"{at} reverted adtech {'a' * 64} ADTECH_PORT_WALL,doh4\n"))
    assert c is not None and not c.ok and not c.warn
    assert c.detail == (
        "the gateway undid the apply at 21:14 on 2026-11-08: its test failed after it, at the step 'adtech'"
        " (a connection to LG's ad and content-recognition ports is refused); not in force: the setting"
        " ADTECH_PORT_WALL, the DoH resolver list. The rules from before hold"
    )
    assert "a" * 64 not in c.detail  # the fingerprint is the script's, not the reader's


def test_an_apply_put_back_after_it_did_not_finish_warns():
    c = verify.apply_held_check(S, held_reader("1793000000 interrupted reboot " + "b" * 64 + " -\n"))
    assert c is not None and c.ok and c.warn
    assert "did not finish (the gateway restarted in the middle of it)" in c.detail
    assert c.detail.endswith("tries the change again once its test passes (what it changed is not known)")


def test_with_no_hold_the_check_says_so_only_while_an_apply_is_confirmed():

    assert verify.apply_held_check(S, held_reader("")) is None  # APPLY_CONFIRM=off: no line at all
    on = dataclasses.replace(S, apply_confirm="report")
    c = verify.apply_held_check(on, held_reader(""))
    assert c is not None and c.ok and not c.warn and c.detail == "no apply is held back"
    # a hold left from a time the setting was on still shows, whatever the setting says now
    assert verify.apply_held_check(S, held_reader("x reverted dot - -\n")).detail.startswith(
        "the gateway undid the apply at an unknown time"
    )


# ---- (quiet) a recorded run's failure is looked at once more (design decision 111) -------------------------
CHECKS = ("ruleset", "tv_route", "gw_reply_route")


def looked_at(monkeypatch, tmp_path, *runs: tuple[str, ...]) -> tuple[Settings, list]:
    """main() on a gateway whose runs fail the checks `runs` names, one run a call to `check`, each
    10 seconds after the one before; returns the settings and every call to `check` and to `pause`, in
    order. A failed check's detail is one the spool may never hold."""
    results = iter(
        verify.Result([verify.Check(n, n not in failed, "via tun0" if n in failed else "") for n in CHECKS], t=NOW + 10 * i)
        for i, failed in enumerate(runs)
    )  # fmt: skip
    seen: list = []
    monkeypatch.setattr(verify, "check", lambda *a, **k: seen.append(("check", a, k)) or next(results))
    monkeypatch.setattr(verify, "pause", lambda seconds: seen.append(("pause", seconds)))
    return dataclasses.replace(
        S, db_path=str(tmp_path / "tvgw.db"), state_dir=str(tmp_path), ledger="off"
    ), seen


@pytest.mark.parametrize(
    ("record", "runs", "spool"),
    [
        (True, [("tv_route",), ()], "verify\trecheck\ttv_route"),
        (True, [("tv_route", "gw_reply_route"), ()], "verify\trecheck\ttv_route\tgw_reply_route"),
        (True, [("tv_route",), ("tv_route",)], None),  # both looks failed: the failure it is
        (True, [()], None),  # a pass is not looked at again
        (False, [("tv_route",)], None),  # `tvgw verify` shows a person what it sees
    ],
    ids=["passed-again", "two-passed-again", "failed-twice", "passed", "not-recorded"],
)
def test_a_recorded_failure_is_looked_at_once_more_and_the_second_look_is_the_run(
    monkeypatch, tmp_path, capsys, status_file, lg, record, runs, spool
):
    """F3: one recorded run read `tv_route: via tun0` for the second of an address change, and it stood in
    the reports as a red line for ten days. Now a recorded run with a failed check waits RECHECK_PAUSE and
    looks once more with the same arguments; nothing of the first look is printed, written or stored, and
    a failure that passed is one line of check names in the change ledger's spool."""
    s, seen = looked_at(monkeypatch, tmp_path, *runs)
    code = verify.main(s, lg, record_to_store=record)
    last, t = runs[-1], NOW + 10 * (len(runs) - 1)
    assert [e if e[0] == "pause" else e[0] for e in seen] == (
        ["check", ("pause", 8.0), "check"] if len(runs) == 2 else ["check"]  # the 8 seconds the pages say
    )
    assert seen[0][1:] == seen[-1][1:]  # the same arguments
    assert code == (1 if last else 0)
    assert capsys.readouterr().out.splitlines() == [
        f"FAIL {n}: via tun0" if n in last else f"OK   {n}" for n in CHECKS
    ]
    said = f"fail {int(t)} {' '.join(last)}" if last else f"ok {int(t)} 3"
    assert status_file.read_text(encoding="utf-8") == said + "\n"
    if record:
        conn = db.connect(s.db_path, readonly=True)
        assert conn.execute("SELECT t, ok FROM verify").fetchall() == [(t, int(not last))]
        conn.close()
    written = tmp_path / "changes.spool"
    got = (
        [ln.split("\t", 1)[1] for ln in written.read_text(encoding="utf-8").splitlines()]
        if written.exists()
        else []
    )
    assert got == ([spool] if spool else [])


@pytest.mark.parametrize("failed", [("tv_route",), ("tv_route", "gw_reply_route")], ids=["one", "two"])
def test_the_second_looks_line_is_a_change_of_its_own_kind_in_the_ledger(monkeypatch, tmp_path, lg, failed):
    from tvgw import ledger

    s, _ = looked_at(monkeypatch, tmp_path, failed, ())
    assert verify.main(s, lg, record_to_store=True) == 0
    (line,) = (tmp_path / "changes.spool").read_text(encoding="utf-8").splitlines()
    row = ledger._spool_row(line.split("\t"), s, None)
    assert (row.source, row.kind, row.subject, row.detail) == (
        "verify",
        "check_recheck",
        ",".join(failed),
        None,
    )
    assert ledger.KINDS["check_recheck"] == ("B", 0, "a check failed once and passed when looked at again")
    assert "check_recheck" in ledger.GROUPS["Gateway"]
    # a line with no names, or another verb, is one this version cannot read
    assert ledger._spool_row(["1", "verify", "recheck"], s, None) is None
    assert ledger._spool_row(["1", "verify", "looked", "tv_route"], s, None) is None
    assert verify.RECHECK_PAUSE > probe.SPACING  # the second look's probe finds the allowance whole


def test_a_spool_that_cannot_be_written_is_a_line_on_stderr_never_a_failed_run(
    monkeypatch, tmp_path, capsys, lg
):
    s, _ = looked_at(monkeypatch, tmp_path, ("tv_route",), ())
    s = dataclasses.replace(s, state_dir=str(tmp_path / "gone"))
    assert verify.main(s, lg, record_to_store=True) == 0
    assert capsys.readouterr().err.startswith(
        "tvgw verify: could not note the second look in the change ledger: "
    )


# ---- (decision 130) what a recorded run keeps for `tvgw status` ---------------------------------------------

BOOT_ID, NEXT_BOOT = "0f0e0d0c-0b0a-4909-8807-060504030201", "1f2e3d4c-5b6a-4798-8877-665544332211"
MIDNIGHT = NOW - 10 * 3600  # Monday 26 October 2026, 00:00 in the tests' zone
SITE = (
    "192.0.2.1",
    "203.0.113.9",
    "tracker.example.com",
    "deb.example.org",
    "eth0",
    "00:00:5e:00:53:17",
    "leanback",
)


def recording(tmp_path) -> Settings:
    tmp_path.mkdir(parents=True, exist_ok=True)
    return dataclasses.replace(S, db_path=str(tmp_path / "tvgw.db"), state_dir=str(tmp_path), ledger="off")


def recorded(monkeypatch, s, lg, t, failed=(), boot=BOOT_ID, uptime=3600.0):
    """One `tvgw verify --record` run at `t` whose checks `failed` fail (each with a detail the log may never
    hold), on a gateway up `uptime` seconds since the boot `boot`; returns its exit status."""
    from tvgw import since

    names = (*CHECKS, "tv_paths")
    result = verify.Result([verify.Check(n, n not in failed, f"via {SITE[0]} on {SITE[4]}" if n in failed else "") for n in names], t=t)  # fmt: skip
    monkeypatch.setattr(verify, "check", lambda *a, **k: result)
    files = {since.BOOT_ID: boot + "\n", "/proc/uptime": f"{uptime:.2f} 1.00\n"}
    monkeypatch.setattr(verify, "read_file", lambda path: files.get(path, ""))
    return verify.main(s, lg, record_to_store=True)


def log_of(path) -> list[tuple[str, ...]]:
    return [tuple(ln.split("\t")) for ln in path.read_text(encoding="utf-8").splitlines()]


def change(conn, t, kind, subject="", detail=None, t_end=None):
    conn.execute(
        "INSERT INTO changes(t, t_end, t_precision, source, kind, subject, detail, controllable, effect_class)"
        " VALUES (?,?,1,'test',?,?,?,0,'A')",
        (t, t_end, kind, subject, detail),
    )


def test_a_recorded_run_writes_each_change_once_and_never_what_stayed_the_same(
    monkeypatch, tmp_path, lg, since_log
):
    """(decision 130) One line per change against the run before, read from the log's own lines: a check that
    fails, the same check holding again, a new boot at the time it started, a new version of tvgw."""
    from tvgw import __version__, since

    s = recording(tmp_path)
    assert recorded(monkeypatch, s, lg, NOW) == 0
    assert log_of(since_log) == [
        (str(int(NOW - 3600)), "boot", BOOT_ID, "the gateway restarted"),
        (str(int(NOW)), "version", __version__, f"tvgw {__version__} was installed"),
    ]
    assert recorded(monkeypatch, s, lg, NOW + 600, failed=("tv_route",)) == 1
    assert recorded(monkeypatch, s, lg, NOW + 1200, failed=("tv_route",)) == 1  # the same: nothing
    assert recorded(monkeypatch, s, lg, NOW + 1800) == 0
    assert recorded(monkeypatch, s, lg, NOW + 2400) == 0
    assert recorded(monkeypatch, s, lg, NOW + 3000, boot=NEXT_BOOT, uptime=60) == 0
    monkeypatch.setattr(since, "__version__", "0.9.0")
    assert recorded(monkeypatch, s, lg, NOW + 3600, boot=NEXT_BOOT, uptime=660) == 0
    assert recorded(monkeypatch, s, lg, NOW + 4200, boot=NEXT_BOOT, uptime=1260) == 0
    assert log_of(since_log)[2:] == [
        (str(int(NOW + 600)), "check-failed", "tv_route", 'the check "tv_route" failed'),
        (str(int(NOW + 1800)), "check-held", "tv_route", 'the check "tv_route" held again'),
        (str(int(NOW + 2940)), "boot", NEXT_BOOT, "the gateway restarted"),
        (str(int(NOW + 3600)), "version", "0.9.0", "tvgw 0.9.0 was installed"),
    ]


def test_a_recorded_run_removes_the_retired_counts_file_beside_the_status(
    monkeypatch, tmp_path, lg, since_log, status_file
):
    """(decision 146) A gateway that counted keeps counting.txt in /run until it restarts."""
    s, retired = recording(tmp_path), status_file.parent / "counting.txt"
    retired.write_text("probe counting 2026-10-23 2026-11-06\n", encoding="utf-8")
    for t in (NOW, NOW + 600):  # the second run finds none, and says nothing of it
        assert recorded(monkeypatch, s, lg, t) == 0 and not retired.exists()


def test_the_router_note_is_written_when_it_appears_and_when_it_clears(
    monkeypatch, tmp_path, lg, since_log, status_file
):
    """As `tvgw status` reads it, from the notes the run left: the silence at the time it began."""
    s = recording(tmp_path)
    notes, said = status_file.parent / verify.NOTES, {"text": ""}
    monkeypatch.setattr(verify, "keep_after", lambda s, r: notes.write_text(said["text"], encoding="utf-8"))
    for t, text in (
        (NOW, ""),
        (NOW + 600, f"uplink_router {int(NOW + 300)}\n"),
        (NOW + 1200, f"uplink_router {int(NOW + 300)}\n"),
        (NOW + 1800, f"uplink_router {int(NOW + 300)}\nuplink_no_address {int(NOW + 1500)}\n"),
        (NOW + 2400, ""),
        (NOW + 3000, ""),
    ):
        said["text"] = text
        recorded(monkeypatch, s, lg, t)
    assert [x for x in log_of(since_log) if x[1] == "uplink"] == [
        (str(int(NOW + 300)), "uplink", "uplink_router", "your router stopped answering the gateway"),
        (str(int(NOW + 1500)), "uplink", "uplink_no_address", "your router gave the gateway no address"),
        (str(int(NOW + 2400)), "uplink", "none", "your router answers the gateway again"),
    ]


def test_an_update_run_is_written_once_when_it_installed_put_back_failed_or_restarted(
    monkeypatch, tmp_path, lg, since_log
):
    from tvgw import updates

    s = recording(tmp_path)
    recorded(monkeypatch, s, lg, NOW)
    conn = db.connect(s.db_path)
    for run in (
        {"t": NOW - 3 * 86400, "trigger": "night", "result": "installed", "system": {"outcome": "installed", "count": 4}},
        {"t": NOW + 100, "trigger": "night", "result": "waited", "why": f"the TV was in use at {SITE[0]}"},
        {"t": NOW + 200, "trigger": "night", "result": "installed", "reboot": "done",
         "system": {"outcome": "installed", "count": 12, "security": 2},
         "adguard": {"outcome": "installed", "after": "v0.107.80", "before": "v0.107.79"}},
        {"t": NOW + 300, "trigger": "reboot", "result": "rolled_back", "guard": {"put_back": ["x"], "drill": False}},
        {"t": NOW + 400, "trigger": "reboot", "verify": "held", "guard": {"answered": True}},
        {"t": NOW + 500, "trigger": "night", "result": "failed", "why": f"could not resolve {SITE[3]}"},
    ):  # fmt: skip
        updates.remember(conn, run)
    conn.commit()
    conn.close()
    recorded(monkeypatch, s, lg, NOW + 600)
    recorded(monkeypatch, s, lg, NOW + 1200)
    assert [x for x in log_of(since_log) if x[1] == "update"] == [
        (
            str(int(NOW + 200)),
            "update",
            str(int(NOW + 200)),
            "12 system updates were installed; AdGuard Home v0.107.80 was installed;"
            " the gateway restarted to finish them",
        ),
        (
            str(int(NOW + 300)),
            "update",
            str(int(NOW + 300)),
            "after an update the gateway could not reach your router, so it put back what came before and"
            " restarted",
        ),
        (str(int(NOW + 500)), "update", str(int(NOW + 500)), "an update run stopped"),
    ]


def test_the_change_ledgers_rows_are_counted_by_kind_once_for_each_ingest(
    monkeypatch, tmp_path, lg, since_log
):
    """The rows the ingests that finished since the run before added, by kind, routine kinds and the TV's
    left out: a count and the kind, never a row's subject or detail."""
    s = recording(tmp_path)
    conn = db.connect(s.db_path)
    conn.execute("INSERT INTO ingest_runs(t, seconds) VALUES (?, 30)", (NOW - 3600,))
    conn.commit()
    conn.close()
    recorded(monkeypatch, s, lg, NOW)
    conn = db.connect(s.db_path)
    for t in (NOW - 1000, NOW - 500, NOW + 50):
        change(conn, t, "list_refresh", SITE[1], f'{{"host": "{SITE[2]}"}}')
    change(conn, NOW - 900, "apply", "nm-dispatcher")
    change(conn, NOW - 800, "check_level", "tv_route", '{"from": "ok", "to": "fail"}')
    change(conn, NOW - 700, "tv_link_up", SITE[4])
    change(conn, NOW - 600, "owner_pause", "start", t_end=NOW + 3000)
    change(conn, NOW - 100, "owner_pause", "end")
    change(conn, NOW - 7200, "pia_down", "Disconnected", t_end=NOW - 50)  # written when it ended
    change(conn, NOW - 7000, "wan_flap", "wlan0")  # an earlier ingest's
    conn.execute("INSERT INTO ingest_runs(t, seconds) VALUES (?, 30)", (NOW + 100,))
    conn.commit()
    conn.close()
    recorded(monkeypatch, s, lg, NOW + 600)
    recorded(monkeypatch, s, lg, NOW + 1200)
    assert [x for x in log_of(since_log) if x[1] == "ledger"] == [
        (str(int(NOW + 600)), "ledger", "list_refresh", "3 changes to the blocklists"),
        (str(int(NOW + 600)), "ledger", "owner_pause", "the shared lists were paused"),
        (str(int(NOW + 600)), "ledger", "pia_down", "the VPN was not connected for a while"),
    ]


def tv_day(conn):
    """Monday's recorded runs and the TV's port: tv_paths failed twice and held again twice, tv_side_others
    held again after failing the night before, the port came up 3 times and went down twice."""
    conn.executemany(
        "INSERT INTO verify(t, ok, failures) VALUES (?, ?, ?)",
        [
            (MIDNIGHT - 600, 0, '["FAIL tv_side_others: 1 other device"]'),
            (MIDNIGHT + 3600, 0, '["FAIL tv_paths: second path: Wi-Fi connected to leanback"]'),
            (MIDNIGHT + 7200, 1, "[]"),
            (MIDNIGHT + 10800, 0, f'["FAIL tv_paths: x", "FAIL tv_route: via {SITE[0]}"]'),
            (MIDNIGHT + 20 * 3600, 1, "[]"),
        ],
    )
    for t in (3600, 7200, 30000):
        change(conn, MIDNIGHT + t, "tv_link_up", SITE[4])
    for t in (5000, 80000):
        change(conn, MIDNIGHT + t, "tv_link_down", SITE[4])
    change(conn, MIDNIGHT + 86400 + 100, "tv_link_up", SITE[4])  # Tuesday's


def test_the_tvs_checks_and_port_are_counted_for_a_whole_day_once_and_never_with_a_time(
    monkeypatch, tmp_path, lg, since_log
):
    """The log is about the gateway, never about the TV: a TV check that fails in a run writes no line with
    its time; the finished day's counts are written once, under its midnight, after the first ingest past it."""
    from datetime import datetime
    from datetime import time as clock

    from tvgw import since

    s = recording(tmp_path)
    assert recorded(monkeypatch, s, lg, NOW, failed=("tv_paths",)) == 1
    conn = db.connect(s.db_path)
    tv_day(conn)
    conn.execute("INSERT INTO ingest_runs(t, seconds) VALUES (?, 30)", (MIDNIGHT + 86400 + 1200,))
    conn.commit()
    conn.close()
    tuesday = MIDNIGHT + 86400
    recorded(monkeypatch, s, lg, tuesday + 600, boot=NEXT_BOOT)  # before the ingest past midnight ended
    assert not [x for x in log_of(since_log) if x[2].startswith("tv_")]
    recorded(monkeypatch, s, lg, tuesday + 1800, boot=NEXT_BOOT)
    recorded(monkeypatch, s, lg, tuesday + 2400, boot=NEXT_BOOT)
    day = str(int(MIDNIGHT))
    tv = [x for x in log_of(since_log) if since.is_tv(since.parse("\t".join(x)))]
    assert tv == [
        (day, "check-failed", "tv_paths", 'the check "tv_paths" failed 2 times; it held again each time'),
        (day, "check-held", "tv_side_others", 'the check "tv_side_others" held again'),
        (day, "ledger", "tv_link_down", "the TV's port went down 2 times"),
        (day, "ledger", "tv_link_up", "the TV's port came up 3 times"),
    ]
    assert all(datetime.fromtimestamp(int(x[0])).time() == clock(0) for x in tv)


@pytest.mark.parametrize("fault", ["a folder at its path", "a fault of its own"])
def test_a_log_that_cannot_be_written_is_one_warning_and_the_run_is_as_it_was(
    monkeypatch, tmp_path, lg, capsys, status_file, fault
):
    from tvgw import since

    runs, errs = {}, {}
    for name in ("kept", "lost"):
        s = recording(tmp_path / name)
        if name == "lost" and fault == "a folder at its path":
            (tmp_path / "log").mkdir()
            monkeypatch.setattr(since, "LOG", str(tmp_path / "log"))
        elif name == "lost":
            monkeypatch.setattr(since, "_uplink", lambda r, before: 1 / 0)
        code = recorded(monkeypatch, s, lg, NOW, failed=("tv_route",))
        out, errs[name] = capsys.readouterr()
        conn = db.connect(s.db_path, readonly=True)
        stored = conn.execute("SELECT t, ok, failures FROM verify").fetchall()
        conn.close()
        levels = (tmp_path / name / verify.LEVELS_FILE).read_text(encoding="utf-8")
        runs[name] = (code, out, status_file.read_text(encoding="utf-8"), levels, stored)
    assert runs["lost"] == runs["kept"] and runs["kept"][0] == 1
    warning = errs["lost"].removeprefix(errs["kept"])
    assert warning.startswith("tvgw verify: could not keep what changed for tvgw status: ")
    assert warning.count("\n") == 1 and warning.endswith("\n")


def test_past_2000_lines_the_log_is_rewritten_whole_with_its_newest_1500(
    monkeypatch, tmp_path, lg, since_log
):
    import stat

    from tvgw import durable, since

    s = recording(tmp_path)
    old = [f"{1700000000 + i}\tledger\tlist_refresh\t1 change to the blocklists\n" for i in range(1998)]
    since_log.write_text("".join(old), encoding="utf-8")
    since_log.chmod(0o640)
    replaced = []
    real = durable.replace
    monkeypatch.setattr(since.durable, "replace", lambda *a, **k: replaced.append(a[0]) or real(*a, **k))
    recorded(monkeypatch, s, lg, NOW)  # its boot and version: 2,000 lines, appended
    lines = since_log.read_text(encoding="utf-8").splitlines(keepends=True)
    assert len(lines) == 2000 and lines[:1998] == old and replaced == []
    recorded(monkeypatch, s, lg, NOW + 600, failed=("tv_route",))  # one more: rewritten
    lines = since_log.read_text(encoding="utf-8").splitlines(keepends=True)
    assert replaced == [since.LOG] and len(lines) == 1500
    assert (
        lines[0] == old[501]
        and lines[-1] == f'{int(NOW + 600)}\tcheck-failed\ttv_route\tthe check "tv_route" failed\n'
    )
    assert stat.S_IMODE(os.stat(since_log).st_mode) == 0o640
    recorded(monkeypatch, s, lg, NOW + 1200, failed=("tv_route",))  # what the run before saw survived it
    assert since_log.read_text(encoding="utf-8").splitlines(keepends=True) == lines


def test_no_line_of_any_kind_holds_a_host_name_an_app_or_an_address(
    monkeypatch, tmp_path, lg, since_log, status_file
):
    """Every kind written from a store, a notes file and checks that all hold the site's names, apps and
    addresses: none of them reaches the log."""
    import re

    from tvgw import since, updates

    s = recording(tmp_path)
    conn = db.connect(s.db_path)
    conn.execute("INSERT INTO ingest_runs(t, seconds) VALUES (?, 30)", (MIDNIGHT - 3600,))
    conn.commit()
    conn.close()
    recorded(monkeypatch, s, lg, NOW, failed=("tv_route", "tv_paths"))
    conn = db.connect(s.db_path)
    tv_day(conn)
    change(conn, NOW + 100, "admit", SITE[2], f'{{"lines": ["{SITE[1]} {SITE[5]}"]}}')
    change(conn, NOW + 200, "a_kind_from_later", SITE[1], SITE[6])
    conn.execute("INSERT INTO ingest_runs(t, seconds) VALUES (?, 30)", (MIDNIGHT + 86400 + 1200,))
    updates.remember(conn, {"t": NOW + 300, "trigger": "night", "result": "installed", "why": SITE[3],
                            "tvgw": {"outcome": "installed", "after": SITE[1]}})  # fmt: skip
    conn.commit()
    conn.close()
    (status_file.parent / verify.NOTES).write_text(f"uplink_router {int(NOW + 600)}\n", encoding="utf-8")
    monkeypatch.setattr(verify, "keep_after", lambda s, r: None)
    recorded(monkeypatch, s, lg, MIDNIGHT + 86400 + 1800, boot=NEXT_BOOT)
    (status_file.parent / verify.NOTES).unlink()
    recorded(monkeypatch, s, lg, MIDNIGHT + 86400 + 2400, boot=NEXT_BOOT)
    text = since_log.read_text(encoding="utf-8")
    assert {x[1] for x in log_of(since_log)} == since.KINDS
    for planted in SITE:
        assert planted not in text, planted
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text)  # an IPv4 address
    assert not re.search(r"\b[0-9a-f]{2}(:[0-9a-f]{2}){5}\b", text)  # a MAC
    assert not re.search(r"\b[a-z0-9-]+\.(com|org|net|example|test|lan|local|home|arpa)\b", text)  # a host
    assert "a new version of tvgw was installed" in text  # a version that is not one is not said
