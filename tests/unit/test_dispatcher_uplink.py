"""(uplink) The NetworkManager dispatcher's words on the uplink's address and router: `addr=` and `gw=`
(changed, same or new) on the spool line of the uplink's `up` and `dhcp4-change`, the addresses kept in
/run/tvgw/wan.last and never in the spool, and the ledger rows the words become. (quiet) A renewal that
moved neither, with the kernel as the last apply left it, runs no apply and says `apply=skipped`.

The dispatcher is a POSIX script NetworkManager runs with `sh`: it runs here under dash where the machine
has it, else under sh, with NetworkManager's own variables (IP4_ADDRESS_0 as "address/prefix gateway",
IP4_GATEWAY) set as it sets them, and `nft` and `ip` stand-ins first on its PATH."""

import hashlib
import os
import re
import shlex
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
from conftest import ROOT
from ledger_store import Synth

from tvgw import ingest, ledger, plain
from tvgw.config import Settings

SHELL = shutil.which("dash") or shutil.which("sh")
pytestmark = pytest.mark.skipif(SHELL is None, reason="the dispatcher is a POSIX script")
ADDR, NEW_ADDR = "192.0.2.48", "192.0.2.53"
ROUTER, NEW_ROUTER = "192.0.2.1", "192.0.2.254"
# (quiet) the dispatcher's three reads of the kernel, each (command, arguments), and the kernel as the last
# apply left a gateway in direct mode: each read's (exit status, what it prints). MISSING: no such command
NFT = ("nft", "-s list table inet tvgw")
RULE = ("ip", "rule show priority 60")
ROUTE = ("ip", "-4 route show table 100 default")
LISTING = (
    'table inet tvgw {\n\tchain tv_out {\n\t\tcounter drop comment "only via the chosen uplink"\n\t}\n}\n'
)
WHOLE = {
    NFT: (0, LISTING),
    RULE: (0, "60:\tfrom 10.10.10.0/24 lookup 100"),
    ROUTE: (0, f"default via {ROUTER} dev wlan1"),
}
MISSING = None
READS = {"nft": NFT, "rule": RULE, "route": ROUTE}  # a test's names for them
# the hash of the listing tvgw-apply's loaded() keeps, the second line of /run/tvgw/loaded.inet-tvgw
RECORD = hashlib.sha256(LISTING.encode()).hexdigest()


class Dispatcher:
    """The shipped dispatcher with its paths moved under tmp_path, the apply replaced by a stub, and `nft`
    and `ip` by stand-ins that answer as the kernel each event is given (WHOLE unless a test says)."""

    def __init__(self, tmp_path: Path):
        self.tmp = tmp_path
        text = (ROOT / "deploy" / "networkmanager" / "90-tvgw-dispatcher").read_text(encoding="utf-8")
        (tmp_path / "tvgw.conf").write_text("TV_IF=enp1s0\nWAN_IF=wlan1\n", encoding="utf-8")
        apply = tmp_path / "apply"
        apply.write_text(f"#!/bin/sh\necho applied >>{tmp_path}/applied\n", encoding="utf-8")
        apply.chmod(0o755)
        self.run_dir = tmp_path / "rundir" / "tvgw"
        self.spool = tmp_path / "changes.spool"
        self.bin = tmp_path / "bin"
        self.bin.mkdir()
        script = (
            text.replace("/etc/tvgw/tvgw.conf", str(tmp_path / "tvgw.conf"))
            .replace("/usr/local/sbin/tvgw-apply", str(apply))
            .replace("/var/lib/tvgw/changes.spool", str(self.spool))
            .replace("/run/tvgw", str(self.run_dir))
        )
        assert "/run/tvgw" not in script
        self.path = tmp_path / "dispatcher"
        self.path.write_text(script, encoding="utf-8")
        (tmp_path / "rundir").mkdir()

    def kernel(self, reads: dict) -> None:
        """Each command answers its reads as `reads` says, a read that fails with a word on stderr as the
        real ones do, and fails any other; a command with a MISSING read is not there: the shell's own 127,
        and its word on stderr."""
        for cmd in ("nft", "ip"):
            mine = {args: answer for (c, args), answer in reads.items() if c == cmd}
            if MISSING in mine.values():
                body = 'exec "$0.missing" "$@"\n'
            else:
                cases = "".join(
                    f"{shlex.quote(a)}) printf '%s' {shlex.quote(out)}; rc={rc} ;;\n"
                    for a, (rc, out) in mine.items()
                )
                body = f'rc=1\ncase "$*" in\n{cases}esac\n[ "$rc" = 0 ] || echo "{cmd}: failed" >&2\nexit "$rc"\n'
            (self.bin / cmd).write_text("#!/bin/sh\n" + body, encoding="utf-8")
            (self.bin / cmd).chmod(0o755)

    def remember(self, listed: str | None, hashing: bool) -> None:
        """The record tvgw-apply's loaded() leaves of the main table, once there is a run directory: the hash
        of what the load defined, then `listed`, the hash of its listing; MISSING, no record. Without
        `hashing`, no sha256sum."""
        record = self.run_dir / "loaded.inet-tvgw"
        if listed is MISSING:
            record.unlink(missing_ok=True)
        elif self.run_dir.is_dir():
            record.write_text(f"{'d' * 64}\n{listed}\n", encoding="utf-8")
        missing = self.bin / "sha256sum"
        missing.unlink(missing_ok=True)
        if not hashing:
            missing.write_text('#!/bin/sh\nexec "$0.missing" "$@"\n', encoding="utf-8")
            missing.chmod(0o755)

    def __call__(
        self,
        iface: str,
        action: str,
        addr: str | None = None,
        gw: str | None = None,
        record: str | None = RECORD,
        hashing: bool = True,
        **kernel,
    ) -> None:
        self.kernel({**WHOLE, **{READS[k]: v for k, v in kernel.items()}})
        self.remember(record, hashing)
        env = {"PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}"}
        if addr is not None:
            env["IP4_ADDRESS_0"] = f"{addr}/24 {gw or ''}".rstrip()
        if gw is not None:
            env["IP4_GATEWAY"] = gw
        out = subprocess.run(
            [SHELL, str(self.path), iface, action], capture_output=True, text=True, encoding="utf-8", env=env
        )
        assert out.returncode == 0 and out.stderr == "", out.stderr

    def rows(self) -> list[list[str]]:
        return [line.split("\t")[1:] for line in self.spool.read_text(encoding="utf-8").splitlines()]

    def applies(self) -> int:
        applied = self.tmp / "applied"
        return applied.read_text(encoding="utf-8").count("applied") if applied.exists() else 0


def test_the_uplinks_events_say_whether_its_address_and_router_moved_and_never_which(tmp_path):
    d = Dispatcher(tmp_path)
    d("wlan1", "up", ADDR, ROUTER)  # the first since boot: nothing to compare with
    d("wlan1", "dhcp4-change", ADDR, ROUTER)  # a renewal
    d("wlan1", "dhcp4-change", NEW_ADDR, ROUTER)  # 2026-11-02, 19:46: the router moved the address
    d("wlan1", "dhcp4-change", NEW_ADDR, NEW_ROUTER)  # a new router on the same lease
    d("wlan1", "down")
    d("enp1s0", "up", "10.10.10.1", None)  # the TV port: never compared
    assert d.rows() == [
        ["dispatcher", "wlan1", "up", "addr=new", "gw=new"],
        ["dispatcher", "wlan1", "dhcp4-change", "addr=same", "gw=same", "apply=skipped"],
        ["dispatcher", "wlan1", "dhcp4-change", "addr=changed", "gw=same"],
        ["dispatcher", "wlan1", "dhcp4-change", "addr=same", "gw=changed"],
        ["dispatcher", "wlan1", "down"],
        ["dispatcher", "enp1s0", "up"],
    ]
    spool = d.spool.read_text(encoding="utf-8")
    assert not any(a in spool for a in (ADDR, NEW_ADDR, ROUTER, NEW_ROUTER))
    last = d.run_dir / "wan.last"
    assert last.read_text(encoding="utf-8") == f"{NEW_ADDR}/24 {NEW_ROUTER}\n"
    assert stat.S_IMODE(last.stat().st_mode) == 0o600
    assert stat.S_IMODE(d.run_dir.stat().st_mode) == 0o755  # the dispatcher made it as tvgw-apply would
    assert d.applies() == 4  # (quiet) every up and DHCP event but the renewal that moved nothing


def test_an_event_without_an_address_compares_nothing_and_still_applies(tmp_path):
    d = Dispatcher(tmp_path)
    d("wlan1", "up")
    assert d.rows() == [["dispatcher", "wlan1", "up"]]
    assert not (d.run_dir / "wan.last").exists()
    assert d.applies() == 1


# ---- (quiet) a renewal that moved nothing runs no apply -----------------------------------------------------
RENEWAL = ("wlan1", "dhcp4-change", ADDR, ROUTER)


@pytest.mark.parametrize(
    "kernel",
    [{}, {"rule": (0, ""), "route": (0, "")}, {"rule": (0, ""), "route": (2, "")}],
    ids=["direct", "no-rule-60", "no-rule-60-route-unread"],
)
def test_a_renewal_that_moved_nothing_with_the_kernel_as_the_last_apply_left_it_runs_no_apply(
    tmp_path, kernel
):
    """F1: 200 of 239 applies on the reference gateway came from a renewal that changed nothing: the main
    table listed as the last apply recorded it, and table 100 with its default route. Without rule 60 (not
    direct mode) that route is not asked for: its absence is no doubt there."""
    d = Dispatcher(tmp_path)
    d("wlan1", "up", ADDR, ROUTER)
    d(*RENEWAL, **kernel)
    assert d.rows()[-1] == ["dispatcher", "wlan1", "dhcp4-change", "addr=same", "gw=same", "apply=skipped"]
    assert d.applies() == 1  # the up's alone


@pytest.mark.parametrize(
    ("event", "kernel"),
    [
        (("wlan1", "up", ADDR, ROUTER), {}),  # the link came back: table 100's routes went with it
        (("enp1s0", "dhcp4-change", ADDR, ROUTER), {}),  # the TV's port
        (("tun0", "up"), {}),  # the tunnel
        (("wlan1", "dhcp4-change", NEW_ADDR, ROUTER), {}),  # addr=changed
        (("wlan1", "dhcp4-change", ADDR, NEW_ROUTER), {}),  # gw=changed
        (("wlan1", "dhcp4-change"), {}),  # no address passed: no words at all
        (RENEWAL, {"nft": (1, "")}),  # the main table is not loaded: its listing fails
        (RENEWAL, {"nft": (1, LISTING)}),  # a listing that fails after it printed the table whole
        (RENEWAL, {"nft": MISSING}),
        (RENEWAL, {"nft": (0, LISTING.replace("drop", "accept"))}),  # a rule changed since the last apply
        (RENEWAL, {"record": "0" * 64}),  # the record's hash is another
        (RENEWAL, {"record": MISSING}),  # no apply since /run was emptied left one
        (RENEWAL, {"record": "", "hashing": False}),  # an empty line, and nothing to hash with
        (RENEWAL, {"rule": (2, "")}),  # rule 60 could not be read
        (RENEWAL, {"rule": MISSING}),  # no ip
        (RENEWAL, {"route": (0, "")}),  # direct mode, and table 100 without its default route
        (RENEWAL, {"route": (2, "")}),
    ],
    ids=[
        "up", "tv-port", "tunnel", "addr-changed", "gw-changed", "no-words", "listing-fails",
        "listing-fails-whole", "no-nft", "table-changed", "record-differs", "no-record", "record-empty",
        "rule-unread", "no-ip", "no-route", "route-unread",
    ],
)  # fmt: skip
def test_every_other_event_and_any_doubt_about_the_kernel_runs_the_apply(tmp_path, event, kernel):
    d = Dispatcher(tmp_path)
    d("wlan1", "up", ADDR, ROUTER)
    d(*event, **kernel)
    assert "apply=skipped" not in d.rows()[-1] and d.applies() == 2


def test_the_first_renewal_since_boot_runs_the_apply(tmp_path):
    """addr=new: nothing to compare with, so nothing says the renewal moved nothing."""
    d = Dispatcher(tmp_path)
    d(*RENEWAL)
    assert d.rows() == [["dispatcher", "wlan1", "dhcp4-change", "addr=new", "gw=new"]] and d.applies() == 1


def test_the_dispatcher_hashes_the_main_tables_listing_as_tvgw_apply_records_it():
    """The record is tvgw-apply's: `loaded()` writes the hash of what the load defined, then its `digest` of
    `nft -s list table`, (ledger) then the hash of the load's whole text (decision 136), to
    `$LOADED.<family>-<table>`. The dispatcher reads that second line and hashes the
    same listing the same way; were the two to differ, no renewal would ever be skipped, or one would be
    skipped beside a table the hash no longer describes."""
    apply = (ROOT / "deploy" / "nftables" / "tvgw-apply").read_text(encoding="utf-8")
    script = (ROOT / "deploy" / "networkmanager" / "90-tvgw-dispatcher").read_text(encoding="utf-8")
    (digest,) = re.findall(r"^digest\(\) \{ (.+); \}$", apply, re.M)
    (loaded,) = re.findall(r"^LOADED=(\S+)", apply, re.M)
    assert 'listed=$(cast_listing "$1" "$2" 2>/dev/null | digest)' in apply
    assert (
        'printf \'%s\\n%s\\n%s\\n\' "$3" "$listed" "$4" >"$LOADED.$1-$2.tmp"' in apply
    )  # the listing's: line 2
    assert f"was=$(sed -n 2p {loaded}.inet-tvgw 2>/dev/null)" in script
    # (cast) both leave out the cast door's devices with the same awk program (design decision 126)
    (listing,) = re.findall(
        r"^cast_listing\(\) \{\n\tnft -s list table \"\$1\" \"\$2\" \|\n\t\t(awk '[^']*')\n\}$", apply, re.M
    )
    without = "\n".join(line.strip() for line in listing.splitlines())
    piped = re.search(
        r'\{ nft -s list table inet tvgw \|\| echo "tvgw: no listing"; \} \|\n\t\t(awk \'[^\']*\') \| (.+); \} 2>/dev/null\)',
        script,
    )
    assert piped and "\n".join(line.strip() for line in piped.group(1).splitlines()) == without
    assert piped.group(2) == digest


def test_the_route_the_dispatcher_reads_is_in_the_table_tvgw_apply_routes_the_tv_by():
    """The dispatcher names table 100 itself: tvgw-apply's RT_TABLE moved alone would leave it reading an
    empty table, and every renewal in direct mode would apply again."""
    apply = (ROOT / "deploy" / "nftables" / "tvgw-apply").read_text(encoding="utf-8")
    script = (ROOT / "deploy" / "networkmanager" / "90-tvgw-dispatcher").read_text(encoding="utf-8")
    assert re.findall(r"ip -4 route show table (\d+) default", script) == re.findall(
        r"^RT_TABLE=(\d+)$", apply, re.M
    )


def test_a_router_without_a_gateway_reads_as_its_own_value(tmp_path):
    d = Dispatcher(tmp_path)
    d("wlan1", "up", ADDR, None)
    d("wlan1", "dhcp4-change", ADDR, ROUTER)
    assert d.rows()[1] == ["dispatcher", "wlan1", "dhcp4-change", "addr=same", "gw=changed"]


# ---- the ledger rows -----------------------------------------------------------------------------------------
S = Settings(tv_if="enp1s0", wan_if="wlan1")


@pytest.mark.parametrize(
    ("words", "kind", "detail"),
    [
        (["addr=changed", "gw=same"], "wan_addr_change", {"addr": "changed", "gw": "same", "router": "same"}),
        (["addr=changed", "gw=changed"], "wan_addr_change", {"addr": "changed", "gw": "changed", "router": "changed"}),
        (["addr=same", "gw=changed"], "wan_gw_change", {"addr": "same", "gw": "changed"}),
        (["addr=same", "gw=same"], "dhcp_change", {"addr": "same", "gw": "same"}),
        (["addr=same", "gw=same", "apply=skipped"], "dhcp_change", {"addr": "same", "gw": "same", "apply": "skipped"}),
        (["addr=new", "gw=new"], "dhcp_change", {"addr": "new", "gw": "new"}),
        ([], "dhcp_change", {}),  # a line from a dispatcher before the words
        (["addr=192.0.2.1", "junk"], "dhcp_change", {}),  # nothing but the three words is read
    ],
)  # fmt: skip
def test_spool_row_maps_the_words_of_a_dhcp_line(words, kind, detail):
    row = ledger._spool_row(["1793020000", "dispatcher", "wlan1", "dhcp4-change", *words], S, None)
    assert (row.kind, row.subject, row.source, row.t_precision) == (kind, "wlan1", "dispatcher", 1.0)
    assert row.detail == {"action": "dhcp4-change", **detail}
    assert ledger.KINDS[kind][0] == ("A" if kind.startswith("wan_") else "B")


def test_a_reader_from_before_the_skipped_word_reads_the_renewal_as_it_did():
    """(quiet) An older tvgw takes the dispatcher's words through `_MOVED` alone, unchanged here: the new
    last word matches nothing in it, so a rollback reads the line as the renewal it always was."""
    words = ["addr=same", "gw=same", ledger.SKIPPED]
    assert dict(m.groups() for w in words if (m := ledger._MOVED.fullmatch(w))) == {
        "addr": "same",
        "gw": "same",
    }


def test_spool_row_keeps_up_and_the_tv_port_as_before():
    up = ledger._spool_row(["1", "dispatcher", "wlan1", "up", "addr=changed", "gw=same"], S, None)
    assert up.kind == "wan_link_up" and up.detail == {"action": "up", "addr": "changed", "gw": "same"}
    tv = ledger._spool_row(["1", "dispatcher", "enp1s0", "dhcp4-change", "addr=changed"], S, None)
    assert tv.kind == "dhcp_change"


# ---- the 2026-11-02 evening, with the dispatcher's words ---------------------------------------------------------
def at(hms: str) -> float:
    from datetime import datetime

    h, m, sec = (int(x) for x in hms.split(":"))
    return datetime(2026, 11, 2, h, m, sec).timestamp()


SALT = b"k" * 32


def test_the_dispatchers_row_is_the_cause_and_the_samplers_twin_is_not_written(tmp_path, lg):
    """The DHCP line at 19:46:31 now carries addr=changed: the change has the dispatcher's own time, the
    sampler's tag-derived row of the same change (seen at 19:52:10) is its explained twin and is not
    written, the five cut connections are put down to it, and the plain brief says so."""
    s = Settings(state_dir=str(tmp_path), db_path=str(tmp_path / "s.db"))
    synth = Synth(s.db_path)
    try:
        lines = [
            f"{at('19:46:31')}\tdispatcher\twlan0\tdhcp4-change\taddr=changed\tgw=same",
            f"{at('19:46:36')}\tapply\tnm-dispatcher\tchanged",
        ]
        Path(ledger.spool_path(s)).write_text("".join(line + "\n" for line in lines), encoding="utf-8")
        ledger.load_spool(synth.conn, s, ingest._tail, lambda w: None)
        for t, addr in (("19:32:10", "192.0.2.48"), ("19:42:10", "192.0.2.48"), ("19:52:10", "192.0.2.53")):
            synth.sample(at(t), wan_addr_tag=ledger.wan_addr_tag(SALT, addr, ROUTER))
        ledger.derive_all(synth.conn, s)
        for i in range(5):
            synth.conn.execute(
                "INSERT INTO flows(t_start, t_end, proto, dst, dport, sport, bytes_down, state, timeout_left)"
                " VALUES (?, ?, 'tcp', '203.0.113.9', 443, ?, 1000, 'ESTABLISHED', 431000)",
                (at("19:30:00"), at("19:46:36"), 41000 + i),
            )
        synth.conn.commit()
        rows = synth.conn.execute("SELECT source, t FROM changes WHERE kind = 'wan_addr_change'").fetchall()
        assert rows == [("dispatcher", at("19:46:31"))]
        sec = ledger.section(synth.conn, lg, at("19:40:00"), at("20:10:00"), at("21:00:00"))
        assert sec["evidence"]["by_cause"] == {"uplink address changed": 5}
        assert sec["evidence"]["cut_first"]["uplink address changed"] == at("19:46:36")
        tier, text = plain.action({"changes_in_effect": sec}, lg)
        assert tier == "act" and text.endswith("reserve this computer's address in your router's settings.")
    finally:
        synth.close()
