"""The firewall's apply, the 10-minute check and the gateway's own fixes, each run without its sandbox and then
under it, from the same state (design decision 164).

These are the units the TV's internet stands on. A sandbox line that stops the apply at a start leaves the TV
dark, and one that makes a check fail falsely sets the fixes running. So each run is judged by what it leaves: the
firewall in the kernel, the routes, the TV port's switches, each check's level, what the store was given, the
files with their modes. All of it, and the journal, must be the same with the sandbox and without, and the journal
of the confined run may name no refusal. The fourth unit of decision 164, tvgw-walls, puts a wall up under its
sandbox in test_container_watch.py.

Last, a line that stops the apply is put into the unit, and the installer must find it, take the sandbox out and
leave the TV online, and put the sandbox back with the next version.

The gateway is installed as in test_container_confined_jobs.py, with the template's APPLY_CONFIRM=revert and
TV_PROBE=on, so an apply over a firewall in force tests the TV's path before and after, and undoes itself."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass

import ctr
import pytest
from ctr import TV_IF, TV_IP

pytestmark = pytest.mark.container

UNITS = ctr.ROOT / "deploy" / "systemd"
STATE = "/var/lib/tvgw"
KEPT = "/root/state-before"  # the state directory as every run finds it, all but the captures
BLOCKED = "/etc/tvgw/block4.txt"  # the owner's own list of refused addresses
FILTER = "/opt/AdGuardHome"
# every timer is active, as the `services` check wants it, and never due: no run but the tests' own
NEVER = "[Timer]\nOnBootSec=\nOnUnitActiveSec=\nOnCalendar=\nOnCalendar=2099-01-01\n"
# a restart of the firewall's unit that is only its apply: the rules in force stay until it replaces them
NO_STOP = "/etc/systemd/system/tvgw.service.d/no-stop.conf"
# A Raspberry Pi's vcgencmd asks the firmware through a device of its own, and a check that cannot open it
# says nothing of it. The stand-in's device is another character device that a container's host has (fuse)
FIRMWARE = "#!/bin/sh\nexec 3<>/dev/vcio || exit 1\necho throttled=0x50000\n"

# a program of the owner's that listens on the home network with no filter against the TV. The check warns of it,
# and would say that all is well if it could not see whose the socket is
STRANGER = "container-stranger"

KERNEL = f"""
for table in $(nft list tables | sed 's/^table //; s/ /,/' | sort); do nft -s -t list table ${{table/,/ }}; done
for name in doh4 block4; do nft list set inet tvgw $name; done
ip rule; ip route show table 100
sysctl net.ipv4.ip_forward net.ipv4.conf.{TV_IF}.forwarding net.ipv4.conf.{TV_IF}.rp_filter \
  net.ipv6.conf.{TV_IF}.disable_ipv6 net.netfilter.nf_conntrack_acct net.netfilter.nf_conntrack_timestamp \
  net.netfilter.nf_conntrack_tcp_timeout_established net.netfilter.nf_conntrack_events
cat /run/tvgw/settings.applied /run/tvgw/inputs.applied
"""
# what the newest recorded run gave the store: its verdict, which readings of the gateway it could take (a source
# that cannot be read is an empty column, and says nothing), the probe's own verdict and the counters' rules
RECORDED = """
import json
from tvgw import config, db
c = db.connect(config.load().db_path, readonly=True)
def newest(what, table):
    found = c.execute(f"SELECT {what} FROM {table} WHERE t = (SELECT MAX(t) FROM {table})")
    names = [d[0] for d in found.description]
    return [dict(zip(names, row)) for row in found]
(sample,), rules = newest("*", "gw_samples"), newest("rule", "fw_counters")
probe = json.loads(sample["tv_probe"] or "{}")
probe.pop("ms", None)
print(json.dumps({
    "verdict": newest("ok, failures", "verify"),
    "sampled": sorted(name for name, value in sample.items() if value is not None),
    "throttled": sample["throttled"], "probe": probe, "rules": sorted(r["rule"] for r in rules),
    "meta": sorted(key for (key,) in c.execute("SELECT key FROM meta")),
}))
"""
# the filter's answers for the TV's update servers and the owner's rules out of its settings, as a hand that
# edits them would leave it
EMPTIED = f"""
import yaml
from tvgw import adguardcfg
path = "{FILTER}/AdGuardHome.yaml"
doc = adguardcfg.load_yaml(path)
doc["user_rules"] = []
# in place, and without asking to create it: the file is the filter's own user's in a directory that user may
# write (design decision 165), where the kernel refuses root a creating open (fs.protected_regular)
with open(path, "r+", encoding="utf-8") as fh:
    fh.truncate()
    fh.write(yaml.safe_dump(doc))
"""


@pytest.fixture(scope="module")
def gw(gateway) -> ctr.Gateway:
    """An installed gateway whose lists are loaded and whose checks have run once, with no timer that is ever due,
    and its state directory kept as it is now."""
    gateway.keep("settings.conf", gateway.write_settings({}))
    gateway.add_tv()
    gateway.sh("tvgw adguard install")
    for stage, passes in (("bringup", (0,)), ("apply", (0, 76))):
        out = gateway.installer(stage)
        assert out.returncode in passes, (out.stdout + out.stderr)[-2000:]
    assert gateway.lease()["ip"] == TV_IP
    gateway.write("/root/never.conf", NEVER)
    gateway.sh(
        "cd /etc/systemd/system; for t in tvgw-*.timer; do install -D -m 644 /root/never.conf $t.d/never.conf; done;"
        " systemctl daemon-reload; systemctl restart $(systemctl list-units -q --plain 'tvgw-*.timer' | cut -d' ' -f1)"
    )
    busy = "systemctl list-units -q --state=activating 'tvgw-*.service'"
    assert ctr.poll(lambda: not gateway.sh(busy).stdout.strip(), timeout=600, interval=2), (
        "a first run did not end"
    )
    gateway.sh("mknod /dev/vcio c 10 229")
    gateway.sh(f"systemd-run --unit {STRANGER} python3 -m http.server --directory /srv 8099")
    gateway.write("/usr/local/bin/vcgencmd", FIRMWARE, mode="0755")
    ctr.settle(gateway.verify, gateway.settling(), timeout=900)  # the lists load; a test says what must hold
    gateway.sh("systemctl start tvgw-verify.service", check=False, timeout=400)
    gateway.sh(f"rsync -a --exclude /pcap/ {STATE}/ {KEPT}/")
    return gateway


@dataclass(frozen=True)
class Run:
    """What one run of a unit left: all of it must be the same with the sandbox and without."""

    result: str
    said: tuple[str, ...]
    files: tuple[str, ...]
    left: object


def run(gw: ctr.Gateway, unit: str, text: str, prepare: Callable, work: Callable) -> Run:
    """One run of `unit` under `text`, from the state as it was kept: `prepare` is what it finds, and `work`
    starts it and reads what it left."""
    gw.sh(f"rsync -a --inplace --delete --exclude /pcap/ {KEPT}/ {STATE}/")
    prepare(gw)
    gw.write(f"/etc/systemd/system/{unit}.service", text)
    since = gw.sh("systemctl daemon-reload; journalctl --sync; date +%s.%N").stdout.strip()
    left = work(gw)
    said = gw.sh(f"journalctl --sync; journalctl -u {unit} -o cat --no-pager --since @{since}").stdout
    result = gw.sh(f"systemctl show {unit} -p Result -p ExecMainStatus").stdout
    gw.keep(f"{unit}.txt", f"{text}\n---\n{said}\n---\n{result}{left}\n")
    found = f"find {STATE} /run/tvgw /run/lock -path {STATE}/pcap -prune -o -printf '%y %m %u:%g %p\\n'"
    files = sorted(set(ctr.timeless(gw.sh(found).stdout)))
    return Run(result, tuple(ctr.timeless(said)), tuple(files), left)


def alike(gw: ctr.Gateway, unit: str, prepare: Callable, work: Callable, says: tuple[str, ...] = ()) -> Run:
    """The unit's run under its sandbox, which did what the run without it did, and both said so."""
    shipped = (UNITS / f"{unit}.service").read_text(encoding="utf-8")
    bare = run(gw, unit, ctr.unconfined(shipped), prepare, work)
    unsaid = [words for words in says if not any(re.search(words, line) for line in bare.said)]
    assert not unsaid, "\n".join([bare.result, *unsaid, "--- it said", *bare.said])
    confined = run(gw, unit, shipped, prepare, work)
    assert not [line for line in confined.said if ctr.REFUSED.search(line)]
    assert confined == bare
    return confined


# ---- the firewall -----------------------------------------------------------------------------------------


def dark(gw: ctr.Gateway) -> None:
    """Nothing of an apply's is in force, as at a boot: this one makes every table, route and switch."""
    gw.sh(
        f"rm -f {NO_STOP}; systemctl daemon-reload; systemctl stop tvgw; nft delete table inet tvgw_gate;"
        f" ip route flush table 100; rm -f /run/tvgw/*.applied /run/tvgw/loaded.* /run/tvgw/counters.*;"
        f" sysctl -qw net.ipv4.conf.{TV_IF}.rp_filter=0 net.ipv6.conf.{TV_IF}.disable_ipv6=0"
        " net.netfilter.nf_conntrack_acct=0 net.netfilter.nf_conntrack_timestamp=0"
    )
    assert "table inet tvgw {" not in gw.sh("nft list ruleset").stdout


def in_force(gw: ctr.Gateway) -> None:
    """The firewall is loaded and a probe of it passed a moment ago, so the apply may test itself."""
    gw.write(NO_STOP, "[Service]\nExecStop=\n")
    gw.sh("systemctl daemon-reload; /usr/local/sbin/tvgw-apply; tvgw probe", timeout=600)


def cut_off(gw: ctr.Gateway) -> None:
    """The next apply refuses the TV most of the internet, its own servers with it."""
    in_force(gw)
    gw.sh(
        f"cp -n {BLOCKED} /root/block4.before; printf '32.0.0.0/3\\n64.0.0.0/2\\n128.0.0.0/2\\n' >>{BLOCKED}"
    )


def started(gw: ctr.Gateway) -> object:
    """The unit restarted, then an apply by hand after it, and what each put in force."""
    gw.sh("systemctl restart tvgw", check=False, timeout=600)
    at_start = gw.sh(KERNEL).stdout
    gw.sh(f"[ ! -e /root/block4.before ] || mv /root/block4.before {BLOCKED}; /usr/local/sbin/tvgw-apply")
    assert gw.sh(KERNEL).stdout == at_start
    armed = gw.sh("systemctl list-units -q --all 'tvgw-apply-restore*'").stdout
    return at_start, armed


@dataclass(frozen=True)
class Start:
    """What the firewall's unit finds when it is started, and the words that say what it did."""

    finds: Callable[[ctr.Gateway], None]
    says: tuple[str, ...]


def reloaded(gw: ctr.Gateway) -> object:
    """The unit up, then reloaded, as the installer does it: what that left in force, and that it went on."""
    gw.sh("systemctl start tvgw", timeout=300)
    out = gw.sh("systemctl reload tvgw", check=False, timeout=300)
    status = gw.sh(
        "systemctl show tvgw -p ActiveState -p ReloadResult; systemctl show tvgw -p ExecReload"
    ).stdout
    return out.returncode, re.findall(r"^\w+=\w+$|\bstatus=\d+", status, re.MULTILINE), gw.sh(KERNEL).stdout


STARTS = {
    "at a boot": Start(dark, (r"^tvgw: applied \(",)),
    "over a firewall in force": Start(
        in_force, (r"^tvgw: applied \(", r"^tvgw: confirm: pass \(before the apply: pass")
    ),
    "with rules that cut the TV off": Start(
        cut_off, (r"^tvgw: applied \(", r"last-good was put back, and the probe now says: pass")
    ),
}


@pytest.mark.parametrize("start", STARTS.values(), ids=STARTS)
def test_the_firewalls_unit_puts_the_same_rules_in_force_under_its_sandbox(gw, start):
    confined = alike(gw, "tvgw", start.finds, started, start.says)
    in_kernel, armed = confined.left
    assert f"net.ipv4.conf.{TV_IF}.forwarding = 1" in in_kernel and "TV DNS aimed elsewhere" in in_kernel
    assert not armed  # the timer that would have put the old rules back


def test_a_reload_of_the_firewalls_unit_is_an_apply_in_place_under_its_sandbox(gw):
    """What every install does (design decision 164). The unit stays up, and the apply tests itself."""
    confined = alike(gw, "tvgw", in_force, reloaded, (r"^tvgw: confirm: pass \(before the apply: pass",))
    code, status, in_kernel = confined.left
    assert code == 0 and set(status) == {"ActiveState=active", "ReloadResult=success", "status=0"}
    assert f"net.ipv4.conf.{TV_IF}.forwarding = 1" in in_kernel and "TV DNS aimed elsewhere" in in_kernel


def test_the_firewalls_unit_stops_under_its_sandbox_and_leaves_the_tv_dark(gw):
    """The ExecStop lines, each of which may fail alone without a word."""

    def stopped(gw: ctr.Gateway) -> str:
        gw.sh("systemctl start tvgw; systemctl stop tvgw", timeout=300)
        return gw.sh(f"nft list tables; ip rule; cat /proc/sys/net/ipv4/conf/{TV_IF}/forwarding").stdout

    left = alike(gw, "tvgw", dark, stopped).left
    gw.sh("systemctl start tvgw", timeout=300)
    assert "table inet tvgw\n" not in left and "60:" not in left and left.endswith("\n0\n")


# ---- the check --------------------------------------------------------------------------------------------


def path_due(gw: ctr.Gateway) -> None:
    """The probe is due its connection out, and its allowance for refusals is whole."""
    gw.sh("/usr/local/sbin/tvgw-apply; rm -f /run/tvgw/probe.path /run/tvgw/probe.end")


def checked(gw: ctr.Gateway) -> object:
    gw.sh("systemctl start tvgw-verify", check=False, timeout=400)
    verdict, _, *failed = gw.read("/run/tvgw/status.txt").split()
    levels = json.loads(gw.read(f"{STATE}/check-levels.json"))["levels"]
    connected = gw.read("/run/tvgw/probe.path").split()[1]
    return levels, (verdict, *failed), connected, json.loads(gw.py(RECORDED).stdout)


def test_the_check_finds_the_same_under_its_sandbox_and_records_it(gw):
    """A check that could not read something says so by a level; a reading of the gateway that could not be taken
    says nothing, so the columns that were filled are compared too."""
    levels, _, connected, stored = alike(gw, "tvgw-verify", path_due, checked).left
    wrong = {name for name, level in levels.items() if level == "fail"}
    # the container has its host's clock, which a workstation's VM may not sync
    assert wrong <= {"clock_synced"} and levels["tv_probe"] == "ok"
    # a run that failed looks a second time, and its probe then has no connection out due: the first one's counts
    assert stored["probe"]["v"] == connected == "pass"
    assert stored["throttled"] == 0x50000 and levels["listeners"] == "warn"


# ---- the gateway's own fixes -----------------------------------------------------------------------------


def broken(gw: ctr.Gateway) -> None:
    """One thing wrong for each place a fix writes to: no firewall, a filter whose settings were emptied, and a
    filter free to replace itself, as an AdGuard Home set up by hand is."""
    gw.sh(
        "sed -i 's/ \"--no-check-update\"//' /etc/systemd/system/AdGuardHome.service;"
        " rm -f /etc/systemd/system/AdGuardHome.service.d/20-tvgw-no-update.conf;"
        " systemctl daemon-reload; systemctl stop AdGuardHome"
    )
    gw.py(EMPTIED)
    gw.sh("systemctl start AdGuardHome; nft delete table inet tvgw")


def healed(gw: ctr.Gateway) -> object:
    """The request left as the check leaves it, which the path unit sees; the start here waits for that run."""
    gw.write("/run/tvgw/heal.request", "ruleset\nresolver_rewrite\nadguard_pinned\n", mode="0600")
    gw.sh("systemctl start tvgw-heal", timeout=900)
    lines = gw.read(f"{STATE}/changes.spool").splitlines()
    fixes = [fields[2:] for line in lines if (fields := line.split("\t"))[1:2] == ["heal"]]
    dropin = gw.sh("cat /etc/systemd/system/AdGuardHome.service.d/20-tvgw-no-update.conf").stdout
    return fixes, dropin, gw.sh(KERNEL).stdout


def test_the_gateways_own_fixes_are_made_under_their_sandbox(gw):
    fixes, _, _ = alike(gw, "tvgw-heal", broken, healed).left
    assert fixes == [
        ["ruleset", "tvgw-apply", "0", "held"],
        ["resolver_rewrite", "tvgw-adguard-apply", "0", "held"],
        ["adguard_pinned", "tvgw-adguard-service", "0", "held"],
    ]


# ---- what each may write ---------------------------------------------------------------------------------
WRITES = {
    "tvgw": {"/run", STATE},
    "tvgw-walls": {"/run", STATE},
    "tvgw-verify": {"/run", STATE},
    "tvgw-heal": {"/run", STATE, FILTER, "/etc/systemd/system", "/etc/avahi/services"},
    "tvgw-watch": {"/run/tvgw", STATE, FILTER},
    "tvgw-analyst": {STATE, FILTER},
    "tvgw-analyst-weekly": {STATE, FILTER},
}


@pytest.mark.parametrize("unit", WRITES)
def test_a_unit_may_write_its_own_places_and_nothing_else(gw, unit):
    """The announcement to casting devices has no test of its own here: the guest has no avahi, so what heal's
    fix for it needs is this line."""
    gw.sh("install -d /etc/avahi/services")
    writable = gw.writable(unit)
    if "/run" in writable:  # all of it, whatever else is mounted under it
        writable = {path for path in writable if not path.startswith("/run/")}
    assert writable == WRITES[unit]


# ---- a sandbox that stops the apply ----------------------------------------------------------------------

DROPIN = "/etc/systemd/system/tvgw.service.d/unconfined.conf"
NOTE = (
    f"{STATE}/apply-unconfined"  # when the installer took the sandbox out, by which version, and the journal
)
SOURCE = f"{ctr.SRC}/deploy/systemd/tvgw.service"  # the unit the installer installs
STOPS = "ProtectKernelModules=yes"  # it hides the modules from the apply's modprobe, which ends the apply
HOLDS = f"systemctl show tvgw {' '.join(f'-p {key}' for key in ctr.CONFINING)}"


def installed(gw: ctr.Gateway) -> str:
    """One more install, from a firewall in force, under which the TV is online; what it printed."""
    gw.sh(f"rm -f {NO_STOP}; systemctl daemon-reload; systemctl restart tvgw; tvgw probe", timeout=300)
    since = gw.sh("date +%s").stdout.strip()
    out = gw.installer(None)
    assert out.returncode in (0, 1) and "installed (tvgw" in out.stdout, (out.stdout + out.stderr)[-3000:]
    assert gw.sh("systemctl is-active tvgw").stdout == "active\n"
    assert "TV DNS aimed elsewhere" in gw.sh("nft list table inet tvgw").stdout
    opened, said = gw.tv_connects(gw.outside_address())
    assert opened, said
    gw.keep(
        "installed.txt", gw.sh(f"journalctl --sync; journalctl -u tvgw --no-pager --since @{since}").stdout
    )
    return out.stderr


def confined_check(gw: ctr.Gateway) -> dict:
    out = gw.sh("tvgw verify --json", check=False, timeout=300)
    return next(
        c for c in ctr.parse_verify(out.returncode, out.stdout).checks if c["name"] == "apply_confined"
    )


def test_a_sandbox_that_stops_the_apply_is_taken_out_by_the_install_and_the_tv_stays_online(gw):
    """Found at the next start of the computer, such a line would leave the TV with no internet."""
    shipped = (UNITS / "tvgw.service").read_text(encoding="utf-8")
    gw.write("/etc/systemd/system/tvgw.service", ctr.unconfined(shipped))
    bare = gw.sh(f"systemctl daemon-reload; {HOLDS}").stdout
    gw.write("/etc/systemd/system/tvgw.service", shipped)
    gw.sh("systemctl daemon-reload")
    gw.write(SOURCE, shipped.replace("NoNewPrivileges=yes\n", f"NoNewPrivileges=yes\n{STOPS}\n"))
    said = installed(gw)
    assert "WARNING: the firewall's apply failed under its unit's sandbox and worked without it" in said
    gw.keep("apply-unconfined.txt", note := gw.read(NOTE))
    assert re.match(r"\d+ \d\S+\n", note) and "modprobe" in note, note
    assert gw.sh(f"stat -c '%a %U' {NOTE}").stdout == "600 root\n"
    assert gw.read(DROPIN) == (UNITS / "unconfined.conf").read_text(encoding="utf-8")
    assert gw.sh(HOLDS).stdout == bare  # every line of the sandbox is out, the one that stops the apply too
    assert not gw.sh(f"ls {STATE}/apply-held {STATE}/last-good/armed", check=False).stdout
    check = confined_check(gw)
    assert check["ok"] and check["warn"] and "without its sandbox since 20" in check["detail"]
    gw.sh("systemctl stop tvgw; systemctl start tvgw", timeout=300)  # as the next start of the computer
    assert gw.tv_connects(gw.outside_address())[0]


def test_the_next_versions_install_tries_the_sandbox_again(gw):
    shipped = (UNITS / "tvgw.service").read_text(encoding="utf-8")
    gw.write(SOURCE, shipped)
    assert "sandbox" not in installed(gw)
    assert gw.sh(f"ls {DROPIN}").stdout  # the same version: the sandbox stays out
    gw.sh(f"sed -i '1s/ .*/ 0.0.1/' {NOTE}")  # an earlier version took it out
    assert "sandbox" not in installed(gw)
    assert not gw.sh(f"ls {DROPIN} {NOTE}", check=False).stdout
    assert "ProtectSystem=strict" in gw.sh(HOLDS).stdout.splitlines()
    said = gw.sh("journalctl --sync; journalctl -u tvgw -o cat --no-pager -n 6").stdout
    assert "Reloaded tvgw.service" in said and not ctr.REFUSED.search(said), said
    check = confined_check(gw)
    assert check["ok"] and not check.get("warn")
