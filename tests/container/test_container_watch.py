"""The watch over the gateway's own blocks (design decision 158), on systemd as an owner has it: the path unit
starts the service when the live reading writes a line and when the hourly job leaves its request, and a gateway
with no block of its own has nothing to do. Then the two things it is for, done by the service under its sandbox
with a real filter: a block of the gateway's own is taken back the moment an app fails to start behind it, and a
name a shared list refused is allowed when an app fails to start, and kept once the app starts (design decision
159). Last, a port wall the gateway put up by itself: the watch has it opened when an app fails to start behind
it, through a second path unit, and the night run puts one up that counted clean (design decisions 160 and 161).
What each decides is the unit tests' (tests/unit/test_watch.py, test_wallnight.py)."""

from __future__ import annotations

import json
import re
import time

import ctr
import pytest
from ctr import GW_IP, OUTSIDE

pytestmark = pytest.mark.container

# the guest's own files and unit, as tvlive.EVENTS_FILE, watch.PLACE, watch.REQUEST and verify.WATCH_PATH
# name them: the runner has no tvgw to import them from
EVENTS = "/var/lib/tvgw/tvlive-events.log"
PLACE, REQUEST = "/run/tvgw/watch.place", "/run/tvgw/watch.request"
SHOW = "systemctl show tvgw-watch.service -p ActiveState,Result,InvocationID"
OWN_RULES, FILTER = "/var/lib/tvgw/auto.rules", "/opt/AdGuardHome/AdGuardHome.yaml"
HOME = "com.webos.app.home"
# one app for each test: two quick exits of one app within ten minutes count as one failure that came twice
BREAKS, REPAIRED, WALLED = "com.example.first", "com.example.second", "com.example.third"
# the gateway's own port walls, as ports.DECIDED, the apply's record and the change ledger's spool name them
DECIDED, APPLIED = "/var/lib/tvgw/walls.decided", "/run/tvgw/settings.applied"
SPOOL = "/var/lib/tvgw/changes.spool"
WALLS_SHOW = "systemctl show tvgw-walls.service -p ActiveState,Result,InvocationID"
ODD_PORT = 5222
REFUSES, COUNTS = "STRICT_PORTS: only web, NTP and DNS", "STRICT_PORTS=no: count only"
# The kernel keeps the log of a container's own firewall from everybody: a network namespace that is not the
# host's logs nothing (net.netfilter.nf_log_all_netns). So the one line the wall would have logged is added to
# what the real journalctl prints, which still has to be able to read the journal under the unit's sandbox
KERNEL_LINES = "/run/tvgw-container/kernel.txt"
JOURNALCTL = f"""#!/bin/sh
/usr/bin/journalctl "$@"
code=$?
case "$*" in *_TRANSPORT=kernel*) cat {KERNEL_LINES} 2>/dev/null ;; esac
exit $code
"""
# two weeks of a count with nothing in it, and the TV online on each of their days (ports.strict_readiness); and
# no sample of the TV port's bytes, so the night run measures them itself (quiet.decide)
COUNTED_CLEAN = f"""
import time
from tvgw import config, db
conn = db.connect(config.load().db_path, timeout=60)
now = time.time()
conn.execute("DELETE FROM fw_counters WHERE rule LIKE 'STRICT_PORTS%'")
conn.execute("DELETE FROM oddport")
conn.execute("DELETE FROM gw_samples")
for day in range(15, -1, -1):
    t = now - day * 86400 - 60
    conn.execute("INSERT INTO fw_counters(t, rule, packets, bytes) VALUES (?, '{COUNTS}', 0, 0)", (t,))
    conn.execute("INSERT INTO flows(t_start, t_end, proto, dst, dport) VALUES (?, ?, 'tcp', '203.0.113.10', 443)",
                 (t, t + 1))
conn.commit()
"""
# names that have an address, so that an answer is told from a refusal: one for the gateway's own block, one for
# the shared list
BLOCKED, LISTED = f"api.{OUTSIDE}", f"gist.{OUTSIDE}"
REFUSAL = ["0.0.0.0"]  # the filter's blocked answer
# the least that makes an app one the gateway has seen working (didit.eligible): on an earlier day, a name of no
# known tracker reached between two hourly readings that found the app in front
SEEN_WORKING = """
import sys, time
from tvgw import config, db
conn = db.connect(config.load().db_path, timeout=60)
for i, app in enumerate(sys.argv[1:]):
    t = time.time() - 2 * 86400 + i * 7200
    conn.executemany("INSERT INTO tvstate(t, power, app) VALUES (?, 'Active', ?)", [(t, app), (t + 1800, app)])
    conn.execute("INSERT INTO tls(t, dst, dport, sport, sni) VALUES (?, '203.0.113.10', 443, 40000, ?)",
                 (t + 900, f"cdn.player{i}.example"))
conn.commit()
"""
# the files AdGuard Home keeps its enabled lists in, those of the profile's shared tracker lists first
LISTS = """
import json
from tvgw import adguardcfg, config, listguard, profile
s = config.load()
shared = {url for _, url in profile.load(s.profile).tracking_filters()}
held = listguard.enabled(adguardcfg.load_yaml(s.adguard_yaml), listguard.filters_dir(s))
print(json.dumps([x.path for x in sorted(held, key=lambda x: x.url not in shared)]))
"""


@pytest.fixture(scope="module")
def gw(gateway) -> ctr.Gateway:
    gateway.keep("settings.conf", gateway.write_settings({}))
    gateway.add_tv()
    gateway.sh("tvgw adguard install")
    for stage, passes in (("bringup", (0,)), ("apply", (0, 76))):
        out = gateway.installer(stage)
        assert out.returncode in passes, (out.stdout + out.stderr)[-2000:]
    return gateway


def shown(gw: ctr.Gateway) -> dict[str, str]:
    return dict(line.split("=", 1) for line in gw.sh(SHOW).stdout.splitlines())


def run_id(gw: ctr.Gateway) -> str:
    """The service's last run, once it has ended; it must have ended clean."""
    idle = ctr.poll(lambda: shown(gw)["ActiveState"] in ("inactive", "failed"), timeout=300, interval=1)
    now = shown(gw)
    assert idle is not None and now["Result"] == "success", gw.sh(
        "journalctl --sync; journalctl -u tvgw-watch.service --no-pager | tail -50"
    ).stdout
    return now["InvocationID"]


def starts_it(gw: ctr.Gateway, command: str) -> None:
    before = run_id(gw)
    gw.sh(command)
    started = ctr.poll(lambda: run_id(gw) != before, timeout=60, interval=1)
    assert started is not None, f"{command} started nothing"


def write_line(t: float, **fields) -> str:
    return f"printf '%s\\n' '{json.dumps({'t': t, **fields})}' >>{EVENTS}"


def said(gw: ctr.Gateway, since: str) -> str:
    """The service's journal from `since` on, kept with the artifacts."""
    text = gw.sh(
        f"journalctl --sync; journalctl -u tvgw-watch.service -o cat --no-pager --since @{since}"
    ).stdout
    gw.keep("watch.txt", text)
    return text


def clock(gw: ctr.Gateway) -> str:
    return gw.sh("date +%s.%N").stdout.strip()


def own_rules(gw: ctr.Gateway) -> list[str]:
    return gw.read(OWN_RULES).splitlines()


def tv_gets(gw: ctr.Gateway, name: str) -> list[str] | None:
    """What the filter answers the TV, None while it restarts."""
    return gw.resolve(name, GW_IP, in_tv=True)


def answered(gw: ctr.Gateway, name: str) -> bool:
    return tv_gets(gw, name) not in (None, [], REFUSAL)


def in_front(gw: ctr.Gateway, app: str, tx: int) -> None:
    """The live reading's line for an app that came to the front, with what the TV's port had counted."""
    gw.sh(write_line(time.time(), kind="app", appId=app, tx=tx, rx=1000))


def stay(gw: ctr.Gateway, app: str, seconds: int, down: int, asks: str | None = None) -> None:
    """The TV brings `app` to the front, the app asks for a name the filter refuses, and `seconds` later the TV
    is back at its home screen with `down` bytes more sent to it."""
    in_front(gw, app, 1_000_000)
    if asks is not None:
        assert tv_gets(gw, asks) == REFUSAL
    gw.sh(f"sleep {seconds}")
    in_front(gw, HOME, 1_000_000 + down)


def looked(gw: ctr.Gateway) -> str:
    """The watch has judged every line there is, and its last run ended clean: that run's id."""
    end = ctr.poll(
        lambda: json.loads(gw.read(PLACE))["end"] == int(gw.sh(f"stat -c %s {EVENTS}").stdout), timeout=300
    )
    assert end is not None, "the watch did not read to the end of the lines"
    return run_id(gw)


@pytest.fixture(scope="module")
def seen(gw) -> ctr.Gateway:
    """The gateway with its lists loaded, two apps it has seen working, and the home screen in front. No timer
    runs, so nothing asks the hourly question or loads the filter's log meanwhile, and no line is written but the
    tests' own."""
    gw.sh("systemctl stop 'tvgw-*.timer'")
    jobs = "systemctl is-active tvgw-analyze.service tvgw-verify.service tvgw-heal.service | grep activating"
    idle = ctr.poll(lambda: not gw.sh(jobs, check=False).stdout, timeout=600, interval=2)
    assert idle is not None, "a job the installer started did not end"
    gw.sh("systemctl stop tvgw-tvlive.service")
    gw.lease()  # the watch reads what the filter refused to the TV's own address
    lists = json.loads(gw.py(LISTS).stdout)
    here = " && ".join(f"test -s {path}" for path in lists)
    assert lists and ctr.poll(lambda: gw.sh(here, check=False).returncode == 0, timeout=900, interval=5), (
        "AdGuard Home did not download its lists"
    )
    # one more name in the first shared list, as its maker adds one: AdGuard Home reads the file when it starts
    gw.sh(
        f"systemctl stop AdGuardHome && printf '\\n||{LISTED}^\\n' >>{lists[0]} && systemctl start AdGuardHome"
    )
    assert ctr.poll(lambda: tv_gets(gw, LISTED) == REFUSAL, timeout=120), "the list does not refuse the name"
    # the record of the lists' ids; it exits 1 for a finding in a list, which is not this test's
    gw.sh("tvgw lists --scan", check=False)
    gw.py(SEEN_WORKING, BREAKS, REPAIRED, WALLED)
    starts_it(gw, write_line(time.time(), kind="app", appId=HOME, tx=1000, rx=1000))
    looked(gw)
    return gw


@pytest.mark.parametrize("unit", ["tvgw-watch.path", "tvgw-walls.path"])
def test_the_path_unit_runs_and_is_one_of_the_services_that_must(gw, unit):
    assert gw.sh(f"systemctl is-active {unit}").stdout.strip() == "active"


def test_a_line_of_the_live_reading_starts_the_watch_which_ends_clean_with_nothing_to_do(gw):
    """The line is appended by a writer that keeps the file open, as the live reading does."""
    line = write_line(1.0, kind="app", appId="com.webos.app.home")
    starts_it(gw, f"exec 3>>{EVENTS}; {line.replace(f'>>{EVENTS}', '>&3')}; sleep 5")
    assert json.loads(gw.read(PLACE))["end"] == int(gw.sh(f"stat -c %s {EVENTS}").stdout)


def test_the_hourly_jobs_request_starts_it_once_and_is_taken_away(gw):
    starts_it(gw, f": >{REQUEST}")
    assert gw.sh(f"test -e {REQUEST}", check=False).returncode != 0
    last = run_id(gw)
    gw.sh("sleep 5")
    assert run_id(gw) == last  # nothing starts it again


def test_it_makes_the_filter_follow_the_gateways_own_file_under_its_sandbox(gw):
    """What a take-back needs of the unit: the file, the filter's settings, its restart and the store."""
    rule = "||beacon.tracker.example^"
    gw.sh(f"printf '! 2026-10-01 blocked by the gateway: test\\n{rule}\\n' >/var/lib/tvgw/auto.rules")
    starts_it(gw, f": >{REQUEST}")
    assert gw.sh("tvgw machine").stdout.count("beacon.tracker.example") == 1
    assert rule in gw.read("/opt/AdGuardHome/AdGuardHome.yaml")
    gw.sh("printf '! 2026-10-02 taken back: beacon.tracker.example\\n' >/var/lib/tvgw/auto.rules")
    starts_it(gw, f": >{REQUEST}")
    assert rule not in gw.read("/opt/AdGuardHome/AdGuardHome.yaml")


def test_a_block_behind_an_app_that_fails_to_start_is_taken_back_by_the_service_under_its_sandbox(seen):
    """The whole way: the filter's log read through its page, the store, the gateway's file, the filter written
    and started again. The block goes in as the gateway writes one, since only a model proposes one."""
    gw, rule = seen, f"||{BLOCKED}^"
    gw.sh(f"printf '! %s blocked by the gateway: test\\n{rule}\\n' $(date +%F) >>{OWN_RULES}")
    gw.sh("tvgw machine settle")
    assert ctr.poll(lambda: tv_gets(gw, BLOCKED) == REFUSAL, timeout=60), "the block is not in force"
    since, before = clock(gw), looked(gw)
    stay(gw, BREAKS, seconds=20, down=4_000, asks=BLOCKED)
    gone = ctr.poll(lambda: rule not in own_rules(gw), timeout=300)
    last = looked(gw)
    journal = said(gw, since)
    assert gone is not None and last != before, journal
    assert "an app failed to start behind a block of the gateway's own, so the block is out" in journal
    assert not ctr.REFUSED.search(journal), journal
    assert re.fullmatch(rf"! \d{{4}}-\d\d-\d\d taken back: {re.escape(BLOCKED)}", own_rules(gw)[-1])
    assert rule not in gw.read(FILTER)
    assert ctr.poll(lambda: answered(gw, BLOCKED), timeout=60), "the filter still refuses the name"


def test_a_name_a_shared_list_refused_is_allowed_on_trial_and_kept_once_the_app_starts(seen):
    """AUTO_ALLOW=on is the template's. The name was never refused before, so the app must fail twice."""
    gw, rule = seen, f"@@||{LISTED}^"
    since = clock(gw)
    stay(gw, REPAIRED, seconds=20, down=4_000, asks=LISTED)
    looked(gw)
    assert rule not in own_rules(gw), "allowed at the first failure"
    stay(gw, REPAIRED, seconds=20, down=4_000, asks=LISTED)
    made = ctr.poll(lambda: rule in own_rules(gw), timeout=300)
    looked(gw)  # the filter was asked about the name by then, and a rule it did not take is out again
    journal, rules = said(gw, since), own_rules(gw)
    assert made is not None and rule in rules, journal
    assert "so the gateway allowed that one name" in journal
    state = rules[rules.index(rule) - 1]
    assert re.fullmatch(rf"! made \S+, on trial for {re.escape(REPAIRED)}", state), state
    assert rule in gw.read(FILTER)
    assert ctr.poll(lambda: answered(gw, LISTED), timeout=60), "the filter still refuses the name"

    stay(gw, REPAIRED, seconds=61, down=5_000_000)
    looked(gw)
    journal, rules = said(gw, since), own_rules(gw)
    assert rule in rules, journal
    assert re.fullmatch(r"! made \S+, kept", rules[rules.index(rule) - 1]), journal
    assert REPAIRED not in "\n".join(rules)  # which app it was for is not kept longer than it matters
    assert not ctr.REFUSED.search(journal), journal


# ---- a port wall of the gateway's own ---------------------------------------------------------------------
def packets(gw: ctr.Gateway, comment: str) -> int | None:
    """What the loaded rules with this comment counted, None when none is loaded."""
    found = re.findall(
        rf'counter packets (\d+) .*comment "{re.escape(comment)}"', gw.sh("nft list table inet tvgw").stdout
    )
    return sum(map(int, found)) if found else None


def tries_the_odd_port(gw: ctr.Gateway, comment: str) -> None:
    """The TV opens a connection to an unusual port, and the rules with this comment see it."""
    before = packets(gw, comment)
    assert before is not None, f"no rule is loaded with the comment {comment}"
    gw.tv_connects(gw.outside_address(), ODD_PORT, timeout=3)
    assert packets(gw, comment) > before


def walls_run(gw: ctr.Gateway) -> dict[str, str]:
    return dict(line.split("=", 1) for line in gw.sh(WALLS_SHOW).stdout.splitlines())


def walls_said(gw: ctr.Gateway, since: str) -> str:
    text = gw.sh(
        f"journalctl --sync; journalctl -u tvgw-walls.service -o cat --no-pager --since @{since}"
    ).stdout
    gw.keep("walls.txt", text)
    return text


def test_a_port_wall_behind_an_app_that_fails_to_start_is_opened_at_once_by_the_second_path_unit(seen):
    """The wall goes up as the night run writes it down. The watch may not load firewall rules, so it asks."""
    gw = seen
    gw.write("/usr/local/bin/journalctl", JOURNALCTL, mode="0755")
    since = clock(gw)
    gw.write(DECIDED, f"strict yes {int(float(since)) - 1} counted clean\n")
    gw.sh("/usr/local/sbin/tvgw-apply")
    assert "STRICT_PORTS=auto" in gw.read(APPLIED) and "STRICT_PORTS_USED=yes" in gw.read(APPLIED)
    before = walls_run(gw)["InvocationID"]

    in_front(gw, WALLED, 1_000_000)
    tries_the_odd_port(gw, REFUSES)
    line = f"gw kernel: tvgw-oddport: IN={ctr.TV_IF} DST=203.0.113.5 PROTO=TCP SPT=40000 DPT={ODD_PORT}"
    gw.write(KERNEL_LINES, f"{float(clock(gw)):.6f} {line}\n")
    gw.sh("sleep 20")
    in_front(gw, HOME, 1_004_000)

    down = ctr.poll(lambda: " taken down" in gw.read(DECIDED), timeout=300)
    looked(gw)
    journal = said(gw, since)
    assert down is not None, journal
    assert "while the gateway was refusing an unusual port, so it opens those ports again" in journal
    assert not ctr.REFUSED.search(journal) and "could not be read" not in journal, journal
    midnight = gw.sh("date -d 'today 00:00' +%s").stdout.strip()
    assert gw.read(DECIDED) == f"strict no {midnight} taken down\n"  # its day, and no time of it

    opened = ctr.poll(lambda: "STRICT_PORTS_USED=no" in gw.read(APPLIED), timeout=300)
    ended = ctr.poll(lambda: walls_run(gw)["ActiveState"] in ("inactive", "failed"), timeout=300)
    last, journal = walls_run(gw), walls_said(gw, since)
    assert opened is not None and ended is not None, journal
    assert last["InvocationID"] != before and last["Result"] == "success", journal
    assert "these ports are open again" in journal and not ctr.REFUSED.search(journal), journal
    assert re.search(r"^\d+\tports\tdown\tstrict\twatch$", gw.read(SPOOL), re.M)
    tries_the_odd_port(gw, COUNTS)


def test_the_night_run_puts_up_a_wall_that_counted_two_clean_weeks_under_its_unit(seen):
    """Everything the run asks before it closes anything: the count, a TV that is read, a gateway that tests its
    applies, a quiet TV inside the window, and a test that passed just before."""
    gw = seen
    gw.py(COUNTED_CLEAN)
    gw.sh(f"rm -f {DECIDED} {KERNEL_LINES}")
    window = gw.sh("echo $(date -d '3 hours ago' +%H:%M)-$(date -d '3 hours' +%H:%M)").stdout.strip()
    gw.sh(
        f"sed -i '/^DEPLOY_WINDOW=/d' /etc/tvgw/tvgw.conf; echo DEPLOY_WINDOW={window} >>/etc/tvgw/tvgw.conf"
    )
    gw.sh("/usr/local/sbin/tvgw-apply")
    assert "STRICT_PORTS_USED=no" in gw.read(APPLIED)
    gw.sh("sleep 10; tvgw probe", timeout=300)  # the 10-minute check's, whose timer is stopped here
    since = clock(gw)
    gw.sh("systemctl start tvgw-walls.service", check=False, timeout=900)
    journal = walls_said(gw, since)
    assert walls_run(gw)["Result"] == "success", journal
    assert "the gateway closed the ports the TV never used" in journal, journal
    assert not ctr.REFUSED.search(journal), journal
    assert re.fullmatch(r"strict yes \d+ counted clean\n", gw.read(DECIDED))
    assert "STRICT_PORTS_USED=yes" in gw.read(APPLIED)
    tries_the_odd_port(gw, REFUSES)
