"""The watch over the gateway's own blocks (design decision 158), on systemd as an owner has it: the path unit
starts the service when the live reading writes a line and when the hourly job leaves its request, and a gateway
with no block of its own has nothing to do. Then the two things it is for, done by the service under its sandbox
with a real filter: a block of the gateway's own is taken back the moment an app fails to start behind it, and a
name a shared list refused is allowed when an app fails to start, and kept once the app starts (design decision
159). What the watch decides is the unit tests' (tests/unit/test_watch.py)."""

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
BREAKS, REPAIRED = "com.example.first", "com.example.second"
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
    gw.py(SEEN_WORKING, BREAKS, REPAIRED)
    starts_it(gw, write_line(time.time(), kind="app", appId=HOME, tx=1000, rx=1000))
    looked(gw)
    return gw


def test_the_path_unit_runs_and_is_one_of_the_services_that_must(gw):
    assert gw.sh("systemctl is-active tvgw-watch.path").stdout.strip() == "active"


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
