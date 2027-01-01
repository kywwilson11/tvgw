"""The watch over the gateway's own blocks (design decision 158), on systemd as an owner has it: the path unit
starts the service when the live reading writes a line and when the hourly job leaves its request, a gateway with
no block of its own has nothing to do, and the service can take a block back under its sandbox. What the watch
decides is the unit tests' (tests/unit/test_watch.py)."""

from __future__ import annotations

import json

import ctr
import pytest


pytestmark = pytest.mark.container

# the names are the guest's own files and unit (tvlive.EVENTS_FILE, watch.PLACE, watch.REQUEST, verify.WATCH_PATH):
# the runner has no tvgw to import them from
EVENTS = "/var/lib/tvgw/tvlive-events.log"
PLACE, REQUEST = "/run/tvgw/watch.place", "/run/tvgw/watch.request"
SHOW = "systemctl show tvgw-watch.service -p ActiveState,Result,InvocationID"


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


def test_the_path_unit_runs_and_is_one_of_the_services_that_must(gw):
    assert gw.sh(f"systemctl is-active tvgw-watch.path").stdout.strip() == "active"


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
