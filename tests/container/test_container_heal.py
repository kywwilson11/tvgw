"""A check that fails is fixed by the gateway itself (design decision 156), on systemd as an owner has it.

The firewall's table is deleted and the capture stopped, as by another program or a hand. The 10-minute check
runs under its own unit, `tvgw-heal.path` must start `tvgw-heal.service`, and both must be back with nothing
typed. The unit tests hold what a heal decides; what they cannot show is here: that the check's unit can leave
the request, that the path unit sees it and sees it replaced, and that the service can do the work under its
sandbox."""

from __future__ import annotations

import ctr
import pytest

from tvgw import verify

pytestmark = pytest.mark.container

REQUEST = "/run/tvgw/heal.request"
SPOOL = "/var/lib/tvgw/changes.spool"
STARTS = "journalctl --sync; journalctl -u tvgw-heal.service -o cat --no-pager | grep -c '^Starting' || true"


# the check's timer, active as the `services` check wants it and never due: each recorded run is the test's own
NEVER = "[Timer]\nOnBootSec=\nOnUnitActiveSec=\nOnCalendar=2099-01-01\n"
NOT_THE_GATEWAYS = {
    "clock_synced"
}  # the container has its host's clock, which a workstation's VM may not sync


@pytest.fixture(scope="module")
def gw(gateway) -> ctr.Gateway:
    """An installed gateway whose checks pass."""
    gateway.keep("settings.conf", gateway.write_settings({}))
    gateway.add_tv()
    gateway.sh("tvgw adguard install")
    for stage, passes in (("bringup", (0,)), ("apply", (0, 76))):
        out = gateway.installer(stage)
        assert out.returncode in passes, (out.stdout + out.stderr)[-2000:]
    gateway.write("/etc/systemd/system/tvgw-verify.timer.d/never.conf", NEVER)
    gateway.sh("systemctl daemon-reload; systemctl restart tvgw-verify.timer")

    def checked() -> ctr.Verdict:
        out = gateway.sh("tvgw verify --json", check=False, timeout=300)
        found = ctr.parse_verify(out.returncode, out.stdout).checks
        found = [c for c in found if c.get("name") not in NOT_THE_GATEWAYS]
        return ctr.Verdict(int(not all(c.get("ok") for c in found)), found)

    verdict = ctr.settle(checked, verify.SETTLING, timeout=900)
    assert verdict.rc == 0, verdict.summary()
    # a settling check is not fixed in the first 5 minutes after a boot, and the container has its host's
    assert ctr.poll(lambda: float(gateway.read("/proc/uptime").split()[0]) > 310, timeout=320, interval=5)
    return gateway


def recorded_run(gw: ctr.Gateway) -> None:
    """The 10-minute check under its own unit, as if the last apply were an hour old; the heal it starts, if
    any, has ended."""
    gw.sh("touch -d '1 hour ago' /run/tvgw/ruleset.applied", check=False)
    gw.sh("systemctl start tvgw-verify.service", check=False, timeout=400)
    gw.sh("sleep 2")  # the path unit's turn
    busy = "systemctl is-active tvgw-heal.service | grep activating"
    assert ctr.poll(lambda: not gw.sh(busy, check=False).stdout, timeout=900, interval=2), (
        "the heal did not end"
    )


def starts(gw: ctr.Gateway) -> int:
    return int(gw.sh(STARTS).stdout.strip())


def capture_runs(gw: ctr.Gateway) -> bool:
    return gw.sh("systemctl is-active tvgw-pcap", check=False).stdout.strip() == "active"


def healed(gw: ctr.Gateway) -> list[list[str]]:
    """The spool's `heal` lines, less their times."""
    lines = gw.sh(f"cat {SPOOL} 2>/dev/null || true").stdout.splitlines()
    return [fields[2:] for line in lines if (fields := line.split("\t"))[1:2] == ["heal"]]


def test_a_firewall_and_a_capture_that_are_gone_come_back_by_themselves(gw):
    gw.sh("systemctl stop tvgw-pcap; nft delete table inet tvgw")
    assert not capture_runs(gw)
    recorded_run(gw)
    said = gw.sh(
        "journalctl --sync; journalctl -u tvgw-heal.service -u tvgw-verify.service --no-pager"
    ).stdout
    gw.keep("heal.txt", said)
    assert "TV DNS aimed elsewhere" in gw.sh("nft list table inet tvgw").stdout and capture_runs(gw), said
    assert healed(gw) == [
        ["ruleset", "tvgw-apply", "0", "held"],
        ["services", "systemctl-start-tvgw-pcap", "0", "held"],
    ]
    assert gw.sh(f"test -e {REQUEST}", check=False).returncode == 1
    assert gw.sh("systemctl show tvgw-heal.service -P Result").stdout.strip() == "success"
    told = gw.sh("tvgw status --no-mark", check=False).stdout
    assert (
        "a check failed (ruleset) and the gateway put its firewall rules back in force; it holds again"
        in told
    )


def test_a_run_whose_checks_hold_starts_nothing(gw):
    before = starts(gw)
    recorded_run(gw)
    assert not {"ruleset", "services"} & set(gw.read("/run/tvgw/status.txt").split())
    assert starts(gw) == before


def test_a_request_an_install_held_up_waits_for_the_next_run_and_does_not_start_the_unit_again(gw):
    """The request stays where it is, which a path unit that asked only whether it exists would answer by
    starting the service over and over. The next run replaces it, and that must start the service."""
    before = starts(gw)
    gw.sh("systemd-run --unit tvgw-container-install flock /run/tvgw/install.lock sleep infinity; sleep 1")
    gw.sh("systemctl stop tvgw-pcap")
    recorded_run(gw)
    gw.sh("sleep 5")
    assert starts(gw) == before + 1 and not capture_runs(gw)
    assert gw.read(REQUEST) == "services\n"
    gw.sh("systemctl stop tvgw-container-install")
    recorded_run(gw)
    assert starts(gw) == before + 2 and capture_runs(gw)


def test_an_owner_who_switched_it_off_has_no_fix_made_and_no_finding_for_it(gw):
    gw.sh("systemctl disable --now tvgw-heal.path")
    before = starts(gw)
    out = gw.sh("tvgw verify --json", check=False)
    assert "services" not in ctr.parse_verify(0, out.stdout).failed, out.stdout[-2000:]
    gw.sh("systemctl stop tvgw-pcap")
    recorded_run(gw)
    assert starts(gw) == before and not capture_runs(gw)
    assert gw.sh(f"test -e {REQUEST}", check=False).returncode == 1
