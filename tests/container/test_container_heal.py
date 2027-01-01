"""A check that fails is fixed by the gateway itself (design decision 156), on systemd as an owner has it.

The firewall's table is deleted and the capture stopped, as by another program or a hand. The 10-minute check
runs under its own unit, `tvgw-heal.path` must start `tvgw-heal.service`, and both must be back with nothing
typed. The unit tests hold what a heal decides; what they cannot show is here: that the check's unit can leave
the request, that the path unit sees it and sees it replaced, and that the service can do the work under its
sandbox.

The home-side wall the gateway put up is held to what listens now the same way (design decision 163). The image
has no ssh server, so a program whose process is called sshd listens in its place, and a script answers `sshd -T`."""

from __future__ import annotations

import re
from pathlib import Path

import ctr
import pytest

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

    verdict = ctr.settle(checked, gateway.settling(), timeout=900)
    assert verdict.rc == 0, verdict.summary()
    # a settling check is not fixed in the first 5 minutes after a boot, and the container has its host's
    assert ctr.poll(lambda: float(gateway.read("/proc/uptime").split()[0]) > 310, timeout=320, interval=5)
    return gateway


def recorded_run(gw: ctr.Gateway) -> None:
    """The 10-minute check under its own unit, as if the last apply were an hour old; the heal it starts, if
    any, has ended, and nothing was refused to either by its sandbox."""
    since = gw.sh("date +%s").stdout.strip()
    gw.sh("touch -d '1 hour ago' /run/tvgw/ruleset.applied", check=False)
    gw.sh("systemctl start tvgw-verify.service", check=False, timeout=400)
    gw.sh("sleep 2")  # the path unit's turn
    busy = "systemctl is-active tvgw-heal.service | grep activating"
    assert ctr.poll(lambda: not gw.sh(busy, check=False).stdout, timeout=900, interval=2), (
        "the heal did not end"
    )
    both = "-u tvgw-verify.service -u tvgw-heal.service"
    said = gw.sh(f"journalctl --sync; journalctl {both} -o cat --no-pager --since @{since}").stdout
    assert not ctr.REFUSED.search(said), said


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


HOME_USED, DECIDED = "/var/lib/tvgw/home.used", "/var/lib/tvgw/walls.decided"
HOME_TABLE = "nft -s list table inet tvgw_home"


def ssh_listens_on(gw: ctr.Gateway, port: int) -> None:
    gw.sh("systemctl stop ssh.service", check=False)
    gw.write("/opt/standin/ports", f"port {port}\n")
    gw.sh(f"systemd-run --unit ssh /opt/standin/sshd -m http.server {port} --bind 0.0.0.0")
    listening = f"ss -Hltn 'sport = :{port}' | grep -q LISTEN"
    assert ctr.poll(lambda: gw.sh(listening, check=False).returncode == 0, timeout=20, interval=1)


def journal(gw: ctr.Gateway, *units: str) -> str:
    named = " ".join(f"-u {unit}" for unit in units)
    text = gw.sh(f"journalctl --sync; journalctl {named} -o cat --no-pager").stdout
    gw.keep("home-wall.txt", text)
    return text


@pytest.fixture(scope="module")
def walled(gw) -> ctr.Gateway:
    """The gateway counted for 15 days and decided to put its home-side wall up, and then it started."""
    assert "HOME_WALL=auto" in gw.read("/etc/tvgw/tvgw.conf").splitlines()
    gw.sh('mkdir -p /opt/standin && ln -sf "$(command -v python3)" /opt/standin/sshd')
    gw.write("/usr/local/sbin/sshd", "#!/bin/sh\nexec cat /opt/standin/ports\n", mode="0755")
    ssh_listens_on(gw, 22)
    gw.sh(f"echo since $(date -d '15 days ago' +%s) >{HOME_USED}; chmod 600 {HOME_USED}")
    gw.sh(f"echo home up $(date +%s) counted >>{DECIDED}")
    gw.sh("systemctl restart tvgw-home.service")
    return gw


def test_the_home_side_wall_is_loaded_at_a_start_under_its_units_sandbox(walled):
    table, said = walled.sh(HOME_TABLE).stdout, journal(walled, "tvgw-home.service")
    assert "set refused {" in table and "set asked {" not in table, said
    assert re.search(r'tcp dport (22|\{ 22 \}) accept comment "home: ssh"', table), table
    assert not ctr.REFUSED.search(said), said


def test_the_gateways_own_test_client_passes_with_the_home_side_wall_up(walled):
    """Its lookups come in by an interface of its own, which is neither the TV's port nor the loopback. A
    wall that refused them would fail `tv_probe` every 10 minutes and leave every apply unconfirmed."""
    assert 'iifname "tvgw-probe" accept' in walled.sh(HOME_TABLE).stdout
    probed = walled.sh("tvgw probe", check=False, timeout=300)
    walled.keep("home-wall-probe.txt", probed.stdout + probed.stderr)
    assert probed.returncode == 0, (probed.stdout + probed.stderr)[-2000:]


def test_a_wall_that_shuts_ssh_out_of_its_new_port_is_rendered_again_by_the_gateway(walled):
    gw = walled
    ssh_listens_on(gw, 2222)
    assert "2222" not in gw.sh(HOME_TABLE).stdout
    recorded_run(gw)
    said = journal(gw, "tvgw-verify.service", "tvgw-heal.service")
    assert healed(gw)[-1:] == [["home_wall", "tvgw-home-refresh", "0", "held"]], said
    assert re.search(r"tcp dport (2222|\{ 2222 \}) accept", gw.sh(HOME_TABLE).stdout), said
    assert not ctr.REFUSED.search(said), said


REFRESH = "tvgw-home-refresh.service"
KEPT = "container-kept"  # a program of another account's that the home network used while the gateway counted


def kept_listens_on(gw: ctr.Gateway, port: int) -> None:
    gw.sh(f"systemctl stop {KEPT}.service", check=False)
    gw.sh(f"systemd-run --uid nobody --unit {KEPT} python3 -m http.server --directory /srv {port}")
    listening = f"ss -Hltn 'sport = :{port}' | grep -q LISTEN"
    assert ctr.poll(lambda: gw.sh(listening, check=False).returncode == 0, timeout=20, interval=1)


def refreshed(gw: ctr.Gateway, text: str) -> tuple:
    """A run of the refresh's unit under `text`, from a wall that fits what listened before ssh and the kept
    program each moved to another port: its result, what it said, the table, and what it left on the disk."""
    ssh_listens_on(gw, 2222)
    kept_listens_on(gw, 8098)
    gw.sh("tvgw home refresh", timeout=900)
    assert "8098" in gw.sh(HOME_TABLE).stdout
    ssh_listens_on(gw, 2223)
    kept_listens_on(gw, 8099)
    gw.write(f"/etc/systemd/system/{REFRESH}", text)
    since = gw.sh("systemctl daemon-reload; journalctl --sync; date +%s.%N").stdout.strip()
    gw.sh(f"systemctl start {REFRESH}", check=False, timeout=900)
    said = gw.sh(f"journalctl --sync; journalctl -u {REFRESH} -o cat --no-pager --since @{since}").stdout
    files = (
        "find /var/lib/tvgw /run/tvgw -path /var/lib/tvgw/pcap -prune -o -printf '%y %m %u:%g %p\\n' | sort"
    )
    left = gw.sh(f"{HOME_TABLE}; cat {HOME_USED} {DECIDED} /run/tvgw/home.applied; {files}").stdout
    result = gw.sh(f"systemctl show {REFRESH} -p Result -p ExecMainStatus").stdout
    gw.keep("home-refresh.txt", f"{text}\n---\n{said}\n---\n{result}{left}")
    return result, ctr.timeless(said), left


def test_the_refresh_after_a_start_does_the_same_under_its_units_sandbox_as_without_it(walled):
    """It follows a program by who holds the socket, which takes another account's /proc: a refresh that could
    not look there would keep the port the program had, and say nothing."""
    gw = walled
    assert gw.sh("systemctl is-active tvgw-home-refresh.timer").stdout.strip() == "active"
    gw.sh(f"echo tcp 8098 $(date -d 'today 0:00' +%s) system.slice/{KEPT}.service >>{HOME_USED}")
    shipped = Path(ctr.ROOT, "deploy", "systemd", REFRESH).read_text(encoding="utf-8")
    bare = refreshed(gw, ctr.unconfined(shipped))
    confined = refreshed(gw, shipped)
    assert confined == bare
    result, said, left = confined
    assert "Result=success" in result and not [line for line in said if ctr.REFUSED.search(line)], said
    assert "tvgw home: the gateway rendered the wall on its home side again" in said
    assert "2223" in left and re.search(r"tcp dport (8099|\{ 8099 \}) accept", left), left
    gw.sh(f"tvgw home off; systemctl stop ssh.service {KEPT}.service; rm /usr/local/sbin/sshd")


def test_an_owner_who_switched_it_off_has_no_fix_made_and_no_finding_for_it(gw):
    gw.sh("systemctl disable --now tvgw-heal.path")
    before = starts(gw)
    out = gw.sh("tvgw verify --json", check=False)
    assert "services" not in ctr.parse_verify(0, out.stdout).failed, out.stdout[-2000:]
    gw.sh("systemctl stop tvgw-pcap")
    recorded_run(gw)
    assert starts(gw) == before and not capture_runs(gw)
    assert gw.sh(f"test -e {REQUEST}", check=False).returncode == 1
