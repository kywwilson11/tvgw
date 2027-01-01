"""The exposure systemd-analyze gives every unit file, held at or under a ceiling (design decision 150).

`systemd-analyze security` adds up what a unit's sandbox leaves in reach, from 0.0 (nothing) to 10.0. It reads
the files alone (`--offline=yes`), so this module needs the tier's image and no gateway. A line lost from a
sandbox raises the number and fails here; a unit tightened on purpose lowers its ceiling in the same change."""

from __future__ import annotations

import re

import ctr
import pytest

pytestmark = pytest.mark.container

# Each unit's class, and the most its exposure may be: what systemd 257 gives it, to the 0.1 it prints
CONFINED = "confined: it holds only what its work needs"
RECORD = "a root job over the record: it reads what the TV sent"
FIREWALL = "the firewall's apply and the check: they load rules and use network namespaces"
UPDATER = "the updater, open by design: apt runs other packages' scripts as root"
CEILINGS: dict[str, tuple[str, float]] = {
    "tvgw-cast.service": (CONFINED, 1.7),
    "tvgw-flowlog.service": (CONFINED, 1.8),
    "tvgw-guard.service": (CONFINED, 3.1),
    "tvgw-home.service": (CONFINED, 3.5),
    "tvgw-prune.service": (CONFINED, 2.2),
    "tvgw-tvlive.service": (CONFINED, 4.8),
    "tvgw-web.service": (CONFINED, 1.3),
    "tvgw-act@.service": (CONFINED, 2.4),
    "tvgw-dnsgate.service": (CONFINED, 2.0),
    "tvgw-names.service": (CONFINED, 2.0),
    "tvgw-pcap.service": (CONFINED, 1.7),
    "tvgw-pcap-headers.service": (CONFINED, 1.6),
    "tvgw-vpnseal.service": (CONFINED, 1.6),
    "tvgw-analyze.service": (RECORD, 2.8),
    "tvgw-analyst.service": (RECORD, 2.5),
    "tvgw-analyst-weekly.service": (RECORD, 2.5),
    "tvgw-watch.service": (RECORD, 2.5),
    "tvgw-backup.service": (RECORD, 1.3),
    "tvgw-doh-update.service": (RECORD, 4.2),
    "tvgw-pause-fallback.service": (RECORD, 2.5),
    "tvgw.service": (FIREWALL, 4.1),
    "tvgw-verify.service": (FIREWALL, 3.9),
    "tvgw-heal.service": (FIREWALL, 4.6),
    "tvgw-walls.service": (FIREWALL, 4.1),
    "tvgw-home-refresh.service": (FIREWALL, 2.2),
    "tvgw-update.service": (UPDATER, 9.4),
    "tvgw-update-boot.service": (UPDATER, 9.4),
}
# one line per unit, whatever systemd-analyze exits with: a unit it cannot read has no number, and fails below
SCORE = (
    f"cd {ctr.CHECKOUT}/deploy/systemd && for u in *.service; do"
    ' echo "$u $(systemd-analyze security --offline=yes --no-pager "./$u" 2>&1 | tail -n 1)"; done'
)
OVERALL = re.compile(r"^(\S+) .*Overall exposure level for \S+: (\d+\.\d) ", re.MULTILINE)


def test_every_unit_has_a_ceiling_and_its_exposure_is_not_above_it(docker, image, artifacts):
    mount = f"{ctr.ROOT}:{ctr.CHECKOUT}:ro"
    out = docker("run", "--rm", "--label", f"{ctr.LABEL}=1", "--volume", mount, image, "bash", "-c", SCORE)
    (artifacts / "unit-exposure.txt").write_text(out.stdout, encoding="utf-8")
    exposure = {unit: float(level) for unit, level in OVERALL.findall(out.stdout)}
    assert set(exposure) == set(CEILINGS), out.stdout
    above = {unit: level for unit, level in exposure.items() if level > CEILINGS[unit][1]}
    assert not above, {unit: (level, *CEILINGS[unit]) for unit, level in above.items()}
