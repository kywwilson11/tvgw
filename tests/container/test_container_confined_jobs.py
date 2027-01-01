"""The six timed jobs that read what the TV sent, each run without its sandbox and then under it, from the same
state (design decision 150).

A job that breaks under a sandbox breaks silently, at its timer's next run on someone's gateway, a week later
for one of them. So each is started twice in one guest: under its unit less every line that confines it
(ctr.unconfined), then under the unit as it ships. The result, the exit status, the journal's lines, the files
left behind with their modes and owners, and the rows in the store must be the same, and the journal of the
confined run may name no refusal. Every job must also say that it got to its end, or two runs that both
stopped early would agree about nothing.

The gateway is installed as in test_container_first_run.py. Before the first job it is given what each job
reads: the TV's lookups, connections, a request to the URL filter and a finished capture; a pairing key, for a
TV that answers nothing; an API key, for a stand-in of the API on loopback (guest/api.py); a pause of the
lists; and TV_PROBE=on with APPLY_CONFIRM=report, so the apply in the DoH refresh runs its probe before and
after."""

from __future__ import annotations

import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass

import ctr
import pytest
from ctr import GW_IP, TV_IF, TV_IP

pytestmark = pytest.mark.container

UNITS = ctr.ROOT / "deploy" / "systemd"
STATE = "/var/lib/tvgw"
KEPT = "/root/state-before"  # the state directory as every run finds it, all but the captures
API_PORT = 8765
PCAP_UNIT = "/etc/systemd/system/tvgw-pcap.service"
NEVER = 2_000_000_000  # dumpcap turns its file when the epoch is a multiple of this: in 2033, then in 2096

# the TV's evidence: a TLS hello and a plain request to the outside, and one to the URL filter
TV_TRAFFIC = """
import socket, ssl, sys
outside, name, gateway = sys.argv[1:]
unchecked = ssl._create_unverified_context()
with socket.create_connection((outside, 443), 10) as s, unchecked.wrap_socket(s, server_hostname=name) as tls:
    tls.sendall(f"HEAD / HTTP/1.1\\r\\nHost: {name}\\r\\nConnection: close\\r\\n\\r\\n".encode()); tls.recv(100)
for address in (outside, gateway):
    with socket.create_connection((address, 80), 10) as s:
        s.sendall(f"GET /test HTTP/1.1\\r\\nHost: {name}\\r\\nConnection: close\\r\\n\\r\\n".encode()); s.recv(100)
"""
# an old lookup, so the days since have reports to write, as after a gateway's first week
OLD_LOOKUP = (
    "import time; from tvgw import config, db; c = db.connect(config.load().db_path);"
    " c.execute(\"INSERT INTO dns(t, qname, blocked) VALUES (?, 'example.com', 0)\", (time.time() - 9 * 86400,)); c.commit()"
)
PAIRED = f"from tvgw import lgkeys; lgkeys.save_key('{STATE}/lgtv-keys.sqlite', '{TV_IP}', 'test-key')"
# the pause ended a moment ago and nothing brought the lists back, as after a reboot during it
PAST_ITS_END = (
    "import dataclasses, time; from tvgw import config, db, listpause;"
    " c = db.connect(config.load().db_path); p = listpause._row(c);"
    " listpause._put(c, dataclasses.replace(p, end=time.time() - 1)); c.close()"
)
ROWS = (
    "import json; from tvgw import config, db;"
    " print(json.dumps(db.counts(db.connect(config.load().db_path, readonly=True)), sort_keys=True))"
)
# why a job could not read what the TV left: who may, by mode and owner, and what the kernel refused whatever
# those say. A container shares its host's kernel, so a profile of the host's is in that journal too
WHO_MAY_READ = (
    f"id nobody; stat -c '%A %U:%G %n' {STATE} {STATE}/pcap {STATE}/pcap/*;"
    " journalctl -k -o cat --no-pager | grep -F 'apparmor=\"DENIED\"' | tail -n 20"
)


def ingested(gw: ctr.Gateway) -> None:
    """The store holds the TV's day, as the hourly run leaves it."""
    gw.sh("tvgw ingest", check=False)


def paused(gw: ctr.Gateway) -> None:
    """The lists are off, the TV looked a name up meanwhile, and the pause is past its end with no timer."""
    gw.sh("tvgw pause 5 --yes", timeout=300)
    assert gw.resolve(ctr.OUTSIDE, GW_IP, in_tv=True, timeout=10)
    gw.sh("systemctl stop tvgw-pause-end.timer")
    gw.py(PAST_ITS_END)


def probed(gw: ctr.Gateway) -> None:
    """A probe passed a moment ago, as the 10-minute check leaves it: without one an apply is not confirmed."""
    gw.sh("tvgw probe", timeout=300)


def firewall_gone(gw: ctr.Gateway) -> None:
    """Nothing of the last apply's is in force, as at a boot: the next one makes every table, route and switch."""
    gw.sh(
        "nft delete table inet tvgw; ip rule del priority 60; ip route flush table 100;"
        f" sysctl -qw net.ipv4.conf.{TV_IF}.forwarding=0 net.ipv4.conf.{TV_IF}.rp_filter=0"
    )


def copied_back(gw: ctr.Gateway) -> None:
    """A reports directory put back by hand, with root's group and no setgid bit: the hourly run repairs it."""
    gw.sh(f"chgrp root {STATE}/reports/daily; chmod 750 {STATE}/reports/daily")


@dataclass(frozen=True)
class Job:
    """A unit, what it finds, and the words that say its own work was done."""

    unit: str
    prepare: Callable[[ctr.Gateway], None]
    says: tuple[str, ...]


JOBS = {
    "the hourly run": Job(
        "tvgw-analyze",
        copied_back,
        (
            r"^tvgw ingest: \+[1-9]\d* flows, \+[1-9]\d* dns, \+[1-9]\d* pcaps \([1-9]\d* tls, [1-9]\d* http,"
            r" \d+ lan probes\), \+[1-9]\d* gfts",
            r"^tvgw-analyze: latest refreshed; new reports: DATE",
        ),
    ),
    "the analyst's day": Job("tvgw-analyst", ingested, (r"^tvgw analyst: 1 proposal\(s\), 1 vetted ok",)),
    "the analyst's week": Job(
        "tvgw-analyst-weekly", ingested, (r"^tvgw analyst: 1 proposal\(s\), 1 vetted ok",)
    ),
    "the store's copy": Job("tvgw-backup", ingested, (r"quick_check ok",)),
    "a pause past its end": Job(
        "tvgw-pause-fallback", paused, (r"the shared blocklists are back on: .* ended by the hourly check",)
    ),
    "the DoH refresh over a whole firewall": Job(
        "tvgw-doh-update",
        probed,
        (
            r"^tvgw: \d+ DoH IPs loaded$",
            r"^tvgw: applied \(",
            r"^tvgw: confirm: pass \(before the apply: pass",
        ),
    ),
    "the DoH refresh with no firewall": Job(
        "tvgw-doh-update", firewall_gone, (r"^tvgw: \d+ DoH IPs loaded$", r"^tvgw: applied \(")
    ),
}


@dataclass(frozen=True)
class Run:
    """What one run of a job left: all of it must be the same with the sandbox and without."""

    result: str
    said: tuple[str, ...]
    files: tuple[str, ...]
    rows: str
    firewall: str


@pytest.fixture(scope="module")
def gw(gateway) -> ctr.Gateway:
    """An installed gateway with evidence of the TV's waiting to be read, no timer running, and the state
    directory kept as it is now."""
    # ANALYST_APPLY=off: the analyst's job is compared for what it reads and writes as a proposer; what it
    # does with a block of its own is test_machine's, and the template now says auto
    probe = {"TV_PROBE": "on", "APPLY_CONFIRM": "report", "ANALYST_WINDOW": "24h", "ANALYST_APPLY": "off"}
    gateway.keep("settings.conf", gateway.write_settings(probe))
    gateway.add_tv()
    gateway.sh("tvgw adguard install")
    for stage, passes in (("bringup", (0,)), ("apply", (0, 76))):
        out = gateway.installer(stage)
        assert out.returncode in passes, (out.stdout + out.stderr)[-2000:]
    assert gateway.lease()["ip"] == TV_IP
    # the installer's first runs end before anything is planted, and no timer starts another
    # nor the watch: its path unit takes the hourly job's request out of /run/tvgw at a moment of its own,
    # and each run's listing of that directory is compared
    gateway.sh("systemctl stop 'tvgw-*.timer' tvgw-watch.path")
    busy = " ".join(sorted({f"{job.unit}.service" for job in JOBS.values()} | {"tvgw-verify.service"}))
    assert ctr.poll(
        lambda: not gateway.sh(f"systemctl is-active {busy} | grep activating", check=False).stdout,
        timeout=300,
    ), "a first run did not end"
    seed(gateway)
    gateway.sh(f"rsync -a --exclude /pcap/ {STATE}/ {KEPT}/")
    return gateway


def seed(gw: ctr.Gateway) -> None:
    """What the six jobs read, all of it from the TV's side of the gateway or its own commands."""
    outside = gw.outside_address()
    host = gw.py(
        "from tvgw import config, profile; print(sorted(profile.load(config.load().profile).must_allow)[0])"
    )
    for name in (ctr.OUTSIDE, host.stdout.strip()):
        assert ctr.poll(lambda name=name: bool(gw.resolve(name, GW_IP, in_tv=True)), timeout=60), name
    gw.in_tv(shlex.join(["python3", "-I", "-c", TV_TRAFFIC, outside, ctr.OUTSIDE, GW_IP]), check=True)
    # dumpcap reads the kernel's buffer a few times a second and drops what is still in it when it is stopped,
    # so the capture is finished only once its file holds the last thing the TV sent
    requests = f"cat {STATE}/pcap/*.pcap | grep -ac 'GET /test '"
    assert ctr.poll(lambda: gw.sh(requests, check=False).stdout.strip() == "2", timeout=30), (
        "the capture did not write the TV's requests"
    )
    # the live capture stays, for the jobs to tell from the finished one, and its file never turns: on the
    # exact hour it would leave one job's second run a capture more than its first
    gw.sh(f"sed -i 's/interval:3600/interval:{NEVER}/' {PCAP_UNIT} && grep -q interval:{NEVER} {PCAP_UNIT}")
    gw.sh("systemctl daemon-reload")
    gw.sh(f"conntrack -D -s {TV_IP}", check=False)  # each connection ends: a line in the flow log
    gw.sh("nginx -s reopen")  # as Debian's own rotation does: nginx then owns the URL filter's log
    gw.sh("systemctl stop tvgw-flowlog")
    gw.sh("systemctl restart tvgw-pcap AdGuardHome")  # the hour's capture is finished, the query log written
    assert ctr.poll(lambda: bool(gw.resolve(ctr.OUTSIDE, GW_IP)), timeout=60), (
        "AdGuard Home did not come back"
    )
    gw.py(OLD_LOOKUP)
    gw.py(PAIRED)
    gw.write("/etc/tvgw/claude.key", "test-key\n", mode="0600")
    gw.sh(f"systemd-run --unit tvgw-container-api python3 -I {ctr.GUEST}/api.py {API_PORT}")
    for unit in ("tvgw-analyst", "tvgw-analyst-weekly"):
        gw.write(
            f"/etc/systemd/system/{unit}.service.d/api.conf",
            f"[Service]\nEnvironment=ANTHROPIC_BASE_URL=http://127.0.0.1:{API_PORT}\n",
        )


def run(gw: ctr.Gateway, job: Job, unit_text: str) -> Run:
    """One run of `job` under `unit_text`, from the state as it was kept. It is put back in place: the ingest
    takes a log with a new inode for one that was rotated."""
    unit = f"{job.unit}.service"
    gw.sh(f"rsync -a --inplace --delete --exclude /pcap/ {KEPT}/ {STATE}/")
    job.prepare(gw)
    gw.write(f"/etc/systemd/system/{unit}", unit_text)
    since = gw.sh("systemctl daemon-reload; journalctl --sync; date +%s.%N").stdout.strip()
    gw.sh(f"systemctl start {unit}", check=False, timeout=900)
    said = gw.sh(f"journalctl --sync; journalctl -u {unit} -o cat --no-pager --since @{since}").stdout
    gw.keep(f"{job.unit}.txt", f"{unit_text}\n---\n{said}")
    found = f"find {STATE} /run/tvgw /run/lock -path {STATE}/pcap -prune -o -printf '%y %m %u:%g %p\\n'"
    return Run(
        result=gw.sh(f"systemctl show {unit} -p Result -p ExecMainCode -p ExecMainStatus").stdout,
        said=tuple(ctr.timeless(said)),
        files=tuple(sorted(set(ctr.timeless(gw.sh(found).stdout)))),
        rows=gw.py(ROWS).stdout,
        firewall=gw.sh("nft -s -t list ruleset; ip rule; ip route show table 100").stdout,
    )


def explained(gw: ctr.Gateway, job: Job, unsaid: list[str], bare: Run) -> str:
    """What a reader of a failed baseline needs to judge it, whole: pytest cuts a value's repr short, never a
    message that is text. Kept beside the job's journal too."""
    readers = gw.sh(WHO_MAY_READ, check=False)
    text = "\n".join(
        [
            f"{job.unit} without its sandbox did not say:",
            *unsaid,
            f"--- it said ({' '.join(bare.result.split())})",
            *bare.said,
            "--- who may read the captures, and what the kernel refused",
            readers.stdout + readers.stderr,
        ]
    )
    gw.keep(f"{job.unit}-unsaid.txt", text)
    return text


@pytest.mark.parametrize("job", JOBS.values(), ids=JOBS)
def test_a_job_does_under_its_sandbox_what_it_does_without_one(gw, job):
    shipped = (UNITS / f"{job.unit}.service").read_text(encoding="utf-8")
    bare = run(gw, job, ctr.unconfined(shipped))
    unsaid = [words for words in job.says if not any(re.search(words, line) for line in bare.said)]
    assert not unsaid, explained(gw, job, unsaid, bare)
    confined = run(gw, job, shipped)
    assert not [line for line in confined.said if ctr.REFUSED.search(line)]
    assert confined == bare
