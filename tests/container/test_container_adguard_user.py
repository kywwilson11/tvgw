"""AdGuard Home as root and as a user of its own, doing the same work from the same state, and each way its move
can fail ending with root's answers (design decision 165).

AdGuard Home is the TV's only resolver, and a move that leaves it unable to answer, or unable to start again weeks
later, is a TV with no internet. So everything it does, and every way tvgw writes in its directory, is done twice
here and must leave the same: first as root under tvgw's two older drop-ins, then after the installer's own run
has moved it. The failures come first, each made to fall on the user alone, as a real one would, and then a move
that is killed before its proof."""

from __future__ import annotations

import json
import re
import shlex

import ctr
import pytest
from ctr import GW_IP, TV_IP

pytestmark = pytest.mark.container

HOME = "/opt/AdGuardHome"
YAML = f"{HOME}/AdGuardHome.yaml"
DROPINS = "/etc/systemd/system/AdGuardHome.service.d"
DROPIN, BROKEN = f"{DROPINS}/30-tvgw-user.conf", f"{DROPINS}/99-test.conf"
RECORD = "/var/lib/tvgw/adguard-user.json"
USER = "tvgw-agh"
AS_ROOT = "test $(id -u) = 0"
CEILING = 2.0  # what systemd-analyze may give the unit under tvgw's drop-ins; 9.6 as AdGuard ships it
MACHINE = "beacon.tracker.example"  # a block of the gateway's own
# the name the profile's own rules block, and the one they answer with the gateway's address
NAMES = (
    "from tvgw import adguardcfg, config, profile; s = config.load(); p = profile.load(s.profile);"
    " print(adguardcfg.probe_targets(p, s)[1], sorted(p.url_filter.hosts)[0])"
)
# one call of AdGuard Home's own API as the page makes it, with the password tvgw keeps
API = (
    "import json, sys; from tvgw import aghinstall; a = aghinstall.read_admin();"
    " print(json.dumps(aghinstall._call('http://127.0.0.1:3000', sys.argv[1], json.loads(sys.argv[2]),"
    " timeout=60, auth=(a['user'], a['password']), max_bytes=1 << 20)))"
)
STORED = (
    "import sys; from tvgw import config, db; c = db.connect(config.load().db_path, readonly=True);"
    " print(c.execute('SELECT COUNT(DISTINCT qname) FROM dns WHERE qname LIKE ?', (sys.argv[1],)).fetchone()[0])"
)
ASK = (
    "import dataclasses, json, sys; from tvgw import act;"
    " print(json.dumps(dataclasses.asdict(act.ask(sys.argv[1]))))"
)


@pytest.fixture(scope="module")
def gw(gateway) -> ctr.Gateway:
    """An installed gateway with a TV behind it and the page's helper listening, and no timer to start anything
    beside the test."""
    gateway.write_settings({"WEB_ACTIONS": "on"})
    gateway.add_tv()
    gateway.sh("tvgw adguard install")
    for stage, passes in (("bringup", (0,)), ("apply", (0, 76))):
        out = gateway.installer(stage)
        assert out.returncode in passes, (out.stdout + out.stderr)[-2000:]
    assert f"AdGuardHome restarted as {USER}" in out.stdout, out.stdout[
        -3000:
    ]  # a new gateway's first install
    assert gateway.lease()["ip"] == TV_IP
    gateway.sh("systemctl stop 'tvgw-*.timer' tvgw-heal.path tvgw-watch.path")
    gateway.sh("sed -i 's/^WEB=.*/WEB=on/' /etc/tvgw/tvgw.conf; grep -qx WEB=on /etc/tvgw/tvgw.conf")
    gateway.sh("systemctl start tvgw-act.socket")
    return gateway


@pytest.fixture(scope="module")
def names(gw) -> tuple[str, str]:
    blocked, rewritten = gw.py(NAMES).stdout.split()
    return blocked, rewritten


def put_root_back(gw: ctr.Gateway) -> None:
    """AdGuard Home as the release before this one left it: root, root's files, and tvgw's two older drop-ins."""
    gw.sh(
        f"rm -f {DROPIN} {BROKEN} {RECORD}; chown -R root:root {HOME}; chmod 700 {HOME};"
        " systemctl daemon-reload; systemctl restart AdGuardHome"
    )


def runs_as(gw: ctr.Gateway) -> list[str]:
    """The user of the running process, and the capabilities it may ever hold."""
    pid = "/proc/$(systemctl show -P MainPID AdGuardHome)"
    return gw.sh(f"stat -c %U {pid}; awk '/^CapBnd/ {{ print $2 }}' {pid}/status").stdout.split()


def run_of(gw: ctr.Gateway) -> str:
    """systemd's name for the current run of the unit: another one is a restart."""
    return gw.sh("systemctl show -P InvocationID AdGuardHome").stdout.strip()


def answers(gw: ctr.Gateway, names: tuple[str, str]) -> bool:
    """A lookup from the TV's side is answered, a blocked name is refused and a rewritten one is the gateway."""
    blocked, rewritten = names
    return (
        bool(gw.resolve(ctr.OUTSIDE, GW_IP, in_tv=True))
        and gw.resolve(blocked, GW_IP, in_tv=True) == ["0.0.0.0"]
        and gw.resolve(rewritten, GW_IP, in_tv=True) == [GW_IP]
    )


def checked(gw: ctr.Gateway) -> dict:
    (check,) = [c for c in gw.verify().checks if c["name"] == "adguard_user"]
    return check


def owners(gw: ctr.Gateway) -> set[str]:
    """Who owns AdGuard Home's settings and everything in its data, and who its binary."""
    listing = f"find {YAML} {HOME}/data -printf '%u:%g\\n'; stat -c 'binary %U:%G %a' {HOME}/AdGuardHome"
    return set(gw.sh(listing).stdout.splitlines())


def now(gw: ctr.Gateway) -> str:
    return gw.sh("journalctl --sync; date +%s.%N").stdout.strip()


def said(gw: ctr.Gateway, since: str, unit: str = "AdGuardHome") -> str:
    return gw.sh(f"journalctl --sync; journalctl -u {unit} -o cat --no-pager --since @{since}").stdout


def refusals(journal: str) -> list[str]:
    """AdGuard Home's journal lines that name a refusal: Go writes the system's words in lower case."""
    return [line for line in journal.splitlines() if re.search(ctr.REFUSED.pattern, line, re.IGNORECASE)]


def rules(gw: ctr.Gateway) -> str:
    return gw.read(YAML).partition("\nuser_rules:")[2].partition("\nlog:")[0]


def api(gw: ctr.Gateway, path: str, body: dict | None = None) -> dict:
    status, answer = json.loads(gw.py(API, path, json.dumps(body)).stdout)
    assert status == 200, answer
    return answer


# ---- the work, each piece by what it leaves ----------------------------------------------------------------


def recorded(gw: ctr.Gateway, run: str) -> object:
    """A dozen lookups of the TV's, and ten more, as many as AdGuard Home holds in memory: in its log, and through the log in
    the store once the hourly job has run under its own sandbox."""
    for name in (*(f"n{n}.{run}" for n in range(12)), *(f"then{n}" for n in range(10))):
        gw.resolve(f"{name}.example.com", GW_IP, in_tv=True)
    before = now(gw)
    gw.sh("systemctl start tvgw-analyze.service", timeout=900)
    return gw.py(STORED, f"n%.{run}.example.com").stdout.strip(), refusals(said(gw, before, "tvgw-analyze"))


def counted(gw: ctr.Gateway) -> object:
    """The statistics, still there after a restart has read them back from the file."""
    gw.sh("systemctl restart AdGuardHome")
    assert ctr.poll(lambda: bool(gw.resolve(ctr.OUTSIDE, GW_IP)), timeout=30) is not None
    return api(gw, "/control/stats")["num_dns_queries"] > 12


def refreshed(gw: ctr.Gateway) -> object:
    """Every blocklist asked for again: its file, made a week old first, is as new as the refresh."""
    lists = f"$(ls {HOME}/data/filters/*.txt)"
    gw.sh(f"touch -d '7 days ago' {lists}")
    before = int(float(now(gw)))
    api(gw, "/control/filtering/refresh", {"whitelist": False})
    enabled = api(gw, "/control/filtering/status")["filters"]
    ids = [f["id"] for f in enabled if f["enabled"]]
    times = gw.sh(" ".join(["stat -c %Y", *(f"{HOME}/data/filters/{i}.txt" for i in ids)])).stdout.split()
    return len(ids) > 1 and all(int(t) >= before for t in times)


def settings_applied(gw: ctr.Gateway) -> object:
    def days(n: int) -> bool:
        gw.sh(f"sed -i 's/^QUERYLOG_DAYS=.*/QUERYLOG_DAYS={n}/' /etc/tvgw/tvgw.conf && tvgw adguard apply")
        return f"interval: {n * 24}h" in gw.read(YAML) or f"interval: {n}d" in gw.read(YAML)

    return days(41), days(90)


def paused_from_the_page(gw: ctr.Gateway) -> object:
    """A pause asked for as the page asks, done under the helper's sandbox, and ended."""
    argv = shlex.join(["runuser", "-u", "tvgw-web", "--", ctr.PYTHON, "-c", ASK, "pause"])
    reply = json.loads(gw.sh(argv, timeout=200).stdout)
    off = gw.read(YAML).count("enabled: false")
    gw.sh("tvgw pause --end")
    return reply["word"], off > gw.read(YAML).count("enabled: false")


def allowed(gw: ctr.Gateway, blocked: str) -> object:
    """A name of the owner's allowed, which the filter then lets through, and the rule taken out again."""
    gw.sh("tvgw allow ads.example.com", check=False)
    there = "@@||ads.example.com^" in rules(gw)
    gw.sh("tvgw unallow ads.example.com", check=False)
    return there, "@@||ads.example.com^" in rules(gw), gw.resolve(blocked, GW_IP, in_tv=True)


def machine_block(gw: ctr.Gateway) -> object:
    """A block of the gateway's own put in the filter and taken back out of it."""
    own = "/var/lib/tvgw/auto.rules"
    gw.sh(f"printf '! 2026-10-01 blocked by the gateway: test\\n||{MACHINE}^\\n' >{own}; tvgw machine settle")
    blocked = gw.resolve(MACHINE, GW_IP, in_tv=True)
    gw.sh(f"printf '! 2026-10-02 taken back: {MACHINE}\\n' >{own}; tvgw machine settle")
    return blocked, MACHINE in rules(gw)


def upgraded(gw: ctr.Gateway) -> object:
    """Another binary swapped in and the first one put back, from the copy the swap left. The other one is the
    same release with one byte more: a second release needs a download, and the swap does not ask which it is."""
    gw.sh(f"rm -f {HOME}/AdGuardHome.bak-*; cp {HOME}/AdGuardHome /root/other; printf x >>/root/other")
    sums = [gw.sh(f"sha256sum <{HOME}/AdGuardHome").stdout]
    for new in ("/root/other", f"$(ls {HOME}/AdGuardHome.bak-*)"):
        out = gw.sh(f"tvgw adguard upgrade {new}", check=False, timeout=600)
        assert out.returncode == 0, out.stderr
        sums.append(gw.sh(f"sha256sum <{HOME}/AdGuardHome").stdout)
    return sums[0] == sums[2] != sums[1]


def forgotten(gw: ctr.Gateway) -> object:
    """The query log emptied in place by tvgw forget, and written again."""
    gw.sh(
        "tvgw forget --yes --querylog", timeout=300, check=False
    )  # 1 also where it kept a file it cannot place
    size = f"stat -c %s {HOME}/data/querylog.json"
    empty = gw.sh(size).stdout.strip()
    for n in range(12):
        gw.resolve(f"after{n}.example.com", GW_IP, in_tv=True)
    return int(empty) < 2000, ctr.poll(lambda: int(gw.sh(size).stdout) > int(empty), timeout=30) is not None


def work(gw: ctr.Gateway, names: tuple[str, str], run: str) -> dict[str, object]:
    return {
        "answers": answers(gw, names),
        "the record": recorded(gw, run),
        "the statistics": counted(gw),
        "the lists": refreshed(gw),
        "a changed setting": settings_applied(gw),
        "a pause from the page": paused_from_the_page(gw),
        "an allowed name": allowed(gw, names[0]),
        "a block of the gateway's own": machine_block(gw),
        "another binary and back": upgraded(gw),
        "the log forgotten": forgotten(gw),
        "answers at the end": answers(gw, names),
    }


WORK = {
    "answers": True,
    "the record": ("12", []),
    "the statistics": True,
    "the lists": True,
    "a changed setting": (True, True),
    "a pause from the page": ("ok", True),
    "an allowed name": (True, False, ["0.0.0.0"]),
    "a block of the gateway's own": (["0.0.0.0"], False),
    "another binary and back": True,
    "the log forgotten": (True, True),
    "answers at the end": True,
}


# ---- the failed moves, then the work twice -----------------------------------------------------------------

FAILS_TO_START = f"[Service]\nExecStartPre=/bin/sh -c '{AS_ROOT}'\n"
STOPS = f"""[Service]
ExecStart=
ExecStart=/bin/sh -c '{AS_ROOT} && exec {HOME}/AdGuardHome -s run --no-check-update || exit 3'
"""
# the same AdGuard Home, but as the user it reads settings of its own in which nothing is blocked
BLOCKS_NOTHING = f"""[Service]
ExecStart=
ExecStart=/bin/sh -c '{AS_ROOT} && exec {HOME}/AdGuardHome -s run --no-check-update || exec {HOME}/AdGuardHome -c {HOME}/data/open.yaml --no-check-update'
"""
SILENT = (
    "nft 'add table inet test; add chain inet test output { type filter hook output priority -10; };"
    f' add rule inet test output meta skuid "{USER}" udp sport 53 drop\''
)
OPEN = f"sed 's/protection_enabled: true/protection_enabled: false/' {YAML} >{HOME}/data/open.yaml; chmod 644 {HOME}/data/open.yaml"
MOVES = {
    "the user cannot be made": (
        f"userdel {USER}; printf '#!/bin/sh\\necho no room >&2; exit 1\\n' >/usr/local/sbin/useradd;"
        " chmod 755 /usr/local/sbin/useradd",
        "rm /usr/local/sbin/useradd",
        "useradd --system failed: no room",
    ),
    "the restart fails": (
        f"printf %s {shlex.quote(FAILS_TO_START)} >{BROKEN}",
        "true",
        "systemctl restart failed: Job for AdGuardHome.service failed",
    ),
    "it stops as it starts": (
        f"printf %s {shlex.quote(STOPS)} >{BROKEN}",
        "true",
        "it stopped as soon as it started (exit-code)",
    ),
    "it does not answer": (SILENT, "nft delete table inet test", "it answered no lookup within 30 seconds"),
    "it blocks nothing": (
        f"printf %s {shlex.quote(BLOCKS_NOTHING)} >{BROKEN}; {OPEN}",
        f"rm {HOME}/data/open.yaml",
        "it refused no blocked name within 30 seconds",
    ),
}


@pytest.mark.parametrize(("breaks", "mends", "why"), MOVES.values(), ids=MOVES)
def test_a_move_that_fails_ends_in_the_same_run_with_root_answering_and_the_reason_kept(
    gw, names, breaks, mends, why
):
    put_root_back(gw)
    assert ctr.poll(lambda: answers(gw, names), timeout=60) is not None
    gw.sh(f"{breaks}; systemctl daemon-reload")
    out = gw.sh("tvgw adguard user", check=False, timeout=180)
    gw.keep(f"failed-{why[:20].replace(' ', '-').replace('/', '-')}.txt", out.stdout + out.stderr)
    assert out.returncode == 5 and why in out.stderr and "as root again" not in out.stderr, out.stderr
    assert runs_as(gw)[0] == "root" and answers(gw, names)
    assert gw.sh(f"ls {DROPIN}", check=False).returncode != 0
    assert owners(gw) == {"root:root", "binary root:root 755"}
    assert gw.sh(f"stat -c '%a %U:%G' {HOME}").stdout.strip() == "700 root:root"
    assert why in json.loads(gw.read(RECORD))["why"]
    check = checked(gw)
    assert check["ok"] and check["warn"] and why[:40] in check["detail"], check
    gw.sh(f"{mends}; rm -f {BROKEN}; systemctl daemon-reload")
    run = run_of(gw)  # the next install of this version, with the cause gone, leaves it alone
    assert "this version's change failed before" in gw.sh("tvgw adguard user").stdout and run_of(gw) == run


@pytest.mark.parametrize("works", [True, False])
def test_a_move_cut_between_the_restart_and_its_proof_is_ended_by_the_next_check(gw, names, works):
    """Nobody runs anything: the 10-minute check finds the move on record, and its fix is the gateway's own."""
    put_root_back(gw)
    assert ctr.poll(lambda: answers(gw, names), timeout=60) is not None
    # so that the proof is still waiting when the run is killed. One that answered nobody would do as well, and
    # each check would take minutes
    breaks, mends, why = MOVES["it blocks nothing"]
    gw.sh(f"{breaks}; systemctl daemon-reload")
    gw.sh("systemctl reset-failed move; systemd-run -q --unit=move tvgw adguard user", check=False)
    # asked of a unit that is restarting, whose process may be gone between two words
    restarted = f"test $(stat -c %U /proc/$(systemctl show -P MainPID AdGuardHome)) = {USER}"
    assert (
        ctr.poll(lambda: gw.sh(restarted, check=False).returncode == 0, timeout=30, interval=0.2) is not None
    )
    gw.sh("systemctl kill -s KILL move")
    assert json.loads(gw.read(RECORD))["moving"] and gw.sh(f"ls {DROPIN}").returncode == 0
    assert checked(gw)["warn"]  # it may be running: the check waits three minutes before it says otherwise
    older = {**json.loads(gw.read(RECORD)), "at": int(float(now(gw))) - 600}
    gw.write(RECORD, json.dumps(older), mode="0640")
    found = checked(gw)
    assert not found["ok"] and "was cut short on" in found["detail"], found
    if works:
        gw.sh(f"rm {BROKEN}; systemctl daemon-reload")
    since = now(gw)
    gw.sh("systemctl start tvgw-heal.path; systemctl start tvgw-verify.service", check=False, timeout=600)
    ended = lambda: gw.sh(f"grep -q '\"moving\": true' {RECORD}", check=False).returncode != 0  # noqa: E731
    assert ctr.poll(ended, timeout=300) is not None, said(gw, since, "tvgw-heal")
    # a second start waits for the end of the first, and finds nothing asked of it
    gw.sh("systemctl stop tvgw-heal.path; systemctl start tvgw-heal.service", timeout=900)
    gw.keep(f"cut-{'proven' if works else 'undone'}.txt", said(gw, since, "tvgw-heal"))
    found = checked(gw)
    assert runs_as(gw)[0] == (USER if works else "root") and answers(gw, names)
    if works:
        assert found["detail"] == f"runs as {USER}, with one capability"
        assert gw.sh(f"ls {RECORD}", check=False).returncode != 0
    else:
        assert found["warn"] and f"was made again: {why}" in found["detail"]
        assert owners(gw) == {"root:root", "binary root:root 755"}
    gw.sh(f"{mends}; rm -f {BROKEN}; systemctl daemon-reload")


def test_adguard_home_does_as_its_user_what_it_did_as_root(gw, names):
    """From the same state, moved by the installer's own run. What the move cost the TV is kept beside it."""
    put_root_back(gw)
    assert ctr.poll(lambda: answers(gw, names), timeout=60) is not None
    assert runs_as(gw)[0] == "root"
    bare = work(gw, names, "asroot")
    assert bare == WORK
    since = now(gw)
    out = gw.installer(None)
    assert f"AdGuardHome restarted as {USER}, and answers and refuses as before" in out.stdout, out.stderr
    journal = said(gw, since)
    gw.keep("the-move.txt", journal)
    assert runs_as(gw) == [USER, f"{1 << 10:016x}"]
    gw.sh("systemctl stop 'tvgw-*.timer' tvgw-heal.path tvgw-watch.path; systemctl start tvgw-act.socket")
    since = now(gw)
    assert work(gw, names, "asuser") == bare
    journal = said(gw, since)
    gw.keep("as-its-user.txt", journal)
    assert not refusals(journal)
    # every writer of tvgw's has written by now, and the binary is still root's
    assert owners(gw) == {f"{USER}:{USER}", "binary root:root 755"}
    assert gw.sh(f"stat -c '%a %U:%G' {HOME}").stdout.strip() == f"1770 root:{USER}"


def test_the_unit_is_held_under_its_ceiling_and_may_write_its_own_directory_alone(gw):
    score = gw.sh("systemd-analyze security --no-pager AdGuardHome.service | tail -n 1").stdout
    gw.keep("exposure.txt", score)
    assert float(re.search(r"(\d+\.\d) ", score)[1]) <= CEILING, score
    mounts = gw.sh("cat /proc/$(systemctl show -P MainPID AdGuardHome)/mountinfo").stdout
    writable = re.findall(r"^\d+ \d+ \d+:\d+ \S+ (\S+) rw\b", mounts, re.MULTILINE)
    kernels_own = re.compile(r"/(proc|sys|dev|tmp|var/tmp)(/|$)")
    assert {path for path in writable if not kernels_own.match(path)} == {HOME}


def test_settings_left_to_root_fail_the_check_and_the_gateways_fix_gives_them_back(gw, names):
    """What an older tvgw or a hand leaves. The fix is the gateway's own unit's, and it restarts nothing."""
    gw.sh(f"chown root:root {YAML} {HOME}/data/stats.db")
    check = checked(gw)
    assert not check["ok"] and "AdGuardHome.yaml, data/stats.db" in check["detail"], check
    run = run_of(gw)
    gw.sh("install -d -m 755 /run/tvgw; echo adguard_user >/run/tvgw/heal.request")
    gw.sh("systemctl start tvgw-heal.service", timeout=900)
    assert owners(gw) == {f"{USER}:{USER}", "binary root:root 755"}, said(gw, "0", "tvgw-heal")
    assert run_of(gw) == run
    # and where nothing ran in between, its own start puts right the one file it cannot start without
    gw.sh(f"chown root:root {YAML}; systemctl restart AdGuardHome")
    assert ctr.poll(lambda: answers(gw, names), timeout=30) is not None
    assert runs_as(gw)[0] == USER


def test_it_answers_as_its_user_after_a_start_from_cold(gw, names):
    since = now(gw)  # the container's journal calls every start of it one boot
    gw.reboot()
    gw.add_tv()
    assert ctr.poll(lambda: bool(gw.resolve(ctr.OUTSIDE, GW_IP)), timeout=120) is not None
    assert gw.lease()["ip"] == TV_IP
    assert answers(gw, names) and runs_as(gw)[0] == USER
    journal = said(gw, since)
    assert f"listening to udp addr={GW_IP}:53" in journal and not refusals(journal), journal


def test_without_tvgw_it_goes_on_as_its_user(gw, names):
    """The package's removal leaves the drop-in and the user, each of which needs the other."""
    gw.sh("sh /mnt/checkout/packaging/scripts/postrm remove", check=False, timeout=300)
    gw.sh("systemctl restart AdGuardHome")
    ask = f"busybox nslookup {ctr.OUTSIDE} 127.0.0.1"  # tvgw's own way to ask went with it
    assert ctr.poll(lambda: gw.sh(ask, check=False).returncode == 0, timeout=30) is not None
    assert ctr.poll(lambda: runs_as(gw)[0] == USER, timeout=30) is not None
