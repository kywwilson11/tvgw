"""(decision 156) The gateway runs its own fixes: which checks have one, when a recorded run asks for it, and
what one heal runs, keeps and says. Every way it touches the machine is a fake's (Box), so nothing runs."""

import ast
import contextlib
import dataclasses
import json
import os
import re
import subprocess
from datetime import datetime
from pathlib import Path

import pytest
from conftest import ROOT, exec_lines
from test_verify import S as VERIFY_S
from test_verify import gateway, resolver

from tvgw import aghuser, cli, config, heal, homewall, ledger, setup, since, status, updates, verify
from tvgw.verify import Check, Result

UNITS = ROOT / "deploy" / "systemd"
T = 1_800_000_000.0
HOUR = 3600
APPLY = ("/usr/local/sbin/tvgw-apply",)
START_TVGW = ("systemctl", "start", "tvgw")
ADGUARD = ("tvgw", "adguard", "apply")
REFRESH = ("tvgw", "home", "refresh")
DOWN = (*REFRESH, "--down")
CAPTURE_DOWN = ("services", "down: tvgw-pcap")


class Box:
    """A gateway whose checks fail as `broken` says (a check, its detail) until a command of `mends` has run."""

    def __init__(self, tmp_path, *broken, mends=None, **settings):
        self.s = dataclasses.replace(
            VERIFY_S, state_dir=str(tmp_path), tv_mac="00:00:5e:00:53:17", **settings
        )
        self.broken = dict(b if isinstance(b, tuple) else (b, "") for b in broken)
        self.mends = mends or {}  # a command -> the checks that hold once it has run
        self.now, self.ran, self.said, self.slept, self.looks = T, [], [], 0.0, 0
        self.exit, self.is_paused, self.rules_free, self.lock_error = 0, False, True, None
        self.held_rules = False

    def result(self, t=None) -> Result:
        names = dict.fromkeys([*verify.PLAIN, *self.broken])
        checks = [Check(n, n not in self.broken, self.broken.get(n, "")) for n in names]
        return Result(checks=checks, t=self.now if t is None else t)

    def check(self) -> Result:
        self.looks += 1
        return self.result()

    def run(self, argv, seconds):
        assert seconds > 0
        self.ran.append((argv, self.held_rules))
        for name in self.mends.get(argv, ()):
            self.broken.pop(name, None)
        return self.exit

    @contextlib.contextmanager
    def lock(self):
        if self.lock_error:
            raise self.lock_error
        yield 8

    @contextlib.contextmanager
    def rules(self):
        self.held_rules = self.rules_free
        yield self.rules_free
        self.held_rules = False

    def sleep(self, seconds):
        self.slept += seconds

    def heal(self, requested=True) -> list[tuple[str, ...]]:
        """One heal; the commands it ran."""
        before = len(self.ran)
        env = heal.Env(
            check=self.check, run=self.run, lock=self.lock, rules=self.rules, paused=lambda: self.is_paused,
            say=self.said.append, clock=lambda: self.now, sleep=self.sleep,
        )  # fmt: skip
        heal.heal(self.s, env, requested)
        return [argv for argv, _ in self.ran[before:]]

    def recorded(self, path_unit="active\n", up=30 * 86400, applied=T - 86400) -> set[str]:
        """The end of a recorded run; the checks it asks a fix for."""
        heal.after_run(
            self.s, self.result(), lambda cmd: path_unit, lambda path: f"{up} 0\n", lambda path: applied
        )
        return set(verify.read_file(verify.beside(heal.REQUEST)).split())

    def kept(self) -> dict:
        return json.loads(verify.read_file(f"{self.s.state_dir}/{heal.TRIES}") or "{}")

    def tries(self) -> dict:
        return {name: rows for name, rows in self.kept().items() if name not in (heal.HELD, heal.TOLD)}

    def spool(self) -> list[list[str]]:
        return [x.split("\t") for x in verify.read_file(ledger.spool_path(self.s)).splitlines()]


def said() -> list[str]:
    return [e.words for e in since.read() or [] if e.kind == since.HEAL]


def status_now(now) -> tuple[list[str], int]:
    out: list[str] = []
    code = status.main(now=now, out=out.append, mark=False)
    return out[2 : next(i for i, x in enumerate([*out, "In the last"]) if x.startswith("In the last"))], code


# ---- the rule ------------------------------------------------------------------------------------------


def commands() -> dict[str, set[tuple[str, ...]]]:
    """Every command each remedy can run, over both capture modes and findings that turn steps on. This file
    stands for AdGuard Home's settings, which are there."""
    found = {}
    for name, remedy in heal.REMEDIES.items():
        down = "down: tvgw-pcap, AdGuardHome, dnsmasq, nginx, tvgw-prune.timer, tvgw"
        for detail in ("", down, homewall.SSH_SHUT):
            for mode in ("full", "headers"):
                s = dataclasses.replace(VERIFY_S, capture_mode=mode, adguard_yaml=__file__)
                found.setdefault(name, set()).update(remedy.steps(Check(name, False, detail), s))
    return found


def test_every_check_has_a_remedy_or_the_reason_it_has_none():
    """So a new check cannot be added without deciding which."""
    assert set(heal.REMEDIES) | set(heal.PERSON) == set(verify.PLAIN)
    assert not set(heal.REMEDIES) & set(heal.PERSON)
    assert all(heal.PERSON.values())


@pytest.mark.parametrize(
    "name",
    [
        *("apply_held", "tv_probe", "updates", "uplink_ipv4", "uplink_router", "uplink_quality"),
        *("wan_gateway", "disk", "clock_synced", "gateway_health", "tv_paths", "listeners"),
        *("adguard_version", "store_version", "jobs", "quic_fallback", "iptables_legacy"),
    ],
)
def test_what_a_person_must_decide_or_the_gateway_undid_on_purpose_never_has_a_remedy(name):
    assert name in heal.PERSON


@pytest.mark.parametrize("name", heal.REMEDIES)
def test_a_remedy_runs_only_commands_of_tvgws_own_that_the_checks_words_name(name):
    """The rule of the table: the command is one `verify.PLAIN` tells a person to type, and a unit it starts
    or restarts is one this repository ships, or one of the three the TV's path runs through, which is only
    ever started. `start` may stand for `enable --now`, and the unit that does a
    job for the command that does it."""
    fix = verify.PLAIN[name][2]
    by_hand = {"tvgw-backup": "tvgw backup", "tvgw-analyze": "tvgw-analyze.timer"}
    for argv in commands()[name]:
        if argv[0] != "systemctl":
            assert (argv[0].rpartition("/")[2], *argv[1:])[0] in ("tvgw", "tvgw-apply")
            assert " ".join(["sudo", argv[0].rpartition("/")[2], *argv[1:]]) in fix or name == "capture"
            continue
        verb, units = argv[1], argv[2:]
        assert verb in ("start", "restart", "reload-or-restart") and units
        for unit in units:
            if unit in config.NOT_CO_TENANTS:
                assert (name, verb) == ("services", "start"), unit
                continue
            assert (UNITS / (unit if "." in unit else f"{unit}.service")).is_file(), unit
            assert verb == "start" or unit != "tvgw", "a restart of tvgw.service darkens the TV"
            if name != "services":
                assert by_hand.get(unit, f"systemctl {verb} {unit}") in fix


def test_a_check_that_can_only_warn_has_no_remedy():
    """A warning never starts a fix, so its remedy would never run."""
    assert all(verify.FAIL_AFTER.get(name, verify.FAIL) == verify.FAIL for name in heal.REMEDIES)


@pytest.mark.parametrize(
    ("check", "steps"),
    [
        (
            Check("services", False, "down: tvgw-pcap, tvgw-prune.timer"),
            (("systemctl", "start", "tvgw-pcap", "tvgw-prune.timer"),),
        ),
        *(
            (Check("services", False, f"down: {unit}"), (("systemctl", "start", unit),))
            for unit in ("dnsmasq", "nginx")
        ),
        (Check("services", False, "down: smbd, dnsmasq-other"), ()),
        (Check("services", False, "down: smbd, nginx"), (("systemctl", "start", "nginx"),)),
        (Check("services", False, "no answer"), ()),
        (Check("cast", False, "avahi-daemon is not running, so nothing announces the TV"), ()),
        (Check("cast", False, "the announcement is not the TV's last record"), (("tvgw", "cast", "--refresh"),)),
        (Check("doh4_fresh", False, "9.0 days old (the last refresh taken); refreshes held back since"), ()),
        (Check("doh4_fresh", False, "9.0 days old"), (("systemctl", "start", "tvgw-doh-update"),)),
        (Check("ruleset", True, "a warning", warn=True), ()),
        (Check("tv_paths", False, "second path: Wi-Fi connected"), ()),
        *((Check("home_wall", False, d), (REFRESH,)) for d in (homewall.SSH_SHUT, homewall.KEPT_SHUT)),
        (Check("home_wall", False, verify.HOME_AUTO_DRIFTED), ()),
    ],
)  # fmt: skip
def test_a_finding_that_is_a_persons_to_fix_has_no_steps(check, steps):
    """A program that neither is tvgw's nor serves the TV is not the gateway's to start, and a held list refresh
    is a person's to accept."""
    assert heal.steps(check, VERIFY_S) == steps


@pytest.mark.parametrize("there", [True, False])
def test_a_stopped_filter_is_started_only_with_its_settings_file(tmp_path, there):
    """A failed `tvgw adguard install` leaves AdGuard Home stopped and no file: started, it would serve its
    first-run page, with no password, on every address of the gateway."""
    yaml = tmp_path / "AdGuardHome.yaml"
    if there:
        yaml.touch()
    s = dataclasses.replace(VERIFY_S, adguard_yaml=str(yaml))
    units = ("AdGuardHome", "tvgw-pcap") if there else ("tvgw-pcap",)
    found = Check("services", False, "down: AdGuardHome, tvgw-pcap")
    assert heal.steps(found, s) == (("systemctl", "start", *units),)


@pytest.mark.parametrize(("mode", "first"), [("full", ()), ("headers", (APPLY,))])
def test_the_captures_rule_is_loaded_again_only_where_the_firewall_feeds_it(mode, first):
    s = dataclasses.replace(VERIFY_S, capture_mode=mode)
    assert heal.steps(Check("capture", False), s) == (*first, ("systemctl", "restart", "tvgw-pcap"))


def test_the_unit_outlasts_every_remedy_run_once_to_its_limit():
    """And a job started through systemd is waited for longer than its own unit lets it run."""
    minutes = {"min": 60, "h": 3600}

    def start_timeout(unit: str) -> int:
        n, unit_ = re.search(r"^TimeoutStartSec=(\d+)(min|h)$", (UNITS / unit).read_text(), re.M).groups()
        return int(n) * minutes[unit_]

    every = {argv for argvs in commands().values() for argv in argvs}
    looks = 4 * start_timeout("tvgw-verify.service") + updates.SETTLE_WAIT
    assert start_timeout("tvgw-heal.service") > sum(map(heal.limit, every)) + looks
    for unit in ("tvgw", "tvgw-doh-update", "tvgw-backup", "tvgw-analyze"):
        assert heal.limit(("systemctl", "start", unit)) > start_timeout(f"{unit}.service"), unit


def test_the_units_name_the_file_the_recorded_run_leaves_and_the_command_that_reads_it():
    """Changed, not Exists: a request left in place while an install holds the lock would start the service
    again at once, and again, until systemd gave the path unit up."""
    path = (UNITS / verify.HEAL_PATH).read_text()
    assert re.findall(r"^Path\w+=.*$", path, re.M) == ["PathChanged=/run/tvgw/heal.request"]
    assert heal.REQUEST == "heal.request"
    assert exec_lines("tvgw-heal.service") == [("ExecStart", "/usr/local/bin/tvgw heal")]
    assert f"\nEnvironment={heal.BY_REQUEST}=1\n" in (UNITS / "tvgw-heal.service").read_text()


@pytest.mark.parametrize(
    ("enabled", "stamp", "works", "asked", "said"),
    [
        (
            "disabled",
            False,
            True,
            ["enable", "restart"],
            "",
        ),  # a first install, its earlier pass ended before
        ("enabled", True, True, ["enable", "restart"], ""),
        ("disabled", True, True, [], "stays off"),
        ("disabled", False, False, ["enable"], "WARNING"),
    ],
)
def test_the_installer_leaves_a_path_unit_its_owner_disabled(tmp_path, enabled, stamp, works, asked, said):
    """A disabled unit is the owner's word only once an install had enabled it, which the stamp says."""
    text = (ROOT / "deploy" / "install.sh").read_text(encoding="utf-8")
    (block,) = re.findall(r"^if \[ -e \"\$STAMPS/tvgw-heal\" \].*?^fi\n", text, re.M | re.S)
    if stamp:
        (tmp_path / "tvgw-heal").touch()
    fake = f"systemctl() {{ [ $1 != is-enabled ] || {{ echo {enabled}; return 1; }}; echo $1 >&3; {str(works).lower()}; }}"
    script = f"set -euo pipefail\nSTAMPS={tmp_path}\n{fake}\n{block}"
    out = subprocess.run(["bash", "-c", f"exec 3>{tmp_path}/asked\n{script}"], capture_output=True, text=True)
    assert out.returncode == 0 and (tmp_path / "asked").read_text().split() == asked
    assert said in out.stdout + out.stderr and bool(out.stdout + out.stderr) == bool(said)
    assert (tmp_path / "tvgw-heal").exists() == (stamp or works)


@pytest.mark.parametrize(("enabled", "down"), [("disabled\n", False), ("enabled\n", True), ("", True)])
def test_a_path_unit_its_owner_disabled_is_no_service_down(lg, enabled, down):
    """Else the gateway would say for ever that it needs a look, for what its owner chose."""
    assert verify.SERVICES[-1] == verify.HEAL_PATH
    states = "active\n" * (len(verify.SERVICES) - 1) + "inactive\nactive\n"
    machine = gateway(
        overrides={
            ("systemctl", "is-active", *verify.SERVICES, "tvgw-dnsgate"): states,
            ("systemctl", "is-enabled", verify.HEAL_PATH): enabled,
        }
    )
    (found,) = [
        c for c in verify.check(VERIFY_S, lg, resolve=resolver(), **machine).checks if c.name == "services"
    ]
    assert (found.ok, found.detail) == (not down, f"down: {verify.HEAL_PATH}" if down else "")


# ---- the recorded run ------------------------------------------------------------------------------------


def test_a_run_whose_checks_hold_asks_for_nothing_and_writes_nothing(tmp_path, status_dir):
    box, before = Box(tmp_path), set(status_dir.iterdir())
    asked = []
    heal.after_run(box.s, box.result(), asked.append, lambda path: "", lambda path: None)
    assert (asked, set(status_dir.iterdir()), list(tmp_path.iterdir())) == ([], before, [])


def test_a_failed_check_with_a_remedy_is_asked_for_by_name_and_no_other(tmp_path):
    box = Box(tmp_path, "ruleset", ("tv_paths", "second path: Wi-Fi connected"), "disk")
    assert box.recorded() == {"ruleset"}
    assert verify.read_file(verify.beside(heal.NEXT)) == f"ruleset {T:.0f}\n"


@pytest.mark.parametrize(
    "why", [{"path_unit": "inactive\n"}, {"path_unit": ""}, {"tv_mac": config.PLACEHOLDER_MAC}]
)
def test_nothing_is_asked_where_nothing_may_be_fixed(tmp_path, why):
    """The owner switched the path unit off; or setup has not found the TV, and an apply would let every
    address of the TV's network through. `tvgw status` then promises no try either."""
    box = Box(tmp_path, "ruleset")
    box.recorded()
    box.s = dataclasses.replace(box.s, tv_mac=why.pop("tv_mac", box.s.tv_mac))
    os.unlink(verify.beside(heal.REQUEST))
    assert box.recorded(**why) == set()
    assert not os.path.exists(verify.beside(heal.NEXT))


@pytest.mark.parametrize(
    ("up", "applied", "asked"),
    [
        (30 * 86400, T - 86400, {"ruleset", "services"}),
        (updates.SETTLE_WAIT, T - 86400, {"ruleset", "services"}),
        (updates.SETTLE_WAIT - 1, T - 86400, {"ruleset"}),
        (30 * 86400, T - updates.SETTLE_WAIT, {"ruleset", "services"}),
        (30 * 86400, T - updates.SETTLE_WAIT + 1, {"ruleset"}),
        (30 * 86400, None, {"ruleset", "services"}),
    ],
)
def test_a_check_that_may_only_be_starting_is_not_asked_for_yet(tmp_path, up, applied, asked):
    """A boot or an install leaves the settling checks failing for minutes; any other failure is real."""
    assert Box(tmp_path, "ruleset", CAPTURE_DOWN).recorded(up=up, applied=applied) == asked


def test_a_check_that_held_once_has_its_three_tries_again(tmp_path):
    box = Box(tmp_path, "ruleset", "ipv6_off")
    spent = dict.fromkeys(["ruleset", "ipv6_off"], [(T - 9 * HOUR, 1)] * 3)
    heal.write_kept(box.s.state_dir, heal.Kept(spent))
    assert box.recorded() == set()
    del box.broken["ruleset"]
    assert box.recorded() == set() and set(box.tries()) == {"ipv6_off"}
    box.broken["ruleset"] = ""
    assert box.recorded() == {"ruleset"}


def test_a_recorded_run_asks_last_and_is_never_failed_by_it(lg, tmp_path, monkeypatch, capsys):
    """verify.main's side: after everything the run prints and keeps, and an error is one line."""
    s = dataclasses.replace(
        VERIFY_S, state_dir=str(tmp_path), db_path=str(tmp_path / "tvgw.db"), ledger="off"
    )
    passing = Result(checks=[Check("ruleset", True)], t=T)
    monkeypatch.setattr(verify, "check", lambda *a, **kw: passing)
    order = []
    monkeypatch.setattr(since, "keep", lambda *a: order.append("since"))

    def after_run(s_, r, *seams):
        assert (s_, r, seams) == (s, passing, (verify.run_cmd, verify.read_file, verify.file_mtime))
        order.append("heal")
        raise OSError("no room")

    monkeypatch.setattr(heal, "after_run", after_run)
    assert verify.main(s, lg, record_to_store=True) == 0 and order == ["since", "heal"]
    assert capsys.readouterr().err == "tvgw verify: could not ask for the gateway's own fix: no room\n"
    assert verify.main(s, lg) == 0 and order == ["since", "heal"]  # a person's verify asks for nothing


# ---- the tries -------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tries", "due"),
    [
        ([], T),
        ([T], T + HOUR),
        ([T - HOUR], T),
        ([T - HOUR + 1], T + 1),
        ([T - 2 * HOUR, T - HOUR], T + 5 * HOUR),
        ([T - 9 * HOUR, T - 6 * HOUR], T),
        ([T - 90 * HOUR, T - 80 * HOUR, T - 70 * HOUR], None),
        ([T + 1], T),  # the clock went back: a try of tomorrow's holds nothing off
    ],
)
def test_the_second_try_waits_an_hour_the_third_six_more_and_there_is_no_fourth(tries, due):
    assert heal.next_try([(t, 1) for t in tries], T) == due


def test_a_fix_that_does_not_help_is_tried_three_times_and_then_waits_for_a_person(tmp_path):
    """From one recorded run to the next, every 10 minutes for a day, as the gateway runs them."""
    box, tried = Box(tmp_path, "ipv6_off"), []
    box.exit = 1
    while box.now < T + 24 * HOUR:
        if box.recorded() and box.heal():
            tried.append(box.now - T)
        box.now += 600
    assert tried == [0, HOUR, 7 * HOUR]
    assert box.tries() == {"ipv6_off": [[T, 1], [T + HOUR, 1], [T + 7 * HOUR, 1]]}
    assert said() == [
        "a check failed (ipv6_off); the gateway put its firewall rules back in force, and it still fails",
        "a check failed (ipv6_off); the gateway put its firewall rules back in force, and it still fails",
        "the gateway tried three times to fix ipv6_off and could not: it needs you",
    ]


def test_a_try_is_kept_before_it_starts_so_one_that_is_killed_counts(tmp_path):
    box = Box(tmp_path, "ruleset")

    def killed(argv, seconds):
        raise KeyboardInterrupt

    box.run = killed
    box.recorded()
    with pytest.raises(KeyboardInterrupt):
        box.heal()
    assert box.tries() == {"ruleset": [[T, None]]} and box.recorded() == set()


def test_a_try_that_cannot_be_kept_is_not_made(tmp_path, capsys):
    """Without its time kept it would be made every 10 minutes for ever."""
    box = Box(tmp_path / "gone", "ruleset")
    box.recorded()
    assert box.heal() == [] and said() == []
    assert "nothing was done, since a try could not be kept" in capsys.readouterr().err


@pytest.mark.parametrize(
    "text",
    ["", "{", "[]", '{"ruleset": 3}', '{"ruleset": [[1]]}', '{"ruleset": []}', '{"ruleset": [["x", 1]]}',
     '{"ruleset": [[1e999, 1]]}', '{"disk": [[5, 1]]}', '{"held": 3, "told": 3}', '{"held": ["ruleset"]}',
     '{"held": {"ruleset": [], "disk": [5]}, "told": ["ruleset"]}', '{"held": {"ruleset": [5, 1e999]}}'],
)  # fmt: skip
def test_a_file_of_tries_that_cannot_be_read_holds_nothing_off(tmp_path, text):
    (tmp_path / heal.TRIES).write_text(text)
    assert heal.read_kept(str(tmp_path)) == heal.Kept()


def test_what_is_kept_is_read_back_and_an_older_versions_file_has_no_fix_that_held(tmp_path):
    kept = heal.Kept({"ruleset": [(T, None)]}, {"web": [T - 60.0, T]}, frozenset({"web"}))
    heal.write_kept(str(tmp_path), kept)
    assert heal.read_kept(str(tmp_path)) == kept
    (tmp_path / heal.TRIES).write_text('{"ruleset": [[5, 1]]}')
    assert heal.read_kept(str(tmp_path)) == heal.Kept({"ruleset": [(5.0, 1)]})


# ---- a fix that keeps being undone -----------------------------------------------------------------------

UNDONE = "the gateway fixed ipv6_off 6 times in a day and it keeps coming back: it needs you"
MINUTES = 60


def undone_again_and_again(box, hours, every=10 * MINUTES, name="ipv6_off") -> list[float]:
    """Recorded runs every 10 minutes for `hours`, with `name` broken again `every` seconds; when a fix ran."""
    fixed, broken_at, start = [], box.now, box.now
    while box.now < start + hours * HOUR:
        if box.now >= broken_at:
            box.broken[name] = ""
            broken_at = box.now + every
        if box.recorded() and box.heal():
            fixed.append(box.now - start)
        box.now += 10 * MINUTES
    return fixed


def test_a_fix_that_is_undone_every_time_is_run_six_times_and_then_waits_a_day(tmp_path, status_file):
    """It was made every 10 minutes for ever, and nobody was told."""
    box = Box(tmp_path, mends={APPLY: ["ipv6_off"]})
    assert undone_again_and_again(box, 1) == [i * 10 * MINUTES for i in range(6)]
    assert UNDONE not in said()
    last = box.now - 10 * MINUTES
    assert undone_again_and_again(box, 23.8) == []
    assert said()[-1] == UNDONE and said().count(UNDONE) == 1
    assert verify.read_file(verify.beside(heal.NEXT)) == f"undone:ipv6_off {last + 24 * HOUR:.0f}\n"
    assert box.now == pytest.approx(last + 24 * HOUR, abs=10 * MINUTES)
    assert len(undone_again_and_again(box, 1)) == 6 and said().count(UNDONE) == 1
    box.broken["ipv6_off"] = ""
    box.recorded()
    assert said().count(UNDONE) == 2  # a second day of it is said again


@pytest.mark.parametrize(
    ("fixed", "until"),
    [
        ([], None),
        ([5, 4, 3, 2, 1], None),
        ([6, 5, 4, 3, 2, 1], 23),
        ([23, 22, 21, 20, 19, 0], 24),
        ([24, 22, 21, 20, 19, 0], None),  # six, but not in a day
        ([30, 29, 28, 27, 26, 23.9], 0.1),  # the day is counted from the last fix, not from the first
        ([30, 29, 28, 27, 26, 24], None),
        ([6, 5, 4, 3, 2, -1], None),  # the clock went back
    ],
)
def test_six_fixes_in_a_day_hold_the_next_off_until_a_day_after_the_last(fixed, until):
    """`fixed`: hours ago; `until`: hours from now."""
    found = heal.undone_until([T - h * HOUR for h in fixed], T)
    assert found == (None if until is None else pytest.approx(T + until * HOUR))


@pytest.mark.parametrize("fixes", [5, 6])
def test_the_count_is_forgotten_a_day_after_the_last_fix(tmp_path, fixes):
    times = [T - 24 * HOUR - i for i in reversed(range(fixes))]
    box = Box(tmp_path, "ipv6_off", mends={APPLY: ["ipv6_off"]})
    heal.write_kept(box.s.state_dir, heal.Kept({}, {"ipv6_off": times}, frozenset({"ipv6_off"})))
    assert box.recorded() == {"ipv6_off"} and box.kept() == {}
    box.heal()
    assert box.kept() == {"held": {"ipv6_off": [T]}}


def test_a_persons_fix_is_made_however_often_the_gateways_was_undone_and_is_not_counted(tmp_path):
    box = Box(tmp_path, "ipv6_off", mends={APPLY: ["ipv6_off"]})
    times = [T - i * HOUR for i in range(6, 0, -1)]
    heal.write_kept(box.s.state_dir, heal.Kept({}, {"ipv6_off": times}))
    Path(verify.beside(heal.REQUEST)).write_text("ipv6_off\n")
    assert box.heal() == []  # asked for a moment before the sixth was kept
    assert box.heal(requested=False) == [APPLY] and "it holds again" in box.said[0]
    assert box.kept() == {"held": {"ipv6_off": times}}


def test_a_check_that_keeps_coming_back_is_not_forgotten_in_the_fix_of_another(tmp_path):
    box = Box(tmp_path, "ipv6_off", "capture")
    times = [T - i * HOUR for i in range(6, 0, -1)]
    heal.write_kept(box.s.state_dir, heal.Kept({}, {"ipv6_off": times}))
    assert box.recorded() == {"capture"}
    assert box.heal() == [("systemctl", "restart", "tvgw-pcap")]
    assert set(verify.read_file(verify.beside(heal.NEXT)).split()[::2]) == {"undone:ipv6_off", "capture"}


@pytest.mark.parametrize(("up", "told"), [(updates.SETTLE_WAIT - 1, 0), (updates.SETTLE_WAIT, 1)])
def test_a_check_that_may_only_be_starting_is_not_said_to_come_back(tmp_path, up, told):
    box = Box(tmp_path, CAPTURE_DOWN)
    times = [T - i * HOUR for i in range(6, 0, -1)]
    heal.write_kept(box.s.state_dir, heal.Kept({}, {"services": times}))
    assert box.recorded(up=up) == set() and len(said()) == told


# ---- the home-side wall, which comes down when its fix does not help (design decision 163) ----------------
SHUT = ("home_wall", homewall.SSH_SHUT)
OUT = "the gateway took the wall on its home side down, since "


@pytest.mark.parametrize(
    ("mends", "code", "ran", "told"),
    [
        ({REFRESH: ["home_wall"]}, 0, [(0, REFRESH)], ["and the gateway rendered the wall on its home side again; it holds again"]),
        ({REFRESH: ["home_wall"]}, 4, [(0, REFRESH)], [f"and {OUT}it could not let ssh in; it holds again"]),
        (
            {DOWN: ["home_wall"]},
            1,
            [(0, REFRESH), (HOUR, REFRESH), (7 * HOUR, REFRESH), (7 * HOUR + 600, DOWN)],
            [
                *["; the gateway rendered the wall on its home side again, and it still fails"] * 3,
                f"and {OUT}rendering it again did not help; it holds again",
            ],
        ),
    ],
    ids=["rendered again", "down at once", "down after three tries"],
)  # fmt: skip
def test_a_wall_that_shuts_ssh_out_is_rendered_again_and_never_left_wrong(tmp_path, mends, code, ran, told):
    """After the third try nobody is told to look: the owner may not be able to get in."""
    box, seen = Box(tmp_path, SHUT, mends=mends), []
    box.exit = code
    while box.now < T + 12 * HOUR:
        if box.recorded():
            seen += [(box.now - T, argv) for argv in box.heal()]
        box.now += 600
    assert seen == ran and box.tries() == {}
    assert said() == ["a check failed (home_wall)" + (" " if x[0] == "a" else "") + x for x in told]


# ---- the filter's own account, whose fix either proves it or puts root back (design decision 165) -----------
@pytest.mark.parametrize(
    ("code", "did"),
    [
        (0, "set up the filter's own account again"),
        (aghuser.TOOK_BACK, "put the filter back to how it ran before, since it did not work without root"),
    ],
)
def test_what_became_of_the_filters_own_account_is_said(tmp_path, code, did):
    user = ("tvgw", "adguard", "user")
    box = Box(tmp_path, ("adguard_user", "cut short"), mends={user: ["adguard_user"]})
    box.exit = code
    assert box.recorded() == {"adguard_user"} and box.heal() == [user]
    assert said() == [f"a check failed (adguard_user) and the gateway {did}; it holds again"]


def test_the_filters_own_account_is_tried_until_it_holds_and_never_left_to_a_person(tmp_path):
    """An uplink that is down for a day puts every proof off."""
    box, tries = Box(tmp_path, ("adguard_user", "cut short")), 0
    box.exit = 3
    while box.now < T + 24 * HOUR:
        tries += len(box.heal()) if box.recorded() else 0
        box.now += 600
    assert tries > len(heal.WAITS) and not [x for x in said() if "needs you" in x]


def test_a_wall_that_needs_its_fix_seven_times_in_a_day_comes_down(tmp_path):
    box = Box(tmp_path, mends={REFRESH: ["home_wall"], DOWN: ["home_wall"]})
    ran = []
    for _ in range(7):
        box.broken["home_wall"] = homewall.KEPT_SHUT
        assert box.recorded() == {"home_wall"}
        ran += box.heal()
        box.now += 600
    assert ran == [REFRESH] * 6 + [DOWN]
    assert not [x for x in said() if "needs you" in x]


def test_a_person_renders_it_again_however_often_the_gateway_tried(tmp_path):
    box = Box(tmp_path, SHUT, mends={REFRESH: ["home_wall"]})
    heal.write_kept(box.s.state_dir, heal.Kept({"home_wall": [(T - 1, 1)] * 3}))
    assert box.heal(requested=False) == [REFRESH]
    assert box.said == ["home_wall: the gateway rendered the wall on its home side again; it holds again"]


def test_a_command_run_under_the_heals_lock_is_told_that_it_holds_it(tmp_path, monkeypatch, lg):
    """`tvgw home refresh` takes that lock when a person or its timer runs it."""
    monkeypatch.setattr(
        setup, "install_lock", lambda wait, real=setup.install_lock: real(str(tmp_path / "lock"), wait)
    )
    env = heal.live_env(VERIFY_S, lg, "/etc/x.conf")
    monkeypatch.delenv(setup.LOCKED, raising=False)
    with env.lock():
        assert os.environ[setup.LOCKED] == "1"
        with pytest.raises(setup.InstallBusy), setup.install_lock(0):
            pass
    assert setup.LOCKED not in os.environ


# ---- one heal --------------------------------------------------------------------------------------------


def test_a_fix_is_run_checked_and_told_and_leaves_the_status_as_it_found_the_gateway(tmp_path, status_file):
    box = Box(
        tmp_path, "ruleset", CAPTURE_DOWN, mends={APPLY: ["ruleset"], box_start("tvgw-pcap"): ["services"]}
    )
    verify.write_status(box.result(), verify.STATUS)
    box.recorded()
    assert box.heal() == [START_TVGW, APPLY, box_start("tvgw-pcap")]
    assert not os.path.exists(verify.beside(heal.REQUEST))
    assert box.tries() == {} and not os.path.exists(verify.beside(heal.NEXT))
    assert status_file.read_text() == f"ok {T:.0f} {len(verify.PLAIN)}\n"
    assert box.spool() == [
        [f"{T:.0f}", "heal", "ruleset", "tvgw-apply", "0", "held"],
        [f"{T:.0f}", "heal", "services", "systemctl-start-tvgw-pcap", "0", "held"],
    ]
    assert said() == [
        "a check failed (ruleset) and the gateway put its firewall rules back in force; it holds again",
        "a check failed (services) and the gateway restarted a service of its own that had stopped;"
        " it holds again",
    ]


def box_start(*units: str) -> tuple[str, ...]:
    return ("systemctl", "start", *units)


@pytest.mark.parametrize("held", [True, False])
def test_a_service_the_tv_needs_is_started_and_named_as_that(tmp_path, held):
    """Alone or beside one of tvgw's own. The TV has no internet without it, and that waited for a person."""
    start = box_start("dnsmasq", "tvgw-pcap")
    box = Box(
        tmp_path, ("services", "down: dnsmasq, tvgw-pcap"), mends={start: ["services"]} if held else None
    )
    box.recorded()
    assert box.heal() == [start]
    did = "the gateway started a service the TV needs that had stopped"
    ends = f" and {did}; it holds again" if held else f"; {did}, and it still fails"
    assert said() == [f"a check failed (services){ends}"]


def test_the_firewall_goes_first_then_the_filter_then_the_rest_and_one_apply_serves_every_check(tmp_path):
    box = Box(
        tmp_path, CAPTURE_DOWN, "capture", "resolver_rewrite", "guard_present", "ipv6_off", "ruleset",
        capture_mode="headers",
    )  # fmt: skip
    box.recorded()
    assert box.heal() == [
        START_TVGW,
        APPLY,
        ("systemctl", "reload-or-restart", "tvgw-guard"),
        ADGUARD,
        box_start("tvgw-pcap"),
        ("systemctl", "restart", "tvgw-pcap"),
    ]
    assert {argv for argv, rules in box.ran if rules} == {ADGUARD}  # the filter's under the rules lock


def test_a_check_that_holds_again_when_asked_is_left_alone(tmp_path):
    """Before anything runs, and after the firewall's own fix put back what the later stages would fix."""
    box = Box(tmp_path, "ruleset", "doh4_loaded", mends={APPLY: ["ruleset", "doh4_loaded"]})
    box.recorded()
    assert box.heal() == [START_TVGW, APPLY] and len(said()) == 1
    box.broken["ruleset"] = ""
    box.recorded()
    box.broken.clear()
    assert box.heal() == [] and len(said()) == 1 and box.tries() == {}


def test_the_request_is_read_for_check_names_alone(tmp_path):
    """A name that is no check with a remedy is nothing, and a check it does not name is not touched."""
    box = Box(tmp_path, "ipv6_off", "tv_route", "disk")
    Path(verify.beside(heal.REQUEST)).write_text("ipv6_off\ndisk\n/bin/sh\n")
    assert box.heal() == [APPLY] and [row[2] for row in box.spool()] == ["ipv6_off"]
    assert box.heal() == [] and box.looks == 3  # no request: not even a look


def test_an_install_that_holds_the_lock_keeps_the_request_for_the_next_run(tmp_path):
    box = Box(tmp_path, "ruleset")
    box.recorded()
    box.lock_error = setup.InstallBusy("another install is running")
    assert box.heal() == [] and box.looks == 0
    assert box.said == ["tvgw heal: another install is running; nothing was changed"]
    assert verify.read_file(verify.beside(heal.REQUEST)) == "ruleset\n" and box.tries() == {}


@pytest.mark.parametrize(("paused", "free"), [(True, True), (False, False)])
def test_the_filter_is_left_alone_during_a_pause_or_another_change_to_it_and_that_is_no_try(
    tmp_path, paused, free
):
    box = Box(tmp_path, "resolver_rewrite", "ipv6_off")
    box.is_paused, box.rules_free = paused, free
    box.recorded()
    assert box.heal() == [APPLY] and set(box.tries()) == {"ipv6_off"} and len(box.said) == 1


def test_nothing_is_run_before_setup_has_found_the_tv(tmp_path):
    box = Box(tmp_path, "ruleset")
    box.s = dataclasses.replace(box.s, tv_mac=config.PLACEHOLDER_MAC)
    assert box.heal(requested=False) == [] and "does not know your TV yet" in box.said[0]


@pytest.mark.parametrize(("name", "waits"), [(CAPTURE_DOWN, updates.SETTLE_WAIT), ("ipv6_off", 0)])
def test_after_a_fix_only_a_check_that_may_be_starting_is_waited_for(tmp_path, name, waits):
    box = Box(tmp_path, name)
    box.recorded()
    box.heal()
    assert box.slept == waits


def test_the_ledgers_line_names_the_command_that_failed(tmp_path):
    box = Box(tmp_path, "ruleset")
    box.run = lambda argv, seconds: 5 if argv == START_TVGW else 0
    box.recorded()
    box.heal()
    assert box.spool() == [[f"{T:.0f}", "heal", "ruleset", "systemctl-start-tvgw", "5", "failed"]]
    assert box.tries() == {"ruleset": [[T, 5]]}


def test_a_failed_test_from_the_tvs_place_stays_in_the_status_a_heal_did_not_run_it(tmp_path, status_file):
    box = Box(tmp_path, "ruleset", "tv_probe", mends={APPLY: ["ruleset"]})
    verify.write_status(box.result(), verify.STATUS)
    before = status_file.read_text()
    box.recorded()
    box.heal()
    assert status_file.read_text() == before


# ---- what is told ----------------------------------------------------------------------------------------

FIXING = "The gateway is fixing this itself; it tries again at {}."
COMES_BACK = (
    "ruleset keeps coming back: the gateway fixed it 6 times in a day and something undoes it each time."
    " Run: sudo tvgw doctor"
)


@pytest.mark.parametrize(
    ("broken", "nexts", "third"),
    [
        (["ruleset"], {"ruleset": T + HOUR}, [FIXING]),
        (["ruleset", "ipv6_off"], {"ruleset": T + HOUR + 60, "ipv6_off": T + HOUR}, [FIXING]),
        (["ruleset"], {}, [status.DOCTOR]),
        (["ruleset"], {"ipv6_off": T + HOUR}, [status.DOCTOR]),
        (["ruleset", "disk"], {"ruleset": T + HOUR}, [status.DOCTOR, f"ruleset: {FIXING}"]),
        (
            ["tv_paths", "ruleset"],
            {"ruleset": T + HOUR},
            [f"{status.ACT} Then run: sudo tvgw doctor", f"ruleset: {FIXING}"],
        ),
        (["ruleset"], {"undone:ruleset": T + HOUR}, [COMES_BACK]),
        (["ruleset", "disk"], {"undone:ruleset": T + HOUR}, [status.DOCTOR, COMES_BACK]),
        (
            ["ruleset", "ipv6_off"],
            {"undone:ruleset": T + 9 * HOUR, "ipv6_off": T + HOUR},
            [COMES_BACK, f"ipv6_off: {FIXING}"],
        ),
    ],
)
def test_status_says_the_gateway_is_fixing_it_while_a_try_is_left(tmp_path, broken, nexts, third):
    """Or that it keeps coming back. In the doctor's place when that is all that failed; a finding that needs a
    person keeps its line."""
    verify.write_status(Box(tmp_path, *broken).result(), verify.STATUS)
    verify.write_notes(nexts, verify.beside(heal.NEXT))
    os.utime(verify.beside(heal.NEXT), (T, T))
    lines, code = status_now(T)
    assert lines == [line.format(f"{datetime.fromtimestamp(T + HOUR):%H:%M}") for line in third] and code != 0


def test_after_the_third_try_status_sends_the_reader_to_the_doctor_again(tmp_path):
    box = Box(tmp_path, "ipv6_off")
    heal.write_kept(box.s.state_dir, heal.Kept({"ipv6_off": [(T - 8 * HOUR, 1), (T - 7 * HOUR, 1)]}))
    assert box.recorded() == {"ipv6_off"}
    box.heal()
    assert not os.path.exists(verify.beside(heal.NEXT))
    assert status_now(T)[0][0] == status.DOCTOR


@pytest.mark.parametrize("fields", [["tvgw-apply", "0", "held"], ["tvgw-apply", "124", "failed"]])
def test_a_try_is_one_row_of_the_change_ledger_with_the_applys_class(fields):
    row = ledger._spool_row([f"{T}", "heal", "ruleset", *fields], VERIFY_S, None)
    assert (row.kind, row.subject) == ("heal", "ruleset")
    assert row.detail == {"command": fields[0], "exit": int(fields[1]), "held": fields[2] == "held"}
    assert ledger.KINDS["heal"][:2] == ledger.KINDS["apply"][:2] and "heal" in since.ROUTINE


@pytest.mark.parametrize(
    "fields", [["tvgw-apply", "0"], ["tvgw-apply", "x", "held"], ["tvgw-apply", "0", "?"]]
)
def test_a_damaged_heal_line_is_unread(fields):
    assert ledger._spool_row([f"{T}", "heal", "ruleset", *fields], VERIFY_S, None) is None


# ---- typed by a person -----------------------------------------------------------------------------------


def test_a_persons_run_fixes_every_failing_check_now_and_says_what_came_of_each(tmp_path):
    """Whatever was asked for, and however many tries were made."""
    box = Box(
        tmp_path, "ruleset", "doh4_loaded", "ipv6_off", "disk", mends={APPLY: ["ruleset", "doh4_loaded"]}
    )
    heal.write_kept(box.s.state_dir, heal.Kept({"ipv6_off": [(T - 1, 1)] * 3}))
    assert box.heal(requested=False) == [START_TVGW, APPLY]
    assert box.said == [
        "ruleset: the gateway put its firewall rules back in force; it holds again",
        "ipv6_off: the gateway put its firewall rules back in force; it still fails",
        "doh4_loaded: it holds again",
        "disk: no fix was run for this one. Run: sudo tvgw doctor",
    ]


@pytest.mark.parametrize("dry", [False, True])
def test_with_nothing_failing_it_says_so(tmp_path, dry):
    box = Box(tmp_path)
    if dry:
        box.said = heal.plan(box.s, box.check().checks)
    else:
        assert box.heal(requested=False) == []
    assert box.said == ["No check fails: there is nothing to fix."]


def test_a_dry_run_prints_the_commands_and_runs_nothing(tmp_path, monkeypatch, capsys):
    box = Box(tmp_path, "ruleset", "disk")
    monkeypatch.setattr(heal.os, "geteuid", lambda: 0)
    monkeypatch.setattr(config, "load", lambda *a, **kw: box.s)
    monkeypatch.setattr(verify, "check", lambda *a, **kw: box.result())
    monkeypatch.setattr(verify, "run_for", lambda *a: pytest.fail("ran a command"))
    assert cli.main(["heal", "--dry-run"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "ruleset: would run systemctl start tvgw, then /usr/local/sbin/tvgw-apply",
        "disk: no fix was run for this one. Run: sudo tvgw doctor",
    ]


def test_heal_is_roots(monkeypatch, capsys):
    monkeypatch.setattr(heal.os, "geteuid", lambda: 1000)
    assert cli.main(["heal"]) == 2 and "run it with sudo" in capsys.readouterr().out


@pytest.mark.parametrize("requested", [True, False])
def test_the_live_run_uses_this_tvgw_its_time_limit_and_the_units_word(tmp_path, monkeypatch, lg, requested):
    ran = []
    monkeypatch.setattr(verify, "run_for", lambda cmd, limit: ran.append((cmd[1:], limit)) or (None, ""))
    monkeypatch.setattr(heal, "heal", lambda s, env, requested: ran.append((requested, env.run(ADGUARD, 9))))
    monkeypatch.setenv(heal.BY_REQUEST, "1") if requested else monkeypatch.delenv(heal.BY_REQUEST, False)
    assert heal.main(VERIFY_S, lg, "/etc/x.conf") == 0
    assert ran == [(["-m", "tvgw", "--conf", "/etc/x.conf", "adguard", "apply"], 9), (requested, 124)]


def test_the_module_imports_no_shell():
    """Every command is a tuple of words: nothing a file holds reaches a shell."""
    tree = ast.parse((ROOT / "src/tvgw/heal.py").read_text())
    assert not {n.names[0].name for n in ast.walk(tree) if isinstance(n, ast.Import)} & {
        "subprocess",
        "shlex",
    }
