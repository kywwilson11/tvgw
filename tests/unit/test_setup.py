"""`tvgw setup` and the settings-file writer behind it. The flow runs against a fake system (`Env`):
discovery, the TV-side check, the installer, pairing and verify are scripted callables, so every path,
the dry run and the unattended run are exercised with no network, no root and no Pi."""

import contextlib
import dataclasses
import io
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import ROOT, counting_lgtv, fake_lgtv

from tvgw import aghinstall, cli, config, setup
from tvgw.discover import Candidate
from tvgw.lgwebos import TvReading
from tvgw.verify import Check, Result

EXAMPLE = (ROOT / "deploy" / "tvgw.conf.example").read_text(encoding="utf-8")
MAC = "02:00:00:00:00:01"  # locally administered: never a real device
OTHER_MAC = "02:00:00:00:00:02"
ROUTER = "192.0.2.1"


# ---- the writer ----------------------------------------------------------------------------------------
def test_writer_round_trips_the_shipped_template_line_for_line():
    """Every line but the changed ones is byte for byte what it was, comments included."""
    new = config.update_conf(EXAMPLE, {"TV_MAC": MAC, "TV_IP": "10.10.10.12", "WAN_GW": ROUTER})
    old_lines, new_lines = EXAMPLE.splitlines(), new.splitlines()
    assert len(old_lines) == len(new_lines)
    changed = [(a, b) for a, b in zip(old_lines, new_lines, strict=True) if a != b]
    assert [b.split("=")[0] for _, b in changed] == ["TV_MAC", "TV_IP", "WAN_GW"]
    for a, b in changed:
        if "#" in a:  # the comment survives, starting in the same column
            assert b.index("#") == a.index("#") and b[b.index("#") :] == a[a.index("#") :]
    c = config.parse_conf(new)
    assert c["TV_MAC"] == MAC and c["TV_IP"] == "10.10.10.12" and c["WAN_GW"] == ROUTER
    assert config.update_conf(new, {"TV_MAC": MAC}) == new  # a value already there changes nothing


def test_writer_keeps_unknown_keys_junk_and_quoting():
    text = (
        "# my notes\nFUTURE_KEY=keep me   # not ours\n".replace("keep me", '"keep me"')
        + "garbage line\n"
        + "ANALYST_WEEKLY_SCHEDULE='Mon 04:10'\n"
        + "UPLINK=direct\n"
    )
    new = config.update_conf(
        text, {"ANALYST_WEEKLY_SCHEDULE": "Tue 05:00", "ANALYST_SCHEDULE": "*-*-* 06,18:00:00"}
    )
    assert '# my notes\nFUTURE_KEY="keep me"   # not ours\ngarbage line\n' in new
    assert "ANALYST_WEEKLY_SCHEDULE='Tue 05:00'\n" in new  # the line's own quotes kept
    assert new.endswith(
        f'\n{config.ADDED_HEADER}\nANALYST_SCHEDULE="*-*-* 06,18:00:00"\n'
    )  # a space forces quotes
    again = config.update_conf(new, {"WAN_GW": ROUTER})
    assert again.count(config.ADDED_HEADER) == 1 and again.endswith(f"WAN_GW={ROUTER}\n")


def test_writer_sets_every_copy_of_a_repeated_key():
    new = config.update_conf("UPLINK=direct\nUPLINK=direct\n", {"UPLINK": "vpn"})
    assert new == "UPLINK=vpn\nUPLINK=vpn\n"


def test_writer_shortens_and_lengthens_values_around_a_comment():
    text = "TV_NAME=tv                 # DHCP hostname\n"
    longer = config.update_conf(text, {"TV_NAME": "a" * 40})
    assert longer == "TV_NAME=" + "a" * 40 + " # DHCP hostname\n"  # at least one space before the comment
    back = config.update_conf(longer, {"TV_NAME": "tv"})
    assert back.index("#") == len("TV_NAME=") + 40 + 1


@pytest.mark.parametrize(
    "key,value",
    [
        ("WAN_IF", "wlan0;reboot"),
        ("WAN_IF", "$(id)"),
        ("WAN_IF", "`id`"),
        ("LOCAL_RULES", "~/x"),
        ("TV_NAME", "tv\nUPLINK=vpn"),
        ("PROFILE", "a#b"),
        ("PROFILE", 'a"b'),
        ("TV_MAC", "aa:bb:cc"),
        ("TV_NAME", "my tv"),
        ("WAN_GW", "router"),
        ("URL_FILTER_RESOLVER", "2001:db8::1"),
        ("DOH_LIST_URL", "http://example.com/doh.txt"),
        ("NOT_A_KEY", "x"),
        ("BLOCK_QUIC", "Yes"),  # load() refuses it
        ("TV_IP", "10.10.10"),
        ("DB_DAYS", "0"),
        ("ANALYST_EFFORT", "extreme"),
    ],
)
def test_writer_refuses_what_the_shell_or_settings_would_refuse(key, value):
    with pytest.raises(ValueError):
        config.update_conf(EXAMPLE, {key: value})


def test_writer_refuses_a_file_that_would_not_load_even_for_an_unrelated_key():
    """A broken line elsewhere (an unquoted space) makes the whole file unloadable: refused, not
    written around."""
    with pytest.raises(ValueError, match="must be quoted"):
        config.update_conf("ANALYST_WEEKLY_SCHEDULE=Mon 04:10\n", {"UPLINK": "vpn"})


@pytest.mark.parametrize(
    "text",
    [
        'DOH_LIST_URL="https://a.example/b\nc"\n',  # a quoted value over two lines
        'DOH_LIST_URL="https://a.example/b" c\n',  # a quoted value with something after it
    ],
)
def test_writer_refuses_to_rewrite_a_line_it_cannot_read(text):
    """Replacing such a line could leave the rest of the value behind as shell syntax."""
    with pytest.raises(ValueError, match="not a plain KEY=VALUE line; edit it by hand"):
        config.update_conf(text, {"DOH_LIST_URL": "https://x.example/y"})


@pytest.mark.parametrize(
    ("changes", "why"),
    [
        ({"TV_IP": "10.20.30.17"}, "TV_IP=10.20.30.17 in tvgw.conf: must be a host address in TV_NET"),
        ({"WAN_IF": "eth0"}, "the TV and the uplink need different interfaces"),
        ({"GW_IP": "10.10.10.15"}, "inside the DHCP pool"),
        ({"TV_NET": "10.20.30.0/24"}, "GW_IP=10.10.10.1 in tvgw.conf: must be a host address in TV_NET"),
    ],
)
def test_writer_refuses_a_tv_side_install_sh_and_tvgw_apply_would_refuse(changes, why):
    """(integration) config.tv_side() is the shell's tvgw-net rules: a file that broke them would make
    tvgw-apply refuse at the next boot and leave the TV dark, so the writer never produces one."""
    with pytest.raises(ValueError, match=why):
        config.update_conf(EXAMPLE, changes)
    moved = {"TV_NET": "10.20.30.0/24", "GW_IP": "10.20.30.1", "TV_IP": "10.20.30.17"}
    with pytest.raises(
        ValueError, match=r"TV_PROBE_IP=10\.10\.10\.30 in tvgw\.conf: must be a host address in TV_NET"
    ):
        config.update_conf(EXAMPLE, moved)  # the test client is on, and has no address there
    moved["TV_PROBE_IP"] = "10.20.30.30"
    assert "TV_NET=10.20.30.0/24" in config.update_conf(EXAMPLE, moved)  # all four together: fine


@pytest.mark.skipif(not Path(config.BASH).exists(), reason="no bash to syntax-check with")
def test_writer_refuses_a_result_bash_cannot_source():
    with pytest.raises(ValueError, match="bash -n"):
        config.update_conf("if then\nUPLINK=direct\n", {"UPLINK": "vpn"})
    assert config.update_conf("UPLINK=direct\n", {"UPLINK": "vpn"}) == "UPLINK=vpn\n"


def test_save_conf_writes_atomically_keeps_mode_and_reports_the_diff(tmp_path):
    p = tmp_path / "tvgw.conf"
    p.write_text(EXAMPLE, encoding="utf-8")
    p.chmod(0o640)
    assert config.save_conf(p, {"WAN_GW": ROUTER}, dry_run=True)
    assert p.read_text(encoding="utf-8") == EXAMPLE  # the dry run wrote nothing
    diff = config.save_conf(p, {"WAN_GW": ROUTER})
    assert f"+WAN_GW={ROUTER}" in diff and "-WAN_GW=192.168.1.1" in diff
    assert stat.S_IMODE(p.stat().st_mode) == 0o640
    assert config.load(p) is not None and config.parse_conf(p.read_text(encoding="utf-8"))["WAN_GW"] == ROUTER
    assert config.save_conf(p, {"WAN_GW": ROUTER}) == []  # idempotent
    assert not [f for f in os.listdir(tmp_path) if f.startswith(".tvgw.conf.")]  # no temp file left


def test_save_conf_creates_a_missing_file_from_the_template(tmp_path):
    p = tmp_path / "etc" / "tvgw.conf"
    diff = config.save_conf(p, {}, template=EXAMPLE)
    assert diff and p.read_text(encoding="utf-8") == EXAMPLE
    q = tmp_path / "other.conf"
    config.save_conf(q, {"WAN_GW": ROUTER})
    assert q.read_text(encoding="utf-8") == f"{config.ADDED_HEADER}\nWAN_GW={ROUTER}\n"
    assert stat.S_IMODE(q.stat().st_mode) == 0o640


def test_writable_keys_follow_conf_keys(monkeypatch):
    monkeypatch.setitem(config.CONF_KEYS, "TV_NET", "tv_if")  # a key another change might add
    assert "TV_NET" in config.writable_keys()
    config.check_value("TV_NET", "10.10.10.0/24")


# ---- answers --------------------------------------------------------------------------------------------
def test_answers_file_is_the_conf_format():
    a = setup.parse_answers(
        f"# unattended\nSETUP_TV={MAC.upper()}\nSETUP_PAIR=no\nSETUP_APPLY=yes\nSETUP_SSDP=no\n"
        f"SETUP_WAIT=30\nWAN_GW={ROUTER}\nUPLINK=vpn\n"
    )
    assert (a.tv, a.pair, a.apply, a.ssdp, a.wait) == (MAC, "no", "yes", False, 30.0)
    assert a.conf == {"WAN_GW": ROUTER, "UPLINK": "vpn"}
    assert setup.parse_answers("").tv == "auto"


@pytest.mark.parametrize(
    "text",
    [
        "SETUP_TVV=auto\n",
        "SETUP_TV=the-big-one\n",
        "SETUP_PAIR=maybe\n",
        "SETUP_APPLY=always\n",
        "SETUP_SSDP=on\n",
        "SETUP_WAIT=-1\n",
        "SETUP_WAIT=99999\n",
        "WANIF=eth1\n",
        "WAN_GW=$(reboot)\n",
        "SETUP_TV=02:00:00:00:00:01\nTV_MAC=02:00:00:00:00:02\n",  # two different devices
    ],
)
def test_answers_file_refuses_typos_before_anything_runs(text):
    with pytest.raises(ValueError):
        setup.parse_answers(text)


def test_answers_tv_mac_names_the_tv_and_the_placeholder_names_none():
    a = setup.parse_answers(f"TV_MAC={OTHER_MAC.upper()}\n")
    assert a.tv == OTHER_MAC and a.conf["TV_MAC"] == OTHER_MAC  # it must match a device found
    a = setup.parse_answers(EXAMPLE)  # a copy of the template names no TV
    assert a.tv == "auto" and "TV_MAC" not in a.conf
    a = setup.parse_answers(f"SETUP_TV=configured\nTV_MAC={MAC}\n")
    assert a.tv == "configured" and a.conf["TV_MAC"] == MAC


# ---- the fake system ----------------------------------------------------------------------------------------
def lg_tv(mac=MAC, ip="10.10.10.12", hostname="LGwebOSTV"):
    return Candidate(
        ip=ip,
        mac=mac,
        hostname=hostname,
        vendor="LG",
        platform="webOS",
        profile="lg-webos",
        evidence=["DHCP lease"],
    )


class Fake:
    """A scripted gateway. `found` is a list of discovery results returned in turn (the last repeats)."""

    def __init__(
        self, tmp_path, found=None, side_up=True, root=True, can_pair=True, installed=False, dhcp=False
    ):
        self.tmp = tmp_path
        self.dhcp = dhcp  # (uplink) the router lends the uplink its address
        self.dhcp_asked: list[str] = []
        self.found = found if found is not None else [[lg_tv()]]
        self.side_up = side_up
        self.root = root
        self.can_pair_now = can_pair
        self.is_installed = installed
        self.held = True  # (one line) what the records of the last install and of its checks say
        self.calls: list[tuple] = []
        self.installer_rc = 0
        self.bringup_rc = 0  # (setup) what the bring-up pass exits
        self.passes: list[str] = []  # (setup) TVGW_SETUP_PASS of each installer run, in order
        self.results: list[Result] = []  # (setup) verify's verdicts in turn before `result`, which repeats
        self.reading = TvReading(True, {"option.livePlus": "off"})
        self.result = Result(checks=[Check("ruleset", True), Check("resolver", True)])
        self.lock_held = False
        self.now = 0.0
        self.key = tmp_path / "state" / "lgtv-keys.sqlite"
        self.installs = 0
        self.web_rc = 0  # (web) what `tvgw web on` exits
        self.pair_ready_after = 1  # installer runs after which the LAN-API library is there
        # (adguard) what the take-over check finds in AdGuard Home here; the settings it was asked with
        self.takeover = None
        self.takeover_asked: list[config.Settings] = []

    def env(self) -> setup.Env:
        def discover(iface, gw, ssdp):
            self.calls.append(("discover", iface, gw, ssdp))
            return self.found.pop(0) if len(self.found) > 1 else list(self.found[0])

        def run_installer(path, fd, setup_pass):
            assert self.lock_held, "the installer runs under the install lock"
            self.calls.append(("installer", path, fd))
            self.passes.append(setup_pass)
            if setup_pass == setup.BRINGUP:  # the TV side only: no package, no units, nothing forwarded
                self.side_up = self.bringup_rc == 0
                return self.bringup_rc
            self.side_up = True
            self.is_installed = self.is_installed or self.installer_rc in (0, setup.APPLY_VERIFY_FAILED)
            self.held = self.installer_rc == 0
            self.installs += 1
            self.can_pair_now = self.can_pair_now or self.installs >= self.pair_ready_after
            return self.installer_rc

        def verify(st):
            self.calls.append(("verify", st.tv_ip))
            return self.results.pop(0) if self.results else self.result

        def pair(ip, key):
            self.calls.append(("pair", ip, key))
            Path(key).parent.mkdir(parents=True, exist_ok=True)
            Path(key).write_text("key", encoding="utf-8")
            return self.reading

        @contextlib.contextmanager
        def lock():
            self.calls.append(("lock",))
            self.lock_held = True
            try:
                yield 42
            finally:
                self.lock_held = False

        def sleep(sec):
            self.calls.append(("sleep", sec))
            self.now += sec

        return setup.Env(
            discover=discover,
            tv_side_up=lambda iface, gw: self.side_up,
            run_installer=run_installer,
            can_pair=lambda key: self.can_pair_now,
            pair=pair,
            secure_key=lambda key: self.calls.append(("secure", key)),
            key_exists=lambda key: Path(key).exists(),
            verify=verify,
            wan_route=lambda: ("wlan0", ROUTER),
            installed=lambda: self.is_installed,
            apply_held=lambda: self.held,
            lock=lock,
            is_root=lambda: self.root,
            sleep=sleep,
            clock=lambda: self.now,
            dhcp_uplink=lambda iface: self.dhcp_asked.append(iface) or self.dhcp,  # (uplink)
            adguard_takeover=self._takeover,  # (adguard)
            web_on=self._web_on,  # (web)
        )

    def _web_on(self, st: config.Settings, conf: str) -> int:
        assert not self.lock_held, "tvgw web on takes the install lock itself"
        self.calls.append(("web_on", st.tv_ip, conf))
        return self.web_rc

    def _takeover(self, st: config.Settings):
        self.takeover_asked.append(st)
        return None if st.adguard_take_over == "yes" else self.takeover

    def names(self) -> list[str]:
        return [c[0] for c in self.calls]


def make(tmp_path, fake, answers="", replies=None, dry_run=False, unattended=None, conf_text=None):
    conf = tmp_path / "tvgw.conf"
    if conf_text is not None:
        conf.write_text(conf_text, encoding="utf-8")
    installer = tmp_path / "install.sh"
    installer.write_text("#!/bin/bash\n", encoding="utf-8")
    s = config.Settings(state_dir=str(tmp_path / "state"))
    out = io.StringIO()
    script = list(replies or [])

    def ask(prompt):
        out.write(prompt + "\n")
        if not script:
            raise EOFError
        return script.pop(0)

    if unattended is None:
        unattended = replies is None
    ui = setup.Prompter(out, ask=None if unattended else ask, unattended=unattended)
    st = setup.Setup(
        s,
        str(conf),
        fake.env(),
        ui,
        answers=setup.parse_answers(answers),
        dry_run=dry_run,
        installer=str(installer),
        template=EXAMPLE,
    )
    return st, out, conf


S = setup.Step


# ---- the flow -----------------------------------------------------------------------------------------------
def test_first_install_guided_path_runs_every_step_in_order(tmp_path):
    fake = Fake(tmp_path)
    (tmp_path / "state").mkdir()
    st, out, conf = make(tmp_path, fake, replies=[""] * 9)
    assert st.run() == 0, out.getvalue()
    assert st.trail == [
        S.PREFLIGHT,
        S.DISCOVER,
        S.PICK,
        S.SETTINGS,
        S.PAIR,
        S.WRITE,
        S.APPLY,
        S.PAIR_LATE,
        S.VERIFY,
        S.DONE,
    ]
    c = config.parse_conf(conf.read_text(encoding="utf-8"))
    assert (c["TV_MAC"], c["TV_IP"], c["TV_NAME"], c["PROFILE"], c["WAN_IF"], c["WAN_GW"]) == (
        MAC,
        "10.10.10.12",
        "lgwebostv",
        "lg-webos",
        "wlan0",
        ROUTER,
    )
    assert "# wired MAC of the TV" in conf.read_text(encoding="utf-8")  # the template's comments came along
    assert fake.names() == ["discover", "pair", "secure", "lock", "installer", "verify", "web_on"]
    assert fake.calls[0][3] is True  # root and not a dry run: SSDP allowed
    text = out.getvalue()
    assert "not one of the TV's user agreements" in text and "leave" in text
    assert "Live Plus (LG's viewing-data collection) is off" in text
    assert "Result: the gateway holds. All 2 checks passed" in text
    assert setup.PAGE_LATER not in text  # the page is on
    assert "\x1b[" not in text  # no colour codes: a bare SSH terminal reads it as it is


def test_unattended_answers_run_asks_nothing_and_logs_each_decision(tmp_path):
    fake = Fake(tmp_path, found=[[lg_tv(), lg_tv(OTHER_MAC, "10.10.10.13")]])
    (tmp_path / "state").mkdir()
    st, out, conf = make(tmp_path, fake, answers=f"SETUP_TV={OTHER_MAC}\nSETUP_PAIR=no\nUPLINK=vpn\n")
    assert st.run() == 0, out.getvalue()
    c = config.parse_conf(conf.read_text(encoding="utf-8"))
    assert (c["TV_MAC"], c["TV_IP"], c["UPLINK"]) == (OTHER_MAC, "10.10.10.13", "vpn")
    assert "pair" not in fake.names() and "installer" in fake.names()
    assert "Write these changes" in out.getvalue() and "[Y/n]: yes" in out.getvalue()


def test_dry_run_prints_the_plan_and_changes_nothing(tmp_path):
    fake = Fake(tmp_path)
    st, out, conf = make(tmp_path, fake, answers="SETUP_PAIR=yes\n", dry_run=True, conf_text=EXAMPLE)
    assert st.run() == 0, out.getvalue()
    assert conf.read_text(encoding="utf-8") == EXAMPLE
    assert fake.names() == ["discover"]  # no pairing, no lock, no installer, no verify
    assert fake.calls[0][3] is False  # no SSDP: its firewall exemption is a change
    text = out.getvalue()
    assert f"+TV_MAC={MAC}" in text and "(dry run) would run" in text and "would pair with the TV" in text
    assert "Nothing was written" in text


def test_dry_run_works_without_root_and_a_real_run_refuses(tmp_path):
    fake = Fake(tmp_path, root=False)
    st, out, _ = make(tmp_path, fake, dry_run=True)
    assert st.run() == 0 and "not running as root" in out.getvalue()
    st, out, conf = make(tmp_path, Fake(tmp_path, root=False))
    assert st.run() == 1
    assert "needs root: run `sudo tvgw setup`" in out.getvalue() and not conf.exists()


def test_rerun_with_nothing_new_writes_nothing_and_installs_nothing(tmp_path):
    fake = Fake(tmp_path, installed=True)
    (tmp_path / "state").mkdir()
    first, out, conf = make(tmp_path, fake, answers="SETUP_PAIR=yes\n")
    assert first.run() == 0, out.getvalue()
    written = conf.read_bytes()
    fake.calls.clear()
    again, out, _ = make(tmp_path, fake)
    assert again.run() == 0, out.getvalue()
    assert conf.read_bytes() == written
    assert again.plan.changes == {} and "installer" not in fake.names()
    assert "already holds these settings" in out.getvalue()
    assert "already paired" in out.getvalue() and ("pair" in fake.names())  # a read-only check, no prompt
    assert "accept the connection prompt" not in out.getvalue()


@pytest.mark.parametrize(
    ("before", "rc"),
    [
        pytest.param(False, 1, id="a first install that stopped half way"),
        pytest.param(True, 1, id="a later one that stopped half way"),
        pytest.param(False, setup.APPLY_VERIFY_FAILED, id="one that ran to its end with a check failing"),
    ],
)
def test_enter_applies_again_what_the_last_apply_did_not_finish(tmp_path, before, rc):
    """The second run finds nothing to write. It then said the gateway already ran with these settings and
    offered No, where the install page sends a reader whose setup said `Result: NOT done`."""
    fake = Fake(tmp_path, installed=before)
    (tmp_path / "state").mkdir()
    fake.installer_rc = rc
    fake.result = Result(checks=[Check("ruleset", False)])
    st, out, _ = make(tmp_path, fake, replies=[""] * 20)
    assert st.run() == 1 and "Result: NOT done" in out.getvalue()
    fake.installer_rc, fake.result, fake.passes = 0, Result(checks=[Check("ruleset", True)]), []
    st, out, _ = make(tmp_path, fake, replies=[""] * 20)
    assert st.run() == 0, out.getvalue()
    assert st.plan.changes == {} and fake.passes == [setup.APPLY_PASS]
    assert setup.APPLY_AGAIN in out.getvalue() and "already runs with these settings" not in out.getvalue()
    # and once it holds, Enter leaves it alone again
    st, out, _ = make(tmp_path, fake, replies=[""] * 20)
    assert st.run() == 0 and fake.passes == [setup.APPLY_PASS]
    assert "the gateway already runs with these settings" in out.getvalue()
    assert setup.APPLY_AGAIN not in out.getvalue()


def test_the_answers_still_decide_whether_an_unfinished_apply_runs_again(tmp_path):
    conf_text = config.update_conf(EXAMPLE, {"TV_MAC": MAC, "TV_IP": "10.10.10.12", "WAN_GW": ROUTER})
    fake = Fake(tmp_path, installed=True)
    fake.held = False
    st, out, _ = make(tmp_path, fake, answers="SETUP_PAIR=no\nSETUP_APPLY=no\n", conf_text=conf_text)
    assert st.run() == 0 and fake.passes == [] and setup.APPLY_AGAIN not in out.getvalue()


@pytest.mark.parametrize(
    ("status", "spool", "held"),
    [
        ("ok 2000 51", "1900\tdeploy\ttvgw_9\taa\tbb\n", True),
        ("ok 2000 51 held updates", "1900\tdeploy\ttvgw_9\taa\tbb\n", True),  # a warning is no failure
        ("fail 2000 wan_gateway", "1900\tdeploy\ttvgw_9\taa\tbb\n", False),
        (None, "1900\tdeploy\ttvgw_9\taa\tbb\n", False),  # no check since this computer started
        # the newest install put its scripts in place at 1900.7, and never wrote its last line
        ("ok 2000 51", "1000\tdeploy\ttvgw_9\taa\tbb\n1950\tapply\tnm-dispatcher\n", False),
        # its own 10-minute check goes on passing on a gateway that forgot its ledger, or never kept one
        ("ok 2000 51", "", True),
        ("ok 2000 51", None, True),
    ],
)
def test_the_last_apply_held_when_it_wrote_its_last_line_and_its_checks_passed(
    tmp_path, monkeypatch, status, spool, held
):
    for name, text in (("status.txt", status), ("changes.spool", spool)):
        if text is not None:
            (tmp_path / name).write_text(text, encoding="utf-8")
    scripts = tmp_path / "tvgw-apply"
    scripts.touch()
    os.utime(scripts, (1900.7, 1900.7))
    monkeypatch.setattr("tvgw.verify.STATUS", str(tmp_path / "status.txt"))
    monkeypatch.setattr(setup, "SCRIPTS_MARK", str(scripts))
    assert setup.apply_held(config.Settings(state_dir=str(tmp_path))) is held


def test_a_computer_counts_as_installed_only_once_an_install_has_passed_the_firewall():
    """What setup took for it was a script the bring-up pass leaves behind, as does an install that stops for
    want of a TV: a file named by `tvgw discover --write` alone had the template's router offered as its own."""
    lines = (ROOT / "deploy" / "install.sh").read_text(encoding="utf-8").splitlines()
    timer = Path(setup.INSTALLED_MARK).name
    unit = (ROOT / "deploy" / "systemd" / timer).read_text(encoding="utf-8")
    assert f"/etc/systemd/system/timers.target.wants/{timer}" == setup.INSTALLED_MARK
    assert "\nWantedBy=timers.target\n" in unit
    (enabled,) = [i for i, x in enumerate(lines) if x.startswith("systemctl enable") and timer in x]
    stops = [i for i, x in enumerate(lines) if x.strip() in ("exit 75", "systemctl restart tvgw.service")]
    assert len(stops) == 2 and max(stops) < enabled
    # and the two ends of an install that apply_held() compares: its scripts, then the deploy line
    (scripts,) = [i for i, x in enumerate(lines) if x.startswith("install -m 755 nftables/tvgw-apply ")]
    (ended,) = [i for i, x in enumerate(lines) if x.startswith("tvgw changes --note-deploy ")]
    assert setup.SCRIPTS_MARK == "/usr/local/sbin/tvgw-apply" and scripts < enabled < ended


def test_a_file_that_only_names_a_tv_takes_its_router_from_the_route(tmp_path):
    """`tvgw discover --write` on a computer whose install stopped for want of a TV writes the TV and no more."""
    conf_text = config.update_conf(EXAMPLE, {"TV_MAC": MAC, "TV_IP": "10.10.10.12"})
    (tmp_path / "state").mkdir()
    st, out, conf = make(tmp_path, Fake(tmp_path, dhcp=True), replies=[""] * 20, conf_text=conf_text)
    st.env.wan_route = lambda: ("enp1s0", ROUTER)
    assert st.run() == 0, out.getvalue()
    wrote = config.parse_conf(conf.read_text(encoding="utf-8"))
    assert (wrote["WAN_IF"], wrote["WAN_GW"], wrote["WAN_GW_MODE"]) == ("enp1s0", ROUTER, "auto")


def test_the_same_tv_keeps_its_pinned_address_and_name(tmp_path):
    conf_text = config.update_conf(
        EXAMPLE, {"TV_MAC": MAC, "TV_IP": "10.10.10.17", "TV_NAME": "lounge", "WAN_GW": ROUTER}
    )
    fake = Fake(tmp_path, found=[[lg_tv(ip="10.10.10.12")]], installed=True)
    st, out, conf = make(tmp_path, fake, answers="SETUP_PAIR=no\n", conf_text=conf_text)
    assert st.run() == 0, out.getvalue()
    assert st.plan.changes == {}
    assert conf.read_text(encoding="utf-8") == conf_text


def test_a_tv_side_that_is_down_is_brought_up_by_the_installer_first(tmp_path):
    fake = Fake(tmp_path, found=[[], [lg_tv()]], side_up=False, can_pair=False)
    fake.pair_ready_after = 1  # the bring-up pass stops before the package step: only the apply counts
    st, out, _ = make(tmp_path, fake, answers="SETUP_PAIR=yes\n")
    assert st.run() == 0, out.getvalue()
    assert st.trail[:5] == [S.PREFLIGHT, S.DISCOVER, S.BRING_UP, S.DISCOVER, S.PICK]
    # (setup) the bring-up pass, which forwards nothing, then the apply pass once the TV is known
    assert fake.passes == [setup.BRINGUP, setup.APPLY_PASS]
    assert "the TV side is up; looking for the TV again" in out.getvalue()
    assert "TV not identified" not in out.getvalue()
    # pairing could not run before the install (no library, no state dir), so it ran after it
    names = fake.names()
    assert names.index("pair") > len(names) - 1 - names[::-1].index("installer")
    assert "pairing follows the install" in out.getvalue()


def test_a_new_computer_brought_up_takes_its_router_from_the_route_never_the_templates_example(tmp_path):
    """tvgw's scripts, which the bring-up pass leaves behind, once made a computer count as installed: every example in the template was then taken for the owner's own. Enter at each question wrote a
    router no home has, and the mode that follows the router was left out."""
    (tmp_path / "state").mkdir()
    fake = Fake(tmp_path, found=[[], [lg_tv()]], side_up=False, dhcp=True)
    st, out, conf = make(tmp_path, fake, replies=[""] * 20)
    st.env.wan_route = lambda: ("enp1s0", ROUTER)
    assert st.run() == 0, out.getvalue()
    wrote = config.parse_conf(conf.read_text(encoding="utf-8"))
    assert (wrote["WAN_IF"], wrote["WAN_GW"], wrote["WAN_GW_MODE"]) == ("enp1s0", ROUTER, "auto")


def test_a_new_computer_brought_up_with_no_route_never_installs_the_templates_example(tmp_path):
    """Unattended, the same mistake installed the example router where a new computer must stop."""
    fake = Fake(tmp_path, found=[[], [lg_tv()]], side_up=False)
    st, out, conf = make(tmp_path, fake, answers="SETUP_PAIR=no\n")
    st.env.wan_route = lambda: ("", "")
    assert st.run() == 1 and "WAN_IF and WAN_GW: no default route" in out.getvalue() and not conf.exists()


def test_bring_up_in_a_dry_run_stops_without_running_anything(tmp_path):
    fake = Fake(tmp_path, found=[[]], side_up=False)
    st, out, conf = make(tmp_path, fake, dry_run=True)
    assert st.run() == 0
    text = out.getvalue()
    assert "would run" in text and "installer" not in fake.names() and not conf.exists()
    assert "the plan goes on without it" in text and "no TV identified yet; pairing skipped" in text
    assert f"+WAN_GW={ROUTER}" in text


def test_a_tv_side_still_down_after_bring_up_is_a_stop(tmp_path):
    fake = Fake(tmp_path, found=[[]], side_up=False)
    orig = fake.env

    def env():
        e = orig()
        e.tv_side_up = lambda iface, gw: False
        return e

    fake.env = env
    st, out, _ = make(tmp_path, fake)
    assert st.run() == 1 and "still does not carry" in out.getvalue()


def test_unattended_discovery_retries_until_the_wait_runs_out(tmp_path):
    fake = Fake(tmp_path, found=[[]])
    st, out, conf = make(tmp_path, fake, answers="SETUP_WAIT=30\n")
    assert st.run() == 1
    assert fake.names().count("sleep") == 3 and "no TV found and none configured" in out.getvalue()
    assert not conf.exists()


def test_nothing_found_falls_back_to_the_configured_tv(tmp_path):
    conf_text = config.update_conf(EXAMPLE, {"TV_MAC": MAC, "WAN_GW": ROUTER})
    fake = Fake(tmp_path, found=[[]], installed=True)
    st, out, _ = make(tmp_path, fake, answers="SETUP_WAIT=0\nSETUP_PAIR=no\n", conf_text=conf_text)
    assert st.run() == 0, out.getvalue()
    assert "keeping the TV the settings already name" in out.getvalue()


def test_interactive_nothing_found_asks_to_look_again(tmp_path):
    fake = Fake(tmp_path, found=[[], [lg_tv()]])
    (tmp_path / "state").mkdir()
    st, out, _ = make(tmp_path, fake, replies=["", "", "", "", "", "", "", "", ""])
    assert st.run() == 0, out.getvalue()
    assert st.trail[:3] == [S.PREFLIGHT, S.DISCOVER, S.DISCOVER]


def test_configured_mode_skips_discovery(tmp_path):
    fake = Fake(tmp_path)
    st, out, conf = make(
        tmp_path, fake, answers=f"SETUP_TV=configured\nTV_MAC={MAC}\nTV_IP=10.10.10.12\nSETUP_PAIR=no\n"
    )
    assert st.run() == 0, out.getvalue()
    assert (
        "discover" not in fake.names()
        and config.parse_conf(conf.read_text(encoding="utf-8"))["TV_MAC"] == MAC
    )


def test_configured_mode_needs_a_configured_tv(tmp_path):
    st, out, _ = make(tmp_path, Fake(tmp_path), answers="SETUP_TV=configured\n")
    assert st.run() == 1 and "name a TV" in out.getvalue()


def test_several_candidates_unattended_need_setup_tv(tmp_path):
    phone = Candidate(ip="10.10.10.14", mac=OTHER_MAC, hostname="phone")
    two_tvs = [[lg_tv(), lg_tv(OTHER_MAC, "10.10.10.13")]]
    st, out, conf = make(tmp_path, Fake(tmp_path, found=two_tvs))
    assert st.run() == 1 and "SETUP_TV=" in out.getvalue() and not conf.exists()
    # one TV among other devices is not ambiguous
    (tmp_path / "state").mkdir()
    st, out, conf = make(tmp_path, Fake(tmp_path, found=[[phone, lg_tv()]]), answers="SETUP_PAIR=no\n")
    assert st.run() == 0 and config.parse_conf(conf.read_text(encoding="utf-8"))["TV_MAC"] == MAC


def test_setup_tv_that_is_not_found_retries_then_stops(tmp_path):
    st, out, _ = make(tmp_path, Fake(tmp_path), answers=f"SETUP_TV={OTHER_MAC}\nSETUP_WAIT=10\n")
    assert st.run() == 1 and f"SETUP_TV={OTHER_MAC} is not among the devices found" in out.getvalue()


def test_a_candidate_without_a_mac_is_not_written(tmp_path):
    nomac = lg_tv(mac="")
    st, out, conf = make(tmp_path, Fake(tmp_path, found=[[nomac]]), answers="SETUP_WAIT=0\n")
    assert st.run() == 1 and "no MAC address" in out.getvalue() and not conf.exists()


def test_the_owner_picks_from_a_numbered_list_and_a_bad_number_is_asked_again(tmp_path):
    fake = Fake(tmp_path, found=[[lg_tv(), lg_tv(OTHER_MAC, "10.10.10.13")]])
    (tmp_path / "state").mkdir()
    st, out, conf = make(tmp_path, fake, replies=["7", "2", "", "", "", "", "", "", ""])
    assert st.run() == 0, out.getvalue()
    assert "a number from 1 to 2" in out.getvalue()
    assert config.parse_conf(conf.read_text(encoding="utf-8"))["TV_MAC"] == OTHER_MAC


def test_a_bad_answer_to_a_settings_question_is_asked_again(tmp_path):
    fake = Fake(tmp_path)
    (tmp_path / "state").mkdir()
    # name, WAN_IF (the TV side is refused), WAN_GW (not an address), then defaults
    st, out, conf = make(
        tmp_path,
        fake,
        replies=["", "my tv", "lounge", "eth0", "eth1", "router", "198.51.100.1", "", "n", "", ""],
    )
    assert st.run() == 0, out.getvalue()
    text = out.getvalue()
    assert "TV_NAME='my tv'" in text and "is the TV side" in text and "not an IPv4 address" in text
    c = config.parse_conf(conf.read_text(encoding="utf-8"))
    assert (c["TV_NAME"], c["WAN_IF"], c["WAN_GW"]) == ("lounge", "eth1", "198.51.100.1")


def test_declining_the_write_writes_nothing(tmp_path):
    fake = Fake(tmp_path)
    (tmp_path / "state").mkdir()
    # pick, name, WAN_IF, WAN_GW, (resolver) the lookups, pair, then "n" to the write
    st, out, conf = make(tmp_path, fake, replies=["", "", "", "", "", "", "n"])
    assert st.run() == 1 and not conf.exists() and "installer" not in fake.names()
    assert "tvgw setup: nothing written" in out.getvalue() and "end of input" not in out.getvalue()


def test_a_refused_answer_stops_before_anything_is_written(tmp_path):
    fake = Fake(tmp_path)
    st, out, conf = make(tmp_path, fake, answers="SETUP_PAIR=no\nBLOCK_QUIC=Yes\n")
    assert st.run() == 1
    assert "refused, nothing written" in out.getvalue() and not conf.exists() and "lock" not in fake.names()


def test_pairing_is_skipped_for_a_tv_without_a_lan_api_reader(tmp_path):
    """A Roku is never paired with as an LG: unattended, its one signal gives it the general profile, which
    has no LAN-API reader (design decision 62)."""
    roku = Candidate(ip="10.10.10.12", mac=MAC, hostname="Roku-1", vendor="Roku", platform="Roku OS")
    fake = Fake(tmp_path, found=[[roku]])
    (tmp_path / "state").mkdir()
    st, out, conf = make(tmp_path, fake)
    assert st.run() == 0, out.getvalue()
    text = out.getvalue()
    assert "no LAN-API reader for this TV (profile generic-tv)" in text and "pair" not in fake.names()
    assert setup.MSG_GENERIC in text and "PROFILE stays" not in text
    assert config.parse_conf(conf.read_text(encoding="utf-8"))["PROFILE"] == "generic-tv"


# ---- (profile) the profile on evidence or the owner's word (design decision 62) ---------------------------
def cast(mac=MAC):
    return Candidate(
        ip="10.10.10.12", mac=mac, hostname="", vendor="Google", platform="Android TV / Cast",
        open_ports=[8008, 8009], evidence=["DHCP lease", "tcp 8008/8009 open (Android TV / Cast LAN API)"],
    )  # fmt: skip


def samsung_ports_only(mac=MAC):
    return Candidate(
        ip="10.10.10.12", mac=mac, vendor="Samsung", platform="Tizen", open_ports=[8001, 8002],
        evidence=["DHCP lease", "tcp 8001/8002 open (Tizen LAN API)"],
    )  # fmt: skip


def samsung_tv(mac=MAC):
    """(samsung) A Samsung whose own REST reply said Samsung SmartTV: discovery assigned its profile."""
    return Candidate(
        ip="10.10.10.12", mac=mac, vendor="Samsung", platform="Tizen", model="QN55Q60TAFXZA",
        open_ports=[8001, 8002], rest="tv", profile="samsung-tizen",
        evidence=["DHCP lease", "tcp 8001/8002 open (Tizen LAN API)", "REST: a Samsung SmartTV made in 2020"],
    )  # fmt: skip


@pytest.mark.parametrize("answers", ["", "SETUP_PAIR=yes\n", "SETUP_PAIR=no\n"], ids=["auto", "yes", "no"])
def test_a_samsung_that_answers_as_one_gets_its_profile_and_is_never_paired(tmp_path, answers):
    """(samsung) Unattended, no question: the reply is the evidence. Whatever SETUP_PAIR says, nothing pairs,
    and setup says what the hourly reading reads."""
    fake = Fake(tmp_path, found=[[samsung_tv()]])
    (tmp_path / "state").mkdir()
    st, out, conf = make(tmp_path, fake, answers=answers)
    assert st.run() == 0, out.getvalue()
    text = out.getvalue()
    assert written_profile(conf) == "samsung-tizen" and "This looks like" not in text
    assert setup.READ_WITHOUT_PAIRING_SAID in text and "pair" not in fake.names()
    assert config.parse_conf(conf.read_text(encoding="utf-8"))["TV_NAME"] == "tv"  # it announced no name


def lg_ports_only(mac=MAC):
    return Candidate(
        ip="10.10.10.12", mac=mac, vendor="LG", platform="webOS", open_ports=[3000, 3001],
        evidence=["DHCP lease", "tcp 3000/3001 open (webOS LAN API)"],
    )  # fmt: skip


def lg_name_only(mac=MAC):
    """The LG fixture with its LAN API closed: the announced name alone, which names no profile."""
    return dataclasses.replace(lg_tv(mac), profile=None)


def written_profile(conf) -> str:
    return config.parse_conf(conf.read_text(encoding="utf-8"))["PROFILE"]


@pytest.mark.parametrize("replies", [None, ["", "", "", "", "", "", ""]], ids=["unattended", "guided"])
def test_a_cast_only_device_gets_the_general_profile(tmp_path, replies):
    """Google has no profile here: no brand question, the general profile and its plain words."""
    fake = Fake(tmp_path, found=[[cast()]])
    (tmp_path / "state").mkdir()
    st, out, conf = make(tmp_path, fake, replies=replies)
    assert st.run() == 0, out.getvalue()
    text = out.getvalue()
    assert written_profile(conf) == "generic-tv" and setup.MSG_GENERIC in text
    assert "This looks like" not in text and "PROFILE stays" not in text and "pair" not in fake.names()


@pytest.mark.parametrize(
    ("answer", "profile"), [("y", "samsung-tizen"), ("", "samsung-tizen"), ("n", "generic-tv")]
)
def test_a_ports_only_samsung_asks_the_owner_once(tmp_path, answer, profile):
    """One signal names Samsung, which has a profile: the owner's yes writes it, a no the general one."""
    fake = Fake(tmp_path, found=[[samsung_ports_only()]])
    (tmp_path / "state").mkdir()
    # pick, name, the brand question, WAN_IF, WAN_GW, (resolver) the lookups, write, apply
    st, out, conf = make(tmp_path, fake, replies=["", "", answer, "", "", "", "", ""])
    assert st.run() == 0, out.getvalue()
    text = out.getvalue()
    assert text.count("This looks like a Samsung TV. Is it? [Y/n]: ") == 1
    assert written_profile(conf) == profile and (setup.MSG_GENERIC in text) == (profile == "generic-tv")
    # (samsung) a Samsung is read without pairing; the general profile has no reader at all
    said = setup.READ_WITHOUT_PAIRING_SAID if profile == "samsung-tizen" else "no LAN-API reader for this TV"
    assert said in text and "pair" not in fake.names()


def test_unattended_auto_writes_the_general_profile_where_it_would_ask(tmp_path):
    fake = Fake(tmp_path, found=[[samsung_ports_only()]])
    (tmp_path / "state").mkdir()
    st, out, conf = make(tmp_path, fake, answers="SETUP_PROFILE=auto\n")
    assert st.run() == 0, out.getvalue()
    text = out.getvalue()
    assert written_profile(conf) == "generic-tv" and "Is it?" not in text
    assert (
        "this looks like a Samsung TV; unattended, SETUP_PROFILE=auto takes no profile on that alone" in text
    )
    assert "(SETUP_PROFILE=samsung-tizen names it)" in text and setup.MSG_GENERIC in text


@pytest.mark.parametrize(
    ("candidate", "replies", "expected"),
    [
        (lg_ports_only, None, "generic-tv"),  # unattended: nobody to answer
        (lg_ports_only, ["", "", "n", "", "", "", "", ""], "generic-tv"),
        (lg_name_only, None, "generic-tv"),  # the name alone
        (samsung_ports_only, None, "generic-tv"),
        (cast, None, "generic-tv"),
        (lg_ports_only, ["", "", "y", "", "", "", "", "", ""], "lg-webos"),  # the owner's word
        (lg_tv, None, "lg-webos"),  # LG's evidence: assigned by discovery
    ],
    ids=[
        "lg-ports-unattended",
        "lg-ports-no",
        "lg-name-only",
        "samsung",
        "cast",
        "lg-ports-yes",
        "lg-evidence",
    ],
)
def test_no_path_writes_lg_webos_without_lgs_evidence_or_a_yes(tmp_path, candidate, replies, expected):
    fake = Fake(tmp_path, found=[[candidate()]])
    fake.reading = TvReading(False, error="no answer")  # an LG pairing attempt answers nothing
    (tmp_path / "state").mkdir()
    st, out, conf = make(tmp_path, fake, replies=replies, answers="" if replies else "SETUP_PAIR=no\n")
    assert st.run() == 0, out.getvalue()
    assert written_profile(conf) == expected
    assert "PROFILE stays" not in out.getvalue()


def test_the_lg_owners_yes_offers_pairing(tmp_path):
    """The profile the settings will name decides the pairing, so an LG confirmed by its owner is paired."""
    fake = Fake(tmp_path, found=[[lg_ports_only()]])
    (tmp_path / "state").mkdir()
    # pick, name, the brand question, WAN_IF, WAN_GW, (resolver) the lookups, pair, write, apply
    st, out, conf = make(tmp_path, fake, replies=["", "", "y", "", "", "", "", "", ""])
    assert st.run() == 0, out.getvalue()
    assert "This looks like an LG TV. Is it? [Y/n]: " in out.getvalue() and "pair" in fake.names()
    assert written_profile(conf) == "lg-webos"


def test_the_same_tv_keeps_its_stored_profile_on_thin_evidence(tmp_path):
    """The reference's case: its settings file names the TV and PROFILE=lg-webos; a re-run that sees only
    the TV's name (its LAN API asleep) asks nothing about the brand and changes nothing."""
    conf_text = config.update_conf(
        EXAMPLE, {"TV_MAC": MAC, "TV_IP": "10.10.10.12", "PROFILE": "lg-webos", "WAN_GW": ROUTER}
    )
    fake = Fake(tmp_path, found=[[lg_name_only()]], installed=True)
    st, out, conf = make(tmp_path, fake, answers="SETUP_PAIR=no\n", conf_text=conf_text)
    assert st.run() == 0, out.getvalue()
    assert st.plan.changes == {} and conf.read_text(encoding="utf-8") == conf_text
    assert "This looks like" not in out.getvalue() and setup.MSG_GENERIC not in out.getvalue()


def test_the_same_tv_in_a_file_without_profile_keeps_lg_webos_by_its_absence(tmp_path):
    """A settings file that names the TV and no PROFILE means lg-webos, as every file without the key
    did before the template named the general profile. A re-run on thin evidence writes no PROFILE and
    asks nothing, so the file still means lg-webos (design decision 62)."""
    named = config.update_conf(EXAMPLE, {"TV_MAC": MAC, "TV_IP": "10.10.10.12", "WAN_GW": ROUTER})
    conf_text = "".join(line for line in named.splitlines(keepends=True) if not line.startswith("PROFILE="))
    fake = Fake(tmp_path, found=[[lg_name_only()]], installed=True)
    st, out, conf = make(tmp_path, fake, answers="SETUP_PAIR=no\n", conf_text=conf_text)
    assert st.run() == 0, out.getvalue()
    assert st.plan.changes == {} and conf.read_text(encoding="utf-8") == conf_text
    assert config.load(conf).profile == "lg-webos"
    assert "This looks like" not in out.getvalue() and setup.MSG_GENERIC not in out.getvalue()


def test_a_named_setup_profile_is_written_as_the_answers_profile(tmp_path):
    fake = Fake(tmp_path, found=[[samsung_ports_only()]])
    (tmp_path / "state").mkdir()
    st, out, conf = make(tmp_path, fake, answers="SETUP_PROFILE=samsung-tizen\n")
    assert st.run() == 0, out.getvalue()
    assert written_profile(conf) == "samsung-tizen" and "This looks like" not in out.getvalue()
    assert setup.parse_answers("SETUP_PROFILE=roku\nPROFILE=roku\n").conf["PROFILE"] == "roku"
    assert setup.parse_answers("SETUP_PROFILE=/etc/tvgw/my-tv.toml\n").profile == "/etc/tvgw/my-tv.toml"


@pytest.mark.parametrize(
    "text",
    [
        "SETUP_PROFILE=lg\n",  # not a bundled profile
        "SETUP_PROFILE=my-tv.toml\n",  # a path, but not an absolute one
        "SETUP_PROFILE=a;b\n",
        "SETUP_PROFILE=roku\nPROFILE=samsung-tizen\n",  # two different profiles
    ],
)
def test_a_setup_profile_typo_stops_before_anything_runs(text):
    with pytest.raises(ValueError, match="SETUP_PROFILE"):
        setup.parse_answers(text)


def test_a_copy_of_the_template_leaves_the_profile_to_the_evidence():
    """The general profile in a copy of the template names no brand, as its TV_MAC placeholder names no
    TV: under SETUP_PROFILE=auto it is dropped, so an LG with its evidence still gets lg-webos."""
    a = setup.parse_answers("PROFILE=generic-tv\nTV_MAC=00:00:00:00:00:00\n")
    assert a.profile == "auto" and "PROFILE" not in a.conf and "TV_MAC" not in a.conf
    assert setup.parse_answers("SETUP_PROFILE=generic-tv\n").conf["PROFILE"] == "generic-tv"  # meant
    assert setup.parse_answers("PROFILE=lg-webos\n").conf["PROFILE"] == "lg-webos"  # an owner's choice


def test_setup_pair_no_skips_pairing(tmp_path):
    fake = Fake(tmp_path)
    (tmp_path / "state").mkdir()
    st, out, _ = make(tmp_path, fake, answers="SETUP_PAIR=no\n")
    assert (
        st.run() == 0 and "pairing skipped (SETUP_PAIR=no)" in out.getvalue() and "pair" not in fake.names()
    )


def test_live_plus_on_is_said_plainly_and_never_with_an_agreement(tmp_path):
    fake = Fake(tmp_path)
    fake.reading = TvReading(True, {"option.livePlus": "on"})
    (tmp_path / "state").mkdir()
    st, out, _ = make(tmp_path, fake, answers="SETUP_PAIR=yes\n")
    assert st.run() == 0
    text = out.getvalue()
    assert "Live Plus (LG's viewing-data collection) is ON" in text and "Turn it off" in text
    assert "accept the" not in text.replace("accept the connection prompt", "").replace(
        "accept that one prompt", ""
    )


def test_an_unreachable_tv_does_not_stop_setup(tmp_path):
    fake = Fake(tmp_path)
    fake.reading = TvReading(False, error="TimeoutError")
    (tmp_path / "state").mkdir()
    st, out, _ = make(tmp_path, fake, answers="SETUP_PAIR=yes\n")
    assert st.run() == 0 and "did not answer over its LAN API (TimeoutError)" in out.getvalue()


def test_a_failed_check_is_a_plain_not_done_and_exit_1(tmp_path):
    fake = Fake(tmp_path)
    fake.result = Result(
        checks=[Check("ruleset", True), Check("resolver", False, "no answer from 10.10.10.1")]
    )
    (tmp_path / "state").mkdir()
    st, out, _ = make(tmp_path, fake)
    assert st.run() == 1
    assert (
        "FAIL resolver: no answer" in out.getvalue()
        and "Result: NOT done. 1 of 2 checks failed" in out.getvalue()
    )


def test_every_installer_run_of_setup_names_its_pass(tmp_path):
    """(setup) A run with the TV side already up runs the apply pass alone, never the installer's own full
    run, which with no TV known brings the TV port up with the firewall's re-apply already installed."""
    fake = Fake(tmp_path)
    (tmp_path / "state").mkdir()
    st, out, _ = make(tmp_path, fake, answers="SETUP_PAIR=no\n")
    assert st.run() == 0, out.getvalue()
    assert fake.passes == [setup.APPLY_PASS]


def test_a_bring_up_pass_that_fails_stops_setup_before_anything_is_written(tmp_path):
    fake = Fake(tmp_path, found=[[], [lg_tv()]], side_up=False)
    fake.bringup_rc = 1
    st, out, conf = make(tmp_path, fake, answers="SETUP_PAIR=no\n")
    assert st.run() == 1
    text = out.getvalue()
    assert "the installer could not bring the TV side up (exit 1); its output above says why" in text
    assert fake.passes == [setup.BRINGUP] and not conf.exists()
    assert S.PICK not in st.trail and "verify" not in fake.names()


def test_an_apply_pass_whose_verify_failed_is_waited_out_while_the_failure_settles(tmp_path):
    """(setup) 76: the install completed and its closing verify saw a FAIL, most often the lists still
    loading. Setup checks again every SETTLE_EVERY seconds while every FAIL is one verify.SETTLING names,
    and the run ends as the last verdict says."""
    fake = Fake(tmp_path)
    fake.installer_rc = setup.APPLY_VERIFY_FAILED
    loading = Result(checks=[Check("ruleset", True), Check("list_sentinels", False, "not loaded")])
    fake.results = [loading, loading]
    (tmp_path / "state").mkdir()
    st, out, _ = make(tmp_path, fake, answers="SETUP_PAIR=no\n")
    assert st.run() == 0, out.getvalue()
    text = out.getvalue()
    assert "a check still failed at its end" in text and "the installer stopped" not in text
    assert "some checks are still settling" in text and "Result: the gateway holds." in text
    assert "can still pass on their own" not in text
    assert fake.names().count("verify") == 3
    assert [c for c in fake.calls if c[0] == "sleep"] == [("sleep", setup.SETTLE_EVERY)] * 2


def test_a_failure_that_does_not_settle_is_reported_at_once(tmp_path):
    fake = Fake(tmp_path)
    fake.installer_rc = setup.APPLY_VERIFY_FAILED
    fake.result = Result(checks=[Check("ruleset", False, "table inet tvgw is not loaded")])
    (tmp_path / "state").mkdir()
    st, out, _ = make(tmp_path, fake, answers="SETUP_PAIR=no\n")
    assert st.run() == 1
    assert fake.names().count("verify") == 1 and "sleep" not in fake.names()  # not waited on
    assert "Result: NOT done. 1 of 1 checks failed." in out.getvalue()
    assert "the installer exited" not in out.getvalue()  # it ran to its end


def test_a_failure_that_settles_is_waited_on_for_settle_wait_and_no_longer(tmp_path):
    fake = Fake(tmp_path)
    fake.installer_rc = setup.APPLY_VERIFY_FAILED
    fake.result = Result(checks=[Check("list_sentinels", False, "not loaded")])
    (tmp_path / "state").mkdir()
    st, out, _ = make(tmp_path, fake, answers="SETUP_PAIR=no\n")
    assert st.run() == 1 and "Result: NOT done." in out.getvalue()
    sleeps = [c[1] for c in fake.calls if c[0] == "sleep"]
    assert sum(sleeps) <= setup.SETTLE_WAIT and len(sleeps) == int(setup.SETTLE_WAIT // setup.SETTLE_EVERY)
    assert fake.names().count("verify") == len(sleeps) + 1
    # what is left may still pass on its own, and how to look again
    assert "can still pass on their own" in out.getvalue() and "sudo tvgw verify" in out.getvalue()


def test_a_stopped_installer_is_not_waited_on(tmp_path):
    """An apply pass that stopped (not 0, not 76) installed only part of the gateway: one verify, no wait,
    and no word that the failures may pass on their own."""
    fake = Fake(tmp_path)
    fake.installer_rc = 77
    fake.result = Result(checks=[Check("list_sentinels", False, "not loaded")])
    (tmp_path / "state").mkdir()
    st, out, _ = make(tmp_path, fake, answers="SETUP_PAIR=no\n")
    assert st.run() == 1
    assert fake.names().count("verify") == 1 and "sleep" not in fake.names()
    text = out.getvalue()
    assert "the installer stopped (exit 77)" in text and "can still pass on their own" not in text


def test_no_install_this_run_is_verified_once(tmp_path):
    """SETUP_APPLY=no: nothing was installed, so there is nothing to settle."""
    fake = Fake(tmp_path, installed=True)
    fake.result = Result(checks=[Check("list_sentinels", False, "not loaded")])
    (tmp_path / "state").mkdir()
    st, out, _ = make(tmp_path, fake, answers="SETUP_PAIR=no\nSETUP_APPLY=no\n")
    assert st.run() == 1, out.getvalue()
    assert fake.passes == [] and fake.names().count("verify") == 1


def test_a_failed_installer_is_exit_1_even_when_verify_passes(tmp_path):
    fake = Fake(tmp_path)
    fake.installer_rc = 3
    (tmp_path / "state").mkdir()
    st, out, _ = make(tmp_path, fake)
    assert st.run() == 1 and "the installer stopped (exit 3)" in out.getvalue()
    assert "the installer exited 3" in out.getvalue()


def test_the_template_as_answers_file_writes_the_device_picked(tmp_path):
    """A copy of the shipped template names no TV: its placeholder MAC and example TV_IP must not
    replace the device discovery picked."""
    fake = Fake(tmp_path)
    st, out, conf = make(tmp_path, fake, answers=EXAMPLE + "\nSETUP_PAIR=no\n")
    assert st.run() == 0, out.getvalue()
    c = config.parse_conf(conf.read_text(encoding="utf-8"))
    assert (c["TV_MAC"], c["TV_IP"]) == (MAC, "10.10.10.12")
    assert "TV_IP=10.10.10.17 in the answers is not used" in out.getvalue()


def test_an_answers_mac_that_is_not_found_is_never_paired_with_another_devices_address(tmp_path):
    """TV_MAC=X with only device Y found: not a guess of Y, and never X beside Y's lease address."""
    fake = Fake(tmp_path)
    st, out, conf = make(tmp_path, fake, answers=f"TV_MAC={OTHER_MAC}\nSETUP_PAIR=no\nSETUP_WAIT=0\n")
    assert st.run() == 1 and not conf.exists() and "lock" not in fake.names()
    assert f"SETUP_TV={OTHER_MAC} is not among the devices found" in out.getvalue()


def test_an_answers_mac_that_differs_from_the_device_picked_is_refused(tmp_path):
    fake = Fake(tmp_path)
    answers = f"SETUP_TV=10.10.10.12\nTV_MAC={OTHER_MAC}\nSETUP_PAIR=no\n"
    st, out, conf = make(tmp_path, fake, answers=answers)
    assert st.run() == 1 and not conf.exists()
    assert f"the answers say TV_MAC={OTHER_MAC}, but the TV picked is {MAC}" in out.getvalue()


def test_an_answers_mac_and_address_for_the_tv_found_pin_that_address(tmp_path):
    fake = Fake(tmp_path)
    st, out, conf = make(tmp_path, fake, answers=f"TV_MAC={MAC}\nTV_IP=10.10.10.17\nSETUP_PAIR=no\n")
    assert st.run() == 0, out.getvalue()
    c = config.parse_conf(conf.read_text(encoding="utf-8"))
    assert (c["TV_MAC"], c["TV_IP"]) == (MAC, "10.10.10.17")


def test_an_answers_address_without_a_tv_does_not_move_the_configured_tv(tmp_path):
    conf_text = config.update_conf(EXAMPLE, {"TV_MAC": MAC, "TV_IP": "10.10.10.12", "WAN_GW": ROUTER})
    fake = Fake(tmp_path, installed=True)
    answers = "SETUP_TV=configured\nTV_IP=10.10.10.30\nSETUP_PAIR=no\n"
    st, out, conf = make(tmp_path, fake, answers=answers, conf_text=conf_text)
    assert st.run() == 0, out.getvalue()
    assert conf.read_text(encoding="utf-8") == conf_text and "they name no TV" in out.getvalue()


def test_setup_apply_no_never_runs_the_installer_to_bring_the_tv_side_up(tmp_path):
    fake = Fake(tmp_path, found=[[]], side_up=False)
    st, out, conf = make(tmp_path, fake, answers="SETUP_APPLY=no\nSETUP_PAIR=no\n")
    assert st.run() == 1 and "installer" not in fake.names() and "lock" not in fake.names()
    assert "the TV side is not up and SETUP_APPLY=no; nothing was installed" in out.getvalue()
    assert not conf.exists() and "the gateway holds" not in out.getvalue()
    # a TV the answers already name: the settings are written, still with no installer
    fake = Fake(tmp_path, found=[[]], side_up=False)
    answers = f"SETUP_APPLY=no\nSETUP_PAIR=no\nSETUP_TV=configured\nTV_MAC={MAC}\nTV_IP=10.10.10.12\n"
    st, out, conf = make(tmp_path, fake, answers=answers)
    assert st.run() == 0, out.getvalue()
    assert "installer" not in fake.names() and "apply them later" in out.getvalue()


def test_unattended_auto_pairs_only_with_a_key_and_yes_pairs(tmp_path):
    """Unattended, nobody may be at the TV: SETUP_PAIR=auto never puts a prompt on it; yes does."""
    fake = Fake(tmp_path)
    (tmp_path / "state").mkdir()
    st, out, _ = make(tmp_path, fake)
    assert st.run() == 0, out.getvalue()
    assert "pair" not in fake.names() and "SETUP_PAIR=yes pairs unattended" in out.getvalue()
    fake = Fake(tmp_path)
    st, out, _ = make(tmp_path, fake, answers="SETUP_PAIR=yes\n")
    assert st.run() == 0, out.getvalue()
    assert "pair" in fake.names() and "pairing (SETUP_PAIR=yes)" in out.getvalue()
    assert "Pair the TV's LAN API now?" not in out.getvalue()  # yes is not asked


def test_interactive_setup_tv_not_found_falls_back_to_the_list(tmp_path):
    fake = Fake(tmp_path)
    (tmp_path / "state").mkdir()
    st, out, conf = make(tmp_path, fake, answers=f"SETUP_TV={OTHER_MAC}\n", replies=[""] * 8)
    assert st.run() == 0, out.getvalue()
    assert f"SETUP_TV={OTHER_MAC} is not among them" in out.getvalue()
    assert config.parse_conf(conf.read_text(encoding="utf-8"))["TV_MAC"] == MAC


def test_pairing_that_still_cannot_run_after_the_install_says_so(tmp_path):
    fake = Fake(tmp_path, can_pair=False)
    fake.pair_ready_after = 99  # the library never arrives
    st, out, _ = make(tmp_path, fake, replies=[""] * 8)
    assert st.run() == 0, out.getvalue()
    assert "pairing still cannot run" in out.getvalue() and "pair" not in fake.names()


def test_a_rerun_keeps_the_profile_of_the_same_tv(tmp_path):
    """The owner's own profile (a TOML path) is not replaced by the bundled one discovery matched."""
    conf_text = config.update_conf(
        EXAMPLE, {"TV_MAC": MAC, "TV_IP": "10.10.10.12", "PROFILE": "/etc/tvgw/my-tv.toml", "WAN_GW": ROUTER}
    )
    fake = Fake(tmp_path, installed=True)
    st, out, _ = make(tmp_path, fake, answers="SETUP_PAIR=no\n", conf_text=conf_text)
    assert st.run() == 0, out.getvalue()
    assert "PROFILE" not in st.plan.changes and st.plan.changes == {}


def test_an_installed_gateway_keeps_its_uplink_when_the_default_route_moves(tmp_path):
    """On an installed gateway WAN_IF=wlan0 is the owner's even though the template says wlan0 too."""
    conf_text = config.update_conf(EXAMPLE, {"TV_MAC": MAC, "TV_IP": "10.10.10.12", "WAN_GW": ROUTER})
    fake = Fake(tmp_path, installed=True)
    st, out, conf = make(tmp_path, fake, answers="SETUP_PAIR=no\n", conf_text=conf_text)
    st.env.wan_route = lambda: ("eth1", "198.51.100.1")
    assert st.run() == 0, out.getvalue()
    assert st.plan.changes == {} and conf.read_text(encoding="utf-8") == conf_text


@pytest.mark.parametrize("named", [{}, {"TV_MAC": MAC}])  # a file that names a TV is no gateway yet
def test_a_new_uplink_interface_takes_its_router_from_the_route_too(tmp_path, named):
    """Not installed yet, the route says eth1: WAN_IF moves, and the old router must not stay beside it."""
    conf_text = config.update_conf(EXAMPLE, {"WAN_GW": ROUTER, **named})
    fake = Fake(tmp_path)
    st, out, _ = make(tmp_path, fake, answers="SETUP_PAIR=no\n", conf_text=conf_text)
    st.env.wan_route = lambda: ("eth1", "198.51.100.1")
    assert st.run() == 0, out.getvalue()
    assert (st.plan.changes["WAN_IF"], st.plan.changes["WAN_GW"]) == ("eth1", "198.51.100.1")


def test_a_new_uplink_typed_by_the_owner_flags_the_old_router(tmp_path):
    conf_text = config.update_conf(EXAMPLE, {"WAN_GW": ROUTER})
    fake = Fake(tmp_path)
    (tmp_path / "state").mkdir()
    st, out, _ = make(tmp_path, fake, replies=["", "", "eth1", "", "", "n", "", ""], conf_text=conf_text)
    assert st.run() == 0, out.getvalue()
    assert "WAN_GW in the file is the router of wlan0: check it" in out.getvalue()


def test_apply_no_writes_the_settings_and_leaves_the_install(tmp_path):
    fake = Fake(tmp_path)
    (tmp_path / "state").mkdir()
    st, out, conf = make(tmp_path, fake, answers="SETUP_APPLY=no\nSETUP_PAIR=no\n")
    assert st.run() == 0 and conf.exists() and "installer" not in fake.names()
    assert "apply them later" in out.getvalue()


def test_end_of_input_and_interrupt_stop_cleanly(tmp_path):
    st, out, conf = make(tmp_path, Fake(tmp_path), replies=[])
    assert st.run() == 1 and "end of input" in out.getvalue() and not conf.exists()

    def boom(iface, gw, ssdp):
        raise KeyboardInterrupt

    st, out, conf = make(tmp_path, Fake(tmp_path))
    st.env.discover = boom
    assert st.run() == 130 and "nothing was written" in out.getvalue()


def test_missing_installer_stops_before_the_write(tmp_path):
    fake = Fake(tmp_path)
    (tmp_path / "state").mkdir()
    st, out, conf = make(tmp_path, fake, answers="SETUP_PAIR=no\n")
    st.installer = None
    st.answers.installer = str(tmp_path / "nope.sh")
    assert st.run() == 1 and "install.sh not found" in out.getvalue() and not conf.exists()


REFUSED = (
    "/opt/tvgw/src can be changed by a user who is not root; tvgw setup runs its installer as root; run: sudo"
    " chown -R root:root /opt/tvgw/src && sudo chmod -R go-w /opt/tvgw/src"
)


def stats(**modes: tuple[int, int]):
    """os.stat for open_tree(): `modes` maps a path's last part to (uid, mode); every other path is root's
    and 0o755."""

    def stat_of(path):
        uid, mode = modes.get(os.path.basename(path) or "/", (0, 0o755))
        return os.stat_result((stat.S_IFDIR | mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))

    return stat_of


@pytest.mark.parametrize(
    ("modes", "refused"),
    [
        ({}, False),  # root's, written by root alone: as sync-install.sh leaves it
        ({"src": (1000, 0o755)}, True),  # the clone a login user made: the install guide's before 129
        ({"deploy": (0, 0o775)}, True),  # root's, but a group may write deploy/
        ({"install.sh": (0, 0o757)}, True),  # anyone may write the installer
        ({"install.sh": (1000, 0o644)}, True),
    ],
)
def test_setup_refuses_an_installer_in_the_source_tree_a_user_who_is_not_root_can_change(modes, refused):
    """(decision 129) Setup runs the installer as root: one that a user other than root could change hands
    root to that user, and to any service running as them."""
    found = setup.open_tree("/opt/tvgw/src/deploy/install.sh", stats(**modes))
    assert found == (REFUSED if refused else None)


def test_the_packaged_installer_and_one_given_elsewhere_are_not_asked_about():
    def never(path):
        raise AssertionError(path)

    assert setup.open_tree("/usr/lib/tvgw/deploy/install.sh", never) is None
    assert setup.open_tree("/home/someone/tvgw/deploy/install.sh", never) is None
    assert setup.open_tree("/opt/tvgw/srcx/deploy/install.sh", never) is None  # not inside the tree


def test_a_refused_installer_stops_setup_before_anything_is_written(tmp_path, monkeypatch):
    """The words as setup prints them, through the step that would run it; here the tree is tmp_path, made
    by this test's user, who is not root."""
    if os.getuid() == 0:
        pytest.skip("root's own files are root's")
    monkeypatch.setattr(setup, "SOURCE_TREE", str(tmp_path))
    fake = Fake(tmp_path)
    (tmp_path / "state").mkdir()
    st, out, conf = make(tmp_path, fake, answers="SETUP_PAIR=no\n")
    assert st.run() == 1 and not conf.exists()
    said = f"tvgw setup: {tmp_path} can be changed by a user who is not root; tvgw setup runs its installer as root"
    assert said in out.getvalue()


# ---- the live helpers ----------------------------------------------------------------------------------------
def test_default_route_skips_tunnels_and_the_tv_side():
    routes = (
        '[{"dst":"default","dev":"tun0","gateway":"198.51.100.9"},'
        '{"dst":"default","dev":"eth0","gateway":"10.10.10.1"},'
        f'{{"dst":"default","gateway":"{ROUTER}","dev":"wlan0","protocol":"dhcp"}}]'
    )
    assert setup.default_route(lambda cmd: routes) == ("wlan0", ROUTER)
    assert setup.default_route(lambda cmd: "") == ("", "")
    assert setup.default_route(lambda cmd: "not json") == ("", "")


def test_tv_side_is_up_reads_the_interface_addresses():
    up = '[{"ifname":"eth0","addr_info":[{"family":"inet","local":"10.10.10.1","prefixlen":24}]}]'
    assert setup.tv_side_is_up("eth0", "10.10.10.1", lambda cmd: up)
    assert not setup.tv_side_is_up("eth0", "10.10.10.1", lambda cmd: '[{"ifname":"eth0","addr_info":[]}]')
    assert not setup.tv_side_is_up("eth0", "10.10.10.1", lambda cmd: "")


@pytest.mark.parametrize("left", [None, 0o644])
def test_the_install_lock_is_roots_alone_to_open(tmp_path, left):
    """flock(2) asks no more than a read, so any program that could read the file could hold it, and with it
    every install and `tvgw web off`. An older tvgw left it 0644."""
    path = tmp_path / "install.lock"
    if left:
        path.touch(left)
    before = os.umask(0)
    try:
        with setup.install_lock(str(path)):
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
    finally:
        os.umask(before)


def test_install_lock_is_exclusive(tmp_path):
    path = str(tmp_path / "run" / "install.lock")
    with setup.install_lock(path) as fd:
        assert fd >= 0
        with (
            pytest.raises(setup.SetupError, match="another install"),
            setup.install_lock(path, wait=0, say=lambda m: None),
        ):
            pass
    with setup.install_lock(path, wait=0):
        pass  # released


@pytest.mark.parametrize("setup_pass", [setup.BRINGUP, setup.APPLY_PASS, ""])
def test_run_installer_sets_the_pass_whatever_the_environment_holds(tmp_path, monkeypatch, setup_pass):
    """(setup) TVGW_SETUP_PASS is what setup asks for: a value left in setup's own environment never
    reaches the installer."""
    monkeypatch.setenv("TVGW_SETUP_PASS", "bringup" if setup_pass != setup.BRINGUP else "apply")
    script = tmp_path / "install.sh"
    seen = tmp_path / "pass"
    script.write_text(f'#!/bin/bash\nprintf "[%s]" "${{TVGW_SETUP_PASS-unset}}" > {seen}\n', encoding="utf-8")
    assert setup.run_installer(str(script), None, setup_pass) == 0
    assert seen.read_text(encoding="utf-8") == f"[{setup_pass}]"


def test_run_installer_hands_the_lock_down_as_fd_8_with_no_terminal(tmp_path):
    script = tmp_path / "install.sh"
    marker = tmp_path / "ran"
    script.write_text(
        "#!/bin/bash\n"
        f'[ "$TVGW_INSTALL_LOCKED" = 1 ] && [ "$PYTHONUTF8" = 1 ] && [ ! -t 0 ] && {{ : >&8; }} 2>/dev/null '
        f'&& [ "$PWD" = "{tmp_path}" ] && echo ok > {marker}\n'
        "exit 4\n",
        encoding="utf-8",
    )
    with setup.install_lock(str(tmp_path / "install.lock")) as fd:
        assert setup.run_installer(str(script), fd) == 4
    assert marker.read_text(encoding="utf-8").strip() == "ok"
    assert setup.run_installer(str(script), None) == 4  # unlocked: no fd 8, no marker update needed


def run_from_the_checkout(monkeypatch):
    """setup.py as if it ran from ROOT's src/. find_installer() looks for deploy/install.sh beside the
    code it runs; under mutmut that code is the copy in mutants/src, which has no deploy/ beside it."""
    monkeypatch.setattr(setup, "__file__", str(ROOT / "src" / "tvgw" / "setup.py"))


def test_find_installer_prefers_the_checkout_this_code_runs_from(tmp_path, monkeypatch):
    run_from_the_checkout(monkeypatch)
    assert setup.find_installer() == str(ROOT / "deploy" / "install.sh")
    assert setup.find_installer(str(tmp_path / "nope")) is None


def test_find_installer_finds_the_packages_installer_from_its_venv(tmp_path, monkeypatch):
    """(packaging) The .deb puts this module in /usr/lib/tvgw/venv/.../site-packages/tvgw and the tree
    install.sh runs from at /usr/lib/tvgw/deploy (packaging/nfpm.yaml); `exec tvgw setup` at the end of the
    one-line installer then finds install.sh there, not only in a source checkout or the documented clone."""
    venv_module = tmp_path / "usr/lib/tvgw/venv/lib/python3.13/site-packages/tvgw/setup.py"
    venv_module.parent.mkdir(parents=True)
    venv_module.write_text("", encoding="utf-8")
    monkeypatch.setattr(setup, "__file__", str(venv_module))
    monkeypatch.setattr(setup, "INSTALLERS", tuple(str(tmp_path / p.lstrip("/")) for p in setup.INSTALLERS))
    assert setup.find_installer() is None  # neither the package's tree nor the clone is there
    package = tmp_path / "usr/lib/tvgw/deploy/install.sh"
    package.parent.mkdir(parents=True)
    package.write_text("#!/bin/bash\n", encoding="utf-8")
    assert setup.find_installer() == str(package)
    clone = tmp_path / "opt/tvgw/src/deploy/install.sh"  # the clone comes after the package's own tree
    clone.parent.mkdir(parents=True)
    clone.write_text("#!/bin/bash\n", encoding="utf-8")
    assert setup.find_installer() == str(package)


def test_the_release_check_asks_the_installed_tvgw_for_its_installer():
    """(packaging) packaging/install-check.sh, which release.yml runs on each built package, asks the tvgw it
    installed where setup would find install.sh and fails unless it is the package's own tree: the step
    0.3.0's checks never ran."""
    text = (ROOT / "packaging" / "install-check.sh").read_text(encoding="utf-8")
    assert 'from tvgw import setup; print(setup.find_installer() or "")' in text
    assert '[ "$found" = "$REPO/deploy/install.sh" ] || die' in text


def test_installers_name_the_path_the_package_installs_its_tree_at():
    """(packaging) nfpm.yaml installs deploy/ at a path the postinst runs install.sh from; setup looks there
    too, before the documented clone, so the two files and INSTALLERS cannot drift apart unnoticed."""
    nfpm = (ROOT / "packaging" / "nfpm.yaml").read_text(encoding="utf-8").splitlines()
    deploy_dst = next(
        line.split("dst:", 1)[1].strip()
        for i, line in enumerate(nfpm)
        if "./build/deb/deploy" in nfpm[i - 1] and "dst:" in line
    )
    postinst = (ROOT / "packaging" / "scripts" / "postinst").read_text(encoding="utf-8")
    run_by_postinst = next(
        line.split("=", 1)[1] for line in postinst.splitlines() if line.startswith("INSTALL=")
    )
    assert run_by_postinst == f"{deploy_dst}/install.sh"
    assert run_by_postinst in setup.INSTALLERS
    assert setup.INSTALLERS.index(run_by_postinst) < setup.INSTALLERS.index("/opt/tvgw/src/deploy/install.sh")


def test_pair_without_the_library_says_so(monkeypatch, tmp_path):
    monkeypatch.setattr(setup.importlib.util, "find_spec", lambda name: None)
    monkeypatch.setattr(setup, "VENV_PYTHONS", (str(tmp_path / "none"),))
    r = setup.pair("10.10.10.12", str(tmp_path / "k"))
    assert not r.reachable and "not installed" in r.error
    assert not setup.can_pair(str(tmp_path / "k"))


def test_setup_pairs_with_lgwebos_pair_here_and_in_the_virtualenv(monkeypatch, tmp_path, capsys):
    """(pairing) A reading never pairs (design decision 54): setup's pairing is `lgwebos.pair()`, the one
    call that registers, both in this Python and in the code it hands the virtualenv's."""
    tv, counts = counting_lgtv()
    fake_lgtv(monkeypatch, tv)
    monkeypatch.setattr(setup.importlib.util, "find_spec", lambda name: object())  # the library is here
    keys = tmp_path / "lgtv-keys.sqlite"
    r = setup.pair("10.10.10.12", str(keys))
    assert r.reachable and counts["prompts"] == 1 and stat.S_IMODE(keys.stat().st_mode) == 0o600
    keys.unlink()
    monkeypatch.setattr(sys, "argv", ["-c", "10.10.10.12", str(keys), "0.5"])
    exec(compile(setup._PAIR_CODE, "<the virtualenv's pairing>", "exec"), {})
    assert json.loads(capsys.readouterr().out)["reachable"] is True and counts["prompts"] == 2


# ---- the command --------------------------------------------------------------------------------------------
def test_tvgw_setup_dry_run_from_the_command_line(tmp_path, monkeypatch, capsys):
    conf = tmp_path / "tvgw.conf"
    conf.write_text(EXAMPLE, encoding="utf-8")
    fake = Fake(tmp_path)
    monkeypatch.setattr(setup, "live_env", lambda s: fake.env())
    run_from_the_checkout(monkeypatch)  # the dry run names the installer it would run
    assert cli.main(["--conf", str(conf), "setup", "--dry-run", "--yes"]) == 0
    out = capsys.readouterr().out
    assert f"+TV_MAC={MAC}" in out and conf.read_text(encoding="utf-8") == EXAMPLE


def test_tvgw_setup_without_a_terminal_or_yes_says_how_to_run_unattended(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert cli.main(["--conf", str(tmp_path / "c"), "setup"]) == 1
    assert "--answers FILE --yes" in capsys.readouterr().out


def test_tvgw_setup_refuses_a_bad_answers_file(tmp_path, capsys):
    ans = tmp_path / "answers.conf"
    ans.write_text("SETUP_TV=which\n", encoding="utf-8")
    assert cli.main(["--conf", str(tmp_path / "c"), "setup", "--answers", str(ans), "--yes"]) == 1
    assert "answers file" in capsys.readouterr().out


def test_python_m_tvgw_runs_the_cli():
    p = subprocess.run(
        [sys.executable, "-m", "tvgw", "--version"],
        capture_output=True,
        encoding="utf-8",
        env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
        check=False,
    )
    assert p.returncode == 0 and p.stdout.startswith("tvgw")


def test_live_env_wires_every_field_to_a_callable():
    env = setup.live_env(config.Settings())
    for f in dataclasses.fields(setup.Env):
        assert callable(getattr(env, f.name)), f.name
    assert env.installed() in (True, False) and env.is_root() in (True, False)


def test_live_discovery_follows_answers_from_the_settings_tv_subnet_only(monkeypatch):
    """(edges) discover() follows an SSDP answer only from inside TV_NET: setup hands it the settings' own."""
    from tvgw import discover

    seen = {}
    monkeypatch.setattr(discover, "gather", lambda iface, gw, **kw: seen.update(kw) or [])
    setup.live_env(config.Settings()).discover("eth0", "10.10.10.1", False)
    assert seen == {"with_ssdp": False, "tv_net": config.Settings().tv_net}


def fake_venv(tmp_path, body: str) -> str:
    """A stand-in for the gateway's virtualenv Python: a shell script that checks how it was run."""
    py = tmp_path / "venv-python"
    py.write_text(
        "#!/bin/sh\n"
        # always isolated and run from /; the pairing call (-I -c CODE ip key timeout) also under umask 077
        '[ "$1" = "-I" ] && [ "$(pwd)" = "/" ] && { [ $# -lt 4 ] || [ "$(umask)" = "0077" ]; } || '
        '{ echo \'{"reachable": false, "values": {}, "error": "unsafe"}\'; exit 3; }\n' + body,
        encoding="utf-8",
    )
    py.chmod(0o755)
    return str(py)


def test_pair_through_the_venv_is_isolated_and_creates_the_key_private(monkeypatch, tmp_path):
    """-I and cwd=/ keep a planted json.py out of a root Python; umask 077 makes the key 600 from birth."""
    monkeypatch.setattr(setup.importlib.util, "find_spec", lambda name: None)
    key = tmp_path / "state" / "lgtv-keys.sqlite"
    py = fake_venv(
        tmp_path,
        f': > "{key}"\necho noise\n'
        'echo \'{"reachable": true, "values": {"option.livePlus": "off"}, "error": null}\'\n',
    )
    monkeypatch.setattr(setup, "VENV_PYTHONS", (py,))
    (tmp_path / "state").mkdir()
    before = os.umask(0o022)
    try:
        r = setup.pair("10.10.10.12", str(key))
        assert os.umask(0o022) == 0o022  # restored after the reading
    finally:
        os.umask(before)
    assert r.reachable and r.acr_off is True, r.error
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert setup.can_pair(str(key))  # the probe runs the same way and exits 0


def test_pair_through_the_venv_reports_garbage_as_unreachable(monkeypatch, tmp_path):
    monkeypatch.setattr(setup.importlib.util, "find_spec", lambda name: None)
    monkeypatch.setattr(setup, "VENV_PYTHONS", (fake_venv(tmp_path, "echo not json\n"),))
    r = setup.pair("10.10.10.12", str(tmp_path / "k"))
    assert not r.reachable and r.error == "JSONDecodeError"


def test_python_m_tvgw_names_the_package_a_missing_module_needs(monkeypatch):
    import runpy

    def main():
        raise ModuleNotFoundError("No module named 'yaml'", name="yaml")

    monkeypatch.setattr(cli, "main", main)
    with pytest.raises(SystemExit) as e:
        runpy.run_module("tvgw.__main__", run_name="__main__")
    assert "sudo apt install python3-yaml" in str(e.value.code)


def test_unattended_never_takes_the_templates_example_router(tmp_path):
    """No default route to read (the Pi has no uplink yet): the template's 192.168.1.1 is a guess, and
    an unattended run stops rather than install it."""
    fake = Fake(tmp_path)
    st, out, conf = make(tmp_path, fake, answers="SETUP_PAIR=no\n")
    st.env.wan_route = lambda: ("", "")
    assert st.run() == 1 and "WAN_IF and WAN_GW: no default route" in out.getvalue() and not conf.exists()
    (tmp_path / "state").mkdir()
    st, out, conf = make(tmp_path, Fake(tmp_path), answers=f"SETUP_PAIR=no\nWAN_IF=eth1\nWAN_GW={ROUTER}\n")
    st.env.wan_route = lambda: ("", "")
    assert st.run() == 0, out.getvalue()


# ---- (uplink) WAN_GW_MODE and the address reservation --------------------------------------------------------
def test_a_new_install_on_a_leased_uplink_follows_the_router_and_says_to_reserve_the_address(tmp_path):
    fake = Fake(tmp_path, dhcp=True)
    (tmp_path / "state").mkdir()
    st, out, conf = make(tmp_path, fake, answers="SETUP_PAIR=no\n")
    assert st.run() == 0, out.getvalue()
    c = config.parse_conf(conf.read_text(encoding="utf-8"))
    assert (c["WAN_GW_MODE"], c["WAN_GW"]) == ("auto", ROUTER)  # the literal stays for an older release
    assert fake.dhcp_asked == ["wlan0"]
    assert out.getvalue().rstrip().endswith(setup.RESERVE)
    assert setup.RESERVE == (
        "So that the TV's streams survive a router restart, reserve this computer's address in your"
        " router's settings."
    )


def test_a_fixed_uplink_an_installed_gateway_and_the_answers_keep_their_router_mode(tmp_path):
    fixed = Fake(tmp_path, dhcp=False)
    (tmp_path / "state").mkdir()
    st, out, conf = make(tmp_path, fixed, answers="SETUP_PAIR=no\n")
    assert st.run() == 0, out.getvalue()
    assert "WAN_GW_MODE" not in config.parse_conf(conf.read_text(encoding="utf-8"))
    assert setup.RESERVE not in out.getvalue()
    # an installed gateway (the reference) keeps what its file says; it still hears the advice
    other = tmp_path / "installed"
    (other / "state").mkdir(parents=True)
    named = config.update_conf(EXAMPLE, {"TV_MAC": MAC, "TV_IP": "10.10.10.12", "WAN_GW": ROUTER})
    reference = Fake(other, dhcp=True, installed=True)
    st, out, conf = make(other, reference, answers="SETUP_PAIR=no\n", conf_text=named)
    assert st.run() == 0, out.getvalue()
    assert "WAN_GW_MODE" not in config.parse_conf(conf.read_text(encoding="utf-8"))
    assert out.getvalue().rstrip().endswith(setup.RESERVE)
    # the answers win
    third = tmp_path / "answers"
    (third / "state").mkdir(parents=True)
    st, out, conf = make(third, Fake(third, dhcp=True), answers="SETUP_PAIR=no\nWAN_GW_MODE=literal\n")
    assert st.run() == 0, out.getvalue()
    assert config.parse_conf(conf.read_text(encoding="utf-8"))["WAN_GW_MODE"] == "literal"


@pytest.mark.parametrize(
    ("addr_info", "leased"),
    [
        ([{"family": "inet", "scope": "global", "local": "192.0.2.10", "dynamic": True}], True),
        ([{"family": "inet", "scope": "global", "local": "192.0.2.10"}], False),  # a fixed address
        ([{"family": "inet", "scope": "link", "local": "169.254.3.4", "dynamic": True}], False),
        ([], False),
    ],
)
def test_a_leased_uplink_is_the_kernels_dynamic_flag(addr_info, leased):
    import json

    text = json.dumps([{"ifname": "wlan0", "addr_info": addr_info}])
    assert setup.uplink_is_dhcp("wlan0", run=lambda argv: text) is leased
    assert setup.uplink_is_dhcp("wlan0", run=lambda argv: "not json") is False


# ---- (adguard) an AdGuard Home that is not tvgw's -------------------------------------------------------
# the strong evidence (its log answered another device) and the weak (it only listens on every address)
HOUSE = aghinstall.Others(everywhere=True, clients=("192.0.2.20",))
WIZARD = aghinstall.Others(everywhere=True)
STRONG_WHY = "it answers DNS on every address of this computer, and in the last 7 days it answered 192.0.2.20"
WEAK_WHY = (
    "it answers DNS on every address of this computer, and its log shows no other device in the last 7 days"
)


def adguard_case(tmp_path, found, **kw):
    fake = Fake(tmp_path)
    fake.takeover = found
    (tmp_path / "state").mkdir()
    return fake, *make(tmp_path, fake, **kw)


def test_strong_evidence_asks_whether_anything_else_uses_it_and_stops_on_the_careful_default(tmp_path):
    """H1: its log answered another device, so the installer's apply would refuse it; setup asks first,
    in plain words, and Enter keeps the household's resolver: nothing is written, no installer runs."""
    fake, st, out, conf = adguard_case(tmp_path, HOUSE, replies=["", "", "", "", "", ""])
    assert st.run() == 1, out.getvalue()
    text = out.getvalue()
    assert f"not set up by tvgw, and it serves more than the TV: {STRONG_WHY}." in text
    assert "Does anything else in the house use this AdGuard Home? [Y/n]: " in text
    assert "tvgw leaves it as it is" in text and "nothing was written" in text
    assert not conf.exists() and "installer" not in fake.names()
    asked = fake.takeover_asked[-1]  # with the TV the plan picked, not the template's
    assert (asked.tv_mac, asked.tv_ip, asked.profile) == (MAC, "10.10.10.12", "lg-webos")


def test_strong_evidence_and_a_no_writes_the_owners_yes(tmp_path):
    fake, st, out, conf = adguard_case(tmp_path, HOUSE, replies=["", "", "", "", "", "n", "", "", ""])
    assert st.run() == 0, out.getvalue()
    assert config.parse_conf(conf.read_text(encoding="utf-8"))["ADGUARD_TAKE_OVER"] == "yes"
    assert "tvgw takes it over when the installer runs (ADGUARD_TAKE_OVER=yes)" in out.getvalue()
    assert "installer" in fake.names()


def test_unattended_setup_never_takes_over_on_strong_evidence_unless_the_answers_say_so(tmp_path):
    fake, st, out, conf = adguard_case(tmp_path, HOUSE, answers="SETUP_PAIR=no\n")
    assert st.run() == 1
    assert "[Y/n]: yes" in out.getvalue() and "ADGUARD_TAKE_OVER=yes in the answers file" in out.getvalue()
    assert not conf.exists()
    st, out, conf = make(tmp_path, fake, answers="SETUP_PAIR=no\nADGUARD_TAKE_OVER=yes\n")
    assert st.run() == 0, out.getvalue()
    assert "Does anything else" not in out.getvalue() and "installer" in fake.names()


def test_weak_evidence_asks_with_no_as_the_default_and_takes_it_over_on_enter(tmp_path):
    """The install guide's own first install: AdGuard's wizard answered every interface a moment ago and
    nobody else has asked it anything. The question still comes, saying what tvgw saw, but Enter goes on;
    nothing is written for it, since the apply takes it over on that evidence under ask."""
    fake, st, out, conf = adguard_case(tmp_path, WIZARD, replies=["", "", "", "", "", "", "", "", ""])
    assert st.run() == 0, out.getvalue()
    text = out.getvalue()
    assert f"not set up by tvgw, and tvgw cannot tell whether anything else uses it: {WEAK_WHY}." in text
    assert "Does anything else in the house use this AdGuard Home? [y/N]: " in text
    assert "tvgw takes it over when the installer runs (ADGUARD_TAKE_OVER=no refuses that)" in text
    assert "ADGUARD_TAKE_OVER" not in config.parse_conf(conf.read_text(encoding="utf-8"))
    assert "installer" in fake.names()


def test_weak_evidence_and_a_yes_stops_with_nothing_written(tmp_path):
    fake, st, out, conf = adguard_case(tmp_path, WIZARD, replies=["", "", "", "", "", "y"])
    assert st.run() == 1 and "tvgw leaves it as it is" in out.getvalue()
    assert not conf.exists() and "installer" not in fake.names()


def test_unattended_setup_takes_over_on_weak_evidence_and_says_so(tmp_path):
    fake, st, out, _ = adguard_case(tmp_path, WIZARD, answers="SETUP_PAIR=no\n")
    assert st.run() == 0, out.getvalue()
    text = out.getvalue()
    assert "[y/N]: no" in text and "(ADGUARD_TAKE_OVER=no refuses that)" in text
    assert "installer" in fake.names()


@pytest.mark.parametrize("found", [HOUSE, WIZARD])
def test_the_owners_no_stops_without_a_question(tmp_path, found):
    fake, st, out, conf = adguard_case(tmp_path, found, answers="SETUP_PAIR=no\nADGUARD_TAKE_OVER=no\n")
    assert st.run() == 1
    assert "Does anything else" not in out.getvalue()
    assert "ADGUARD_TAKE_OVER=no in the settings, so tvgw leaves this AdGuard Home as it is" in out.getvalue()
    assert not conf.exists() and "installer" not in fake.names()


@pytest.mark.parametrize("unattended", [False, True])
def test_no_evidence_asks_nothing_whether_attended_or_not(tmp_path, unattended):
    """tvgw's own AdGuard Home, or a foreign one that listens on the TV side and loopback alone and
    answered nobody else: as before, not a word about it."""
    kw = {"answers": "SETUP_PAIR=no\n"} if unattended else {"replies": ["", "", "", "", "", "", "", ""]}
    _, st, out, _ = adguard_case(tmp_path, None, **kw)
    assert st.run() == 0, out.getvalue()
    assert "Does anything else" not in out.getvalue() and "AdGuard Home" not in out.getvalue()


def test_setup_asks_nothing_when_the_installer_never_runs(tmp_path):
    fake, st, out, _ = adguard_case(tmp_path, HOUSE, answers="SETUP_PAIR=no\nSETUP_APPLY=no\n")
    assert st.run() == 0, out.getvalue()
    assert "Does anything else" not in out.getvalue() and "installer" not in fake.names()


def test_a_dry_run_says_a_real_run_would_stop(tmp_path):
    fake = Fake(tmp_path)
    fake.takeover = HOUSE
    st, out, conf = make(tmp_path, fake, answers="SETUP_PAIR=no\n", dry_run=True)
    assert st.run() == 0
    assert "(dry run) a real run would stop here: this AdGuard Home serves other devices" in out.getvalue()
    assert not conf.exists()


# ---- the page at the end of setup, and what a gateway does by itself (design decision 155) -----------------
PAGE_ASKED = (
    "Put the gateway's page on your phone? It shows whether everything works, and has one button for an app"
    " that stopped working. [Y/n]: "
)
SET_UP = config.update_conf(EXAMPLE, {"TV_MAC": MAC, "TV_IP": "10.10.10.12", "WAN_GW": ROUTER})


@pytest.mark.parametrize(
    ("replies", "web_rc", "asked", "turned_on", "later"),
    [
        ([""] * 7 + [""], 0, True, True, False),
        ([""] * 7 + ["n"], 0, True, False, True),
        ([""] * 7, 0, True, False, True),  # the end of input is no answer, and the gateway is set up
        ([""] * 7 + [""], 1, True, True, False),
        (None, 0, False, False, True),  # unattended: nobody to choose its password
    ],
    ids=["enter", "no", "end-of-input", "page-fails", "unattended"],
)
def test_setup_ends_with_the_page_on_the_phone(tmp_path, replies, web_rc, asked, turned_on, later):
    fake = Fake(tmp_path, installed=True)
    fake.web_rc = web_rc
    st, out, conf = make(
        tmp_path, fake, answers="SETUP_PAIR=no\nSETUP_APPLY=yes\n", replies=replies, conf_text=EXAMPLE
    )
    assert st.run() == 0, out.getvalue()
    text = out.getvalue()
    assert (PAGE_ASKED in text) is asked
    assert (fake.calls[-1] == ("web_on", "10.10.10.12", str(conf))) is turned_on
    assert (setup.PAGE_LATER in text) is later
    assert ("The page is not on yet" in text) is bool(web_rc)


@pytest.mark.parametrize(("web", "failing"), [("on", False), ("off", True)], ids=["on-already", "not-done"])
def test_setup_does_not_ask_for_a_page_that_is_on_or_before_the_gateway_holds(tmp_path, web, failing):
    fake = Fake(tmp_path, installed=True)
    fake.result = Result(checks=[Check("ruleset", not failing)])
    text = config.update_conf(SET_UP, {"WEB": web})
    st, out, _ = make(tmp_path, fake, answers="SETUP_PAIR=no\n", replies=[""] * 8, conf_text=text)
    assert st.run() == int(failing)
    assert PAGE_ASKED not in out.getvalue() and "web_on" not in fake.names()


@pytest.mark.parametrize(
    ("settings", "address"),
    [
        ({}, None),  # the template's own network: the address stands as the template shows it
        ({"TV_NET": "10.20.30.0/24", "GW_IP": "10.20.30.1"}, "10.20.30.30"),
        ({"TV_NET": "10.20.30.32/27", "GW_IP": "10.20.30.33"}, "10.20.30.62"),
        ({"TV_NET": "10.20.30.0/24", "GW_IP": "10.20.30.30"}, "10.20.30.21"),
        ({"TV_NET": "10.20.30.0/24", "GW_IP": "10.20.30.21", "TV_IP": "10.20.30.30"}, "10.20.30.22"),
        (
            {"TV_NET": "10.20.30.0/24", "GW_IP": "10.20.30.1", "TV_PROBE_IP": "10.20.30.40"},
            "10.20.30.40",
        ),
        ({"TV_NET": "10.20.30.0/24", "GW_IP": "10.20.30.1", "TV_PROBE": "off"}, None),
    ],
)
def test_the_test_client_gets_an_address_on_the_tvs_own_network(tmp_path, settings, address):
    """The template switches the test on, and its address fits the template's network alone: an install on
    another network was refused whole ("TV_PROBE_IP ... must be a host address in TV_NET")."""
    net = settings.get("TV_NET", "10.10.10.0/24").rpartition(".")[0]
    host = 47 if "/27" in settings.get("TV_NET", "") else 17
    answers = {
        "TV_MAC": MAC,
        "TV_IP": f"{net}.{host}",
        "SETUP_TV": "configured",
        "SETUP_PAIR": "no",
    } | settings
    fake = Fake(tmp_path)
    st, out, conf = make(tmp_path, fake, answers="".join(f"{k}={v}\n" for k, v in answers.items()))
    assert st.run() == 0, out.getvalue()
    assert config.parse_conf(conf.read_text(encoding="utf-8")).get("TV_PROBE_IP") == address
    if config.load(conf).tv_probe == "on":
        assert config.probe_side(config.load(conf))


NEW = {k: new for d in setup.DUTIES for k, (new, _) in d.keys.items()}
OLD = {k: old for d in setup.DUTIES for k, (_, old) in d.keys.items()}
BEFORE = config.update_conf(SET_UP, OLD)


def test_the_template_is_what_was_proven_and_a_file_without_a_key_still_means_off():
    """Design decision 53: only the template's values changed, and no default of Settings."""
    template = config.parse_conf(EXAMPLE)
    assert (
        {k: template.get(k) for k in NEW}
        == NEW
        == {
            "UPDATE_INSTALL": "all",
            "UPLINK_REJOIN": "on",
            "TV_PROBE": "on",
            "APPLY_CONFIRM": "revert",
            "REVERT_SUPPORTED": "yes",
            "ADMIT": "report",
            "LIVE_READING": "on",
            "WEB_ACTIONS": "on",
            "ANALYST_APPLY": "auto",
            "AUTO_ALLOW": "on",
            "STRICT_PORTS": "auto",
            "CLOCK_PORT": "auto",
            "HOME_WALL": "auto",
        }
    )
    assert {k: getattr(config.Settings(), config.CONF_KEYS[k]) for k in OLD} == OLD
    heads = [line.strip("# =") for line in EXAMPLE.splitlines() if line.startswith("# ====")]
    assert heads == [
        "Your TV and your network: sudo tvgw setup fills these in",
        "What the gateway does by itself: leave these on",
        "Everything else: nothing here needs changing",
    ]
    itself = EXAMPLE.split(heads[1])[1].split(heads[2])[0]
    assert config.parse_conf(itself) == NEW | {"UPDATE_CHECK": "weekly"}


def without(text: str, *keys: str) -> str:
    return "".join(ln for ln in text.splitlines(keepends=True) if ln.split("=")[0] not in keys)


@pytest.mark.parametrize(
    ("text", "said", "raised"),
    [
        (BEFORE, [d.said for d in setup.DUTIES], ""),
        (without(SET_UP, *NEW), [d.said for d in setup.DUTIES], ""),
        # the reference gateway's own file
        (
            config.update_conf(
                without(SET_UP, "REVERT_SUPPORTED", "WEB_ACTIONS"),
                {"UPDATE_INSTALL": "security", "APPLY_CONFIRM": "report", "ANALYST_APPLY": "off"},
            ),
            [setup.DUTIES[i].said for i in (0, 1, 6, 7)],
            "UPDATE_INSTALL from security to all, APPLY_CONFIRM from report to revert",
        ),
        (f"export ADMIT=off\n{without(SET_UP, 'ADMIT')}", [setup.DUTIES[4].said], ""),
    ],
    ids=["old-template", "no-lines", "the-reference", "exported"],
)
def test_automatic_hands_over_what_a_new_gateway_does_and_touches_nothing_else(tmp_path, text, said, raised):
    fake = Fake(tmp_path, installed=True)
    st, out, conf = make(tmp_path, fake, replies=[""], conf_text=text)
    was = config.parse_conf(text)
    assert st.automatic() == 0, out.getvalue()
    lines = out.getvalue().splitlines()
    first, last = (
        lines.index("The gateway will now do these by itself:"),
        lines.index("Nothing else in your settings changes."),
    )
    shown = [f"  {line}" for line in said]
    assert lines[first + 1 : last] == shown + (
        [f"This raises what was set before: {raised}."] if raised else []
    )
    assert lines[last + 1] == "Go ahead? [Y/n]: " and out.getvalue().count("[Y/n]") == 1
    assert config.parse_conf(conf.read_text(encoding="utf-8")) == was | NEW
    assert fake.names() == ["lock", "installer", "verify"] and fake.passes == [setup.APPLY_PASS]
    # a second run finds nothing to do, and runs nothing
    again, out, _ = make(tmp_path, fake, replies=[])
    assert again.automatic() == 0
    assert out.getvalue() == "This gateway already does everything by itself that it can.\n"
    assert len(fake.calls) == 3


@pytest.mark.parametrize(
    ("text", "changed"),
    [
        ("STRICT_PORTS=yes\nCLOCK_PORT=none\n", {}),
        ("STRICT_PORTS=yes\nCLOCK_PORT=profile\n", {"CLOCK_PORT": "auto"}),
        ("STRICT_PORTS=no\nCLOCK_PORT=none\n", {"STRICT_PORTS": "auto"}),
        ("", {"STRICT_PORTS": "auto", "CLOCK_PORT": "auto"}),
        ("HOME_WALL=on\n", {}),
        ("HOME_WALL=off\n", {"HOME_WALL": "auto"}),
    ],
)
def test_automatic_leaves_a_wall_that_is_already_up(tmp_path, text, changed):
    """Design decisions 160 and 163: `auto` starts from an open port, so over `yes` it would lower the wall."""
    key = "HOME_WALL" if "HOME_WALL" in text else "STRICT_PORTS"
    (walls,) = [d for d in setup.DUTIES if key in d.keys]
    fake = Fake(tmp_path, installed=True)
    before = without(SET_UP, *walls.keys) + text
    st, out, conf = make(tmp_path, fake, conf_text=before)  # --yes
    assert st.automatic() == 0, out.getvalue()
    assert (setup.AUTOMATIC_DONE in out.getvalue()) == (not changed) == (walls.said not in out.getvalue())
    assert "raises what was set before" not in out.getvalue()
    after = config.parse_conf(conf.read_text(encoding="utf-8"))
    assert after.items() >= (config.parse_conf(before) | changed).items()


def test_automatic_finds_the_test_client_an_address_on_another_network(tmp_path):
    side = {"TV_NET": "10.20.30.0/24", "GW_IP": "10.20.30.1", "TV_IP": "10.20.30.17"}
    fake = Fake(tmp_path, installed=True)
    st, out, conf = make(tmp_path, fake, conf_text=config.update_conf(BEFORE, side))  # --yes
    assert st.automatic() == 0, out.getvalue()
    assert config.probe_side(config.load(conf)) == "10.20.30.30"
    assert "TV_PROBE_IP=10.20.30.30" in out.getvalue()


@pytest.mark.parametrize(
    ("kw", "replies", "text", "rc", "why"),
    [
        ({"root": False}, [""], BEFORE, 1, "needs root"),
        ({}, ["n"], BEFORE, 1, "nothing was written"),
        ({}, [], BEFORE, 1, "no answer"),
        ({}, [""], config.update_conf(EXAMPLE, OLD), 1, "not set up yet"),  # no TV named
        ({}, [""], None, 1, "not set up yet"),
        ({"dry_run": True, "root": False}, [""], BEFORE, 0, "(dry run) nothing was written"),
    ],
    ids=["not-root", "no", "end-of-input", "no-tv", "no-file", "dry-run"],
)
def test_automatic_that_does_not_go_ahead_changes_nothing(tmp_path, kw, replies, text, rc, why):
    fake = Fake(tmp_path, root=kw.pop("root", True))
    st, out, conf = make(tmp_path, fake, replies=replies, conf_text=text, **kw)
    assert st.automatic() == rc and why in out.getvalue()
    assert fake.calls == [] and (not conf.exists() if text is None else conf.read_text("utf-8") == text)


@pytest.mark.parametrize(
    ("installer_rc", "checks", "rc", "why"),
    [
        (0, [Check("ruleset", True)], 0, "Done. All 1 checks passed."),
        (setup.APPLY_VERIFY_FAILED, [Check("ruleset", True)], 0, "Done. All 1 checks passed."),
        (1, [Check("ruleset", True)], 1, "the installer stopped (exit 1)"),
        (0, [Check("ruleset", False), Check("web", True)], 1, "1 of 2 checks failed"),
    ],
)
def test_automatic_ends_with_what_the_checks_say(tmp_path, installer_rc, checks, rc, why):
    fake = Fake(tmp_path, installed=True)
    fake.installer_rc, fake.result = installer_rc, Result(checks=checks)
    st, out, _ = make(tmp_path, fake, conf_text=BEFORE)
    assert st.automatic() == rc and why in out.getvalue()


def test_automatic_from_the_command_line_needs_a_terminal_or_yes(tmp_path, monkeypatch, capsys):
    conf = tmp_path / "tvgw.conf"
    conf.write_text(BEFORE, encoding="utf-8")
    monkeypatch.setattr("sys.stdin", io.StringIO())
    assert cli.main(["--conf", str(conf), "setup", "--automatic"]) == 1
    assert "add --yes to go ahead without the question" in capsys.readouterr().out
    assert cli.main(["--conf", str(conf), "setup", "--automatic", "--yes", "--dry-run"]) == 0
    assert "(dry run) nothing was written" in capsys.readouterr().out
    assert conf.read_text(encoding="utf-8") == BEFORE
