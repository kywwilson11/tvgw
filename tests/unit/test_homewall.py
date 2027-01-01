"""(home) The home-side wall (design decision 140): the table install.sh renders for every combination of
the settings that shape it, the two settings refused alike by install.sh and Python, the installer that
renders and never loads, and `tvgw home`'s actions against fakes of nft, systemd-run, systemctl and a
/proc tree: `try` arms its way back before it loads, `confirm` takes only a new ssh connection for proof,
`off` never fails on a table that is gone, and `boot` loads only the rendering the owner confirmed. Then
what `try` and `tvgw home` say the wall would refuse, and verify's `home_wall` at each of its states."""

import hashlib
import itertools
import os
import stat
import time

import pytest
import test_guard_install
from conftest import ROOT

from tvgw import cli, config, homewall, ledger, verify
from tvgw.config import Settings

INSTALL = test_guard_install.INSTALL
# the settings' block, which refuses them and sets HOME_TCP and HOME_UDP for render_home
SETTINGS = INSTALL[INSTALL.index("# ---- (home) begin") : INSTALL.index("# ---- (home) end ----")]
TEMPLATE = (ROOT / "deploy" / "nftables" / "home.nft.template").read_text(encoding="utf-8")
PREFIX = "add rule inet tvgw_home input "
ON = Settings(home_wall="on")


def install(tmp_path, call: str, sshd: str | None = None, active=(), **env: str):
    """install.sh's (home) settings block and `call` in its guard block (test_guard_install.run), with
    sshd printing `sshd` (missing when None) and the settings given as the sourced file would set them."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    if sshd is not None:
        (bin_dir / "sshd").write_text(f'#!/bin/sh\n[ "$1" = -T ] && printf "{sshd}"\n', encoding="utf-8")
        (bin_dir / "sshd").chmod(0o755)
    else:  # this machine's own sshd must not answer for the gateway's
        (bin_dir / "sshd").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (bin_dir / "sshd").chmod(0o755)
    return test_guard_install.run(tmp_path, f"{SETTINGS}\n{call}", active=active, env_extra=env)


def rendered(tmp_path, **env: str) -> str:
    rc, err, _ = install(tmp_path, 'render_home >"$STATE/home"', **env)
    assert rc == 0, err
    return (tmp_path / "state" / "home").read_text(encoding="utf-8")


# ---- the table -----------------------------------------------------------------------------------------


def wanted(web: bool, cast: bool, tcp: str, udp: str, ssh: str = "22") -> list[str]:
    """The brief's rules, in its order, and nothing else."""
    return [
        'iifname "lo" accept',
        'iifname "eth0" accept',
        'iifname "tvgw-probe" accept',  # the gateway's own test client, beside the TV's port
        "ct state established,related accept",
        'ct state invalid counter drop comment "home: invalid"',
        "icmp type echo-request limit rate 5/second accept",
        "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, mld-listener-query } accept",
        "icmpv6 type echo-request limit rate 5/second accept",
        "udp sport 67 udp dport 68 accept",
        "udp sport 547 udp dport 546 accept",
        f'tcp dport {{ {ssh} }} accept comment "home: ssh"',
        *(['tcp dport 9443 accept comment "home: the page"'] if web else []),
        *(['udp dport 5353 accept comment "home: the cast door\'s announcements"'] if cast else []),
        *([f'tcp dport {{ {tcp} }} accept comment "home: HOME_PORTS"'] if tcp else []),
        *([f'udp dport {{ {udp} }} accept comment "home: HOME_PORTS"'] if udp else []),
        'counter drop comment "home: nothing else from outside the TV\'s side"',
    ]


PORTS = {"": ("", ""), "tcp:445": ("445", ""), "udp:9 tcp:445 tcp:3389  tcp:445": ("445, 3389", "9")}


@pytest.mark.parametrize(
    ("web", "bind", "cast", "ports"),
    list(itertools.product(("off", "on"), ("uplink", "loopback"), ("off", "airplay"), PORTS)),
)
def test_the_rendering_holds_exactly_the_rules_its_settings_ask_for_in_order(
    tmp_path, web, bind, cast, ports
):
    """The page's rule only where it listens on the home network (WEB=on, WEB_BIND=uplink), the cast door's
    announcements only with CAST=airplay, one rule per protocol HOME_PORTS names, each port once, and the
    final drop last: a drop is final, so a rule after it would never be reached."""
    text = rendered(tmp_path, WEB=web, WEB_BIND=bind, WEB_PORT="9443", CAST=cast, HOME_PORTS=ports)
    statements = [ln for ln in text.splitlines() if ln and not ln.startswith("#")]
    assert statements[:3] == [
        "add table inet tvgw_home",
        "add chain inet tvgw_home input { type filter hook input priority filter + 20; policy accept; }",
        "flush chain inet tvgw_home input",
    ]
    assert all(ln.startswith(PREFIX) for ln in statements[3:])
    rules = [ln.removeprefix(PREFIX) for ln in statements[3:]]
    assert rules == wanted(web == "on" and bind == "uplink", cast == "airplay", *PORTS[ports])
    assert not any(ln.startswith("#@") or "__" in ln for ln in statements)


@pytest.mark.parametrize(
    ("sshd", "ports"), [(None, "22"), ("port 2222\\nport 22\\naddressfamily any\\n", "2222, 22")]
)
def test_ssh_is_every_port_sshd_names_and_22_when_it_names_none(tmp_path, sshd, ports):
    rule = f'tcp dport {{ {ports} }} accept comment "home: ssh"'
    assert PREFIX + rule in rendered(tmp_path, sshd=sshd).splitlines()


def test_every_counter_has_a_comment_of_its_own_beginning_home():
    counted = [ln for ln in TEMPLATE.splitlines() if ln.startswith(PREFIX) and " counter " in ln]
    comments = [ln.split('comment "', 1)[1] for ln in counted]
    assert len(comments) == len(set(comments)) == 2 and all(c.startswith("home: ") for c in comments)


# ---- the two settings ------------------------------------------------------------------------------------

BAD_PORTS = ["445", "tcp:0", "tcp:022", "tcp:65536", "udp:99999", "sctp:9", "tcp:1-9", "tcp:", "TCP:445"]


@pytest.mark.parametrize("entry", BAD_PORTS)
def test_a_bad_home_ports_entry_is_refused_by_name_alike_by_install_and_python(tmp_path, entry):
    said = f"HOME_PORTS: '{entry}' is not tcp:<port> or udp:<port>, with a port of 1 to 65535"
    conf = tmp_path / "tvgw.conf"
    conf.write_text(f'HOME_PORTS="tcp:22 {entry}"\n', encoding="utf-8")
    with pytest.raises(ValueError) as e:
        config.load(conf)
    assert str(e.value) == said
    rc, err, _ = install(tmp_path, "", HOME_PORTS=f"tcp:22 {entry}")
    assert rc == 1 and err == f"tvgw: {said}\n"


@pytest.mark.parametrize("value", ["On", "yes", "true", "offf"])
def test_home_wall_is_exactly_off_on_or_auto_where_cast_is_refused(tmp_path, value):
    conf = tmp_path / "tvgw.conf"
    conf.write_text(f"HOME_WALL={value}\n", encoding="utf-8")
    with pytest.raises(ValueError, match=f"HOME_WALL='{value}' in tvgw.conf: expected one of off, on, auto"):
        config.load(conf)
    rc, err, _ = install(tmp_path, "", HOME_WALL=value)
    assert rc == 1 and err == "tvgw: HOME_WALL must be off, on or auto\n"


def test_a_file_without_the_settings_has_no_wall_and_lists_no_port(tmp_path):
    s = config.load(tmp_path / "missing.conf")
    assert (s.home_wall, s.home_ports) == ("off", "")
    conf = tmp_path / "tvgw.conf"
    conf.write_text('HOME_WALL=on\nHOME_PORTS="tcp:445 udp:65535 tcp:1"\n', encoding="utf-8")
    assert (config.load(conf).home_wall, config.load(conf).home_ports) == ("on", "tcp:445 udp:65535 tcp:1")


# ---- the installer: renders, never loads -------------------------------------------------------------------


def home_files(tmp_path):
    return tmp_path / "etc" / "tvgw" / "home.nft", tmp_path / "state" / "home.confirmed"


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


NOT_UP = "tvgw: HOME_WALL=on: the home-side wall is not up yet: sudo tvgw home try\n"
CHANGED = "tvgw: the home-side wall's rules changed and are not loaded: sudo tvgw home try\n"


@pytest.mark.parametrize(("confirmed", "said"), [(None, NOT_UP), ("same", ""), ("other", CHANGED)])
def test_with_the_wall_on_the_installer_renders_checks_and_says_what_is_not_loaded(tmp_path, confirmed, said):
    """The table that is loaded stays as it is: the installer loads, enables and deletes nothing."""
    rules, kept = home_files(tmp_path)
    (tmp_path / "state").mkdir(parents=True)
    if confirmed:
        digest = sha(rendered(tmp_path / "first")) if confirmed == "same" else sha("an older rendering")
        kept.write_text(f"{digest} 1765000000\n", encoding="utf-8")
    rc, err, calls = install(tmp_path, "home_wall", HOME_WALL="on")
    assert (rc, err) == (0, said)
    assert rules.read_text(encoding="utf-8") == rendered(tmp_path / "again")
    assert stat.S_IMODE(rules.stat().st_mode) == 0o644 and kept.exists() == bool(confirmed)
    assert calls == [f"nft -c -f {rules}.new"]


def test_a_rendering_nft_rejects_stops_the_install_and_leaves_no_file(tmp_path):
    rc, err, calls = install(tmp_path, "home_wall", HOME_WALL="on", NFT_REJECT="1")
    assert rc == 1 and "nft rejected the rendered home-side wall" in err
    assert list((tmp_path / "etc" / "tvgw").iterdir()) == [] and len(calls) == 1


@pytest.mark.parametrize("loaded", [True, False])
def test_with_the_wall_off_the_installer_takes_every_part_of_it_away(tmp_path, loaded):
    rules, kept = home_files(tmp_path)
    tried = tmp_path / "state" / "run-home.tried"
    for path in (rules, kept, tried):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x\n", encoding="utf-8")
    rc, err, calls = install(tmp_path, "home_wall", active=("tvgw-guard",) if loaded else ())
    assert (rc, err) == (0, "")
    assert not rules.exists() and not kept.exists() and not tried.exists()
    deleted = ["nft delete table inet tvgw_home"] if loaded else []
    assert calls == [
        "nft list table inet tvgw_home",
        *deleted,
        "systemctl -q disable tvgw-home.service",
        "systemctl -q disable --now tvgw-home-refresh.timer",
        "systemctl stop tvgw-home-revert.timer",
    ]


def test_the_installer_renders_the_wall_after_the_guard_and_never_enables_its_unit():
    assert INSTALL.index("\nguard_load\n") < INSTALL.index("\nhome_wall ") < INSTALL.index("\ntv_lan\n")
    own = INSTALL[INSTALL.index("\nhome_auto() {") : INSTALL.index("\nhome_wall() {")]  # HOME_WALL=auto's
    assert "enable tvgw-home" not in INSTALL.replace(own, "").replace("disable tvgw-home", "")
    assert INSTALL.index("# ---- (home) begin") < INSTALL.index("# ---- (guard) begin")


# ---- tvgw home ---------------------------------------------------------------------------------------------

T = 1_765_000_000.0  # the wall clock in these tests
BOOT = 1000.0  # the boot clock at the try
HZ = 100


class Fake:
    """Every command the actions run, with its standard input; one that starts with a word of `fail` fails."""

    def __init__(self, *fail: str):
        self.calls: list[tuple[str, str | None]] = []
        self.fail = fail

    def __call__(self, argv, stdin):
        line = " ".join(argv)
        self.calls.append((line, stdin))
        return (1, "refused") if line.startswith(self.fail) else (0, "")

    @property
    def lines(self) -> list[str]:
        return [line for line, _ in self.calls]


def proc(tmp_path, *chain: tuple[str, int]) -> str:
    """A /proc of this process (pid 9) and its parents, nearest first, each a (name, start in ticks)."""
    root = tmp_path / "proc"
    pids = [9, *range(len(chain) + 1, 1, -1)]
    for (name, start), pid, ppid in zip([("tvgw", 0), *chain], pids, [*pids[1:], 0], strict=True):
        (root / str(pid)).mkdir(parents=True)
        tail = f"S {ppid} " + "0 " * 17 + f"{start} 0 0\n"
        (root / str(pid) / "stat").write_text(f"{pid} ({name}) {tail}", encoding="utf-8")
    return str(root)


RULES = "add table inet tvgw_home\n"
LISTING = "table inet tvgw_home {\n}\n"  # nft -s list table inet tvgw_home, once loaded


def look(sockets: str = "", listing: str = LISTING):
    """`ss -H -tulpn` and nft's listing of the table, the two outputs the actions read."""
    out = {"ss -H -tulpn": sockets, "nft -s list table inet tvgw_home": listing}
    return lambda argv: out.get(" ".join(argv), "")


def home(
    tmp_path, run=None, rules: str | None = RULES, chain=(("sudo", 0), ("sshd-session", 0)), seen=None
) -> homewall.Home:
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    if rules is not None:
        (tmp_path / "home.nft").write_text(rules, encoding="utf-8")
    return homewall.Home(
        spool=str(state / "changes.spool"),
        rules=str(tmp_path / "home.nft"),
        tried=str(tmp_path / "run" / "home.tried"),
        confirmed=str(state / "home.confirmed"),
        applied=str(tmp_path / "run" / "home.applied"),
        proc=proc(tmp_path, *chain),
        run=run or Fake(),
        look=seen or look(),
        boot_clock=lambda: BOOT,
        clock=lambda: T,
        pid=9,
        hz=HZ,
    )


def spooled(h: homewall.Home) -> list[list[str]]:
    with open(h.spool, encoding="utf-8") as fh:
        return [line.rstrip("\n").split("\t")[1:] for line in fh]


ARM = "systemd-run --quiet --collect --unit=tvgw-home-revert --on-active=180 /usr/local/bin/tvgw home off --timer"


def test_try_checks_then_arms_the_way_back_and_only_then_loads(tmp_path, capsys):
    """The second line says where the new connection must come from: `ssh localhost` on the gateway arrives
    on lo, which the wall accepts, and confirm cannot see a connection's source through sudo."""
    run = Fake()
    h = home(tmp_path, run)
    assert homewall.try_(ON, h) == 0
    assert run.calls == [("nft -c -f -", RULES), (ARM, None), ("nft -f -", RULES)]
    with open(h.tried, encoding="utf-8") as fh:
        assert fh.read() == f"{BOOT} {sha(RULES)}\n"
    assert stat.S_IMODE(os.stat(h.tried).st_mode) == 0o600
    with open(h.applied, encoding="utf-8") as fh:
        assert fh.read() == LISTING  # what verify's home_wall compares the live table with
    assert capsys.readouterr().out == (
        "The home-side wall is up for 3 minutes.\n"
        "Now open a NEW ssh connection to the gateway, from another device on your home network, and run:"
        " sudo tvgw home confirm\n"
        f"If you cannot get in, wait: the wall comes down by itself at {time.strftime('%H:%M', time.localtime(T + 180))}.\n"
    )


@pytest.mark.parametrize(
    ("fail", "calls", "said"),
    [
        ("systemd-run", ["nft -c -f -", ARM], "the timer that takes the wall down again was not set"),
        ("nft -c", ["nft -c -f -"], "nft refused"),
        # its timer stopped again: it would take down a wall confirmed before, and its confirmation
        ("nft -f", ["nft -c -f -", ARM, "nft -f -", "systemctl stop tvgw-home-revert.timer"], "did not load"),
    ],
)
def test_try_leaves_nothing_behind_when_the_check_the_arming_or_the_load_fails(
    tmp_path, capsys, fail, calls, said
):
    """A load that failed left its timer armed, and three minutes later `off --timer` took down a wall
    confirmed before and removed its confirmation, though this try had loaded nothing."""
    run = Fake(fail)
    h = home(tmp_path, run)
    assert homewall.try_(ON, h) == 1
    assert run.lines == calls and not os.path.exists(h.tried) and not os.path.exists(h.applied)
    assert said in capsys.readouterr().err


@pytest.mark.parametrize(
    ("s", "rules", "said"), [(Settings(), RULES, homewall.OFF), (ON, None, homewall.NOT_RENDERED)]
)
def test_try_refuses_with_the_wall_off_or_nothing_rendered(tmp_path, capsys, s, rules, said):
    run = Fake()
    assert homewall.try_(s, home(tmp_path, run, rules=rules)) == 1
    assert run.calls == [] and capsys.readouterr().err == said + "\n"


def tried_at_boot(h: homewall.Home) -> None:
    os.makedirs(os.path.dirname(h.tried))
    with open(h.tried, "w", encoding="utf-8") as fh:
        fh.write(f"{BOOT} {sha(RULES)}\n")


@pytest.mark.parametrize(
    ("chain", "said"),
    [
        ((("sudo", 0), ("bash", 0), ("login", 0), ("systemd", 0)), homewall.NO_SSH),  # the keyboard
        ((("sudo", 0), ("sshd-session", int(BOOT * HZ) - 5000), ("sshd", 0)), homewall.OLD_SSH),
        ((("sudo", 0), ("sshd-session", int(BOOT * HZ)), ("sshd", 200)), homewall.OLD_SSH),  # the same tick
        # a newer connection under a nearer, older one: the nearest decides, not any
        ((("sshd", int(BOOT * HZ) - 1), ("sshd", int(BOOT * HZ) + 100)), homewall.OLD_SSH),
    ],
)
def test_confirm_refuses_without_a_new_ssh_connection_and_changes_nothing(tmp_path, capsys, chain, said):
    run = Fake()
    h = home(tmp_path, run, chain=chain)
    tried_at_boot(h)
    assert homewall.confirm(h) == 1
    assert capsys.readouterr().err == said + "\n"
    assert run.calls == [] and os.path.exists(h.tried) and not os.path.exists(h.confirmed)


def test_confirm_with_no_try_standing_says_so(tmp_path, capsys):
    assert homewall.confirm(home(tmp_path)) == 1
    assert capsys.readouterr().err == homewall.NOTHING + "\n"


def test_confirm_from_a_connection_opened_after_the_try_keeps_the_wall(tmp_path, capsys):
    """A name may hold spaces and parentheses: the walk reads past the last one."""
    run = Fake()
    chain = (("sudo", 0), ("my (odd) shell", 0), ("sshd-session", int(BOOT * HZ) + 1), ("sshd", 0))
    h = home(tmp_path, run, chain=chain)
    tried_at_boot(h)
    assert homewall.confirm(h) == 0
    assert run.lines == [
        "systemctl stop tvgw-home-revert.timer",
        "systemctl enable --quiet tvgw-home.service",
    ]
    with open(h.confirmed, encoding="utf-8") as fh:
        assert fh.read() == f"{sha(RULES)} {T:.0f}\n"
    assert stat.S_IMODE(os.stat(h.confirmed).st_mode) == 0o600 and not os.path.exists(h.tried)
    assert spooled(h) == [["home", "wall", "confirmed"]]
    assert capsys.readouterr().out == homewall.KEPT + "\n"


def test_confirm_keeps_nothing_when_the_timer_does_not_stop(tmp_path, capsys):
    h = home(tmp_path, Fake("systemctl stop"), chain=(("sshd", int(BOOT * HZ) + 1),))
    tried_at_boot(h)
    assert homewall.confirm(h) == 1
    assert not os.path.exists(h.confirmed) and "still comes down by itself" in capsys.readouterr().err


@pytest.mark.parametrize(("timer", "loaded"), [(False, True), (True, True), (False, False)])
def test_off_takes_every_part_down_and_never_fails_on_a_table_that_is_gone(tmp_path, capsys, timer, loaded):
    run = Fake() if loaded else Fake("nft list")
    h = home(tmp_path, run)
    tried_at_boot(h)
    with open(h.confirmed, "w", encoding="utf-8") as fh:
        fh.write(f"{sha(RULES)} {T:.0f}\n")
    with open(h.applied, "w", encoding="utf-8") as fh:
        fh.write(LISTING)
    assert homewall.off(h, timer=timer) == 0
    assert run.lines == [
        "nft list table inet tvgw_home",
        *(["nft delete table inet tvgw_home"] if loaded else []),
        "systemctl disable --quiet tvgw-home.service",
        *([] if timer else ["systemctl stop tvgw-home-revert.timer"]),
    ]
    assert not any(os.path.exists(p) for p in (h.tried, h.confirmed, h.applied))
    assert spooled(h) == [["home", "wall", "unconfirmed" if timer else "off"]]
    assert capsys.readouterr().out == homewall.DOWN + "\n"


@pytest.mark.parametrize(
    ("kept", "rules", "said"),
    [
        (sha(RULES), RULES, ""),
        (sha(RULES), RULES + "add chain inet tvgw_home x\n", "changed since it was confirmed"),
        (sha(RULES), None, "is not there"),
        (None, RULES, "never confirmed"),
    ],
)
def test_boot_loads_only_the_rendering_the_owner_confirmed(tmp_path, capsys, kept, rules, said):
    run = Fake()
    h = home(tmp_path, run, rules=rules)
    if kept:
        with open(h.confirmed, "w", encoding="utf-8") as fh:
            fh.write(f"{kept} {T:.0f}\n")
    assert homewall.boot(h) == 0
    assert run.calls == ([("nft -f -", RULES)] if not said else [])
    assert os.path.exists(h.applied) is not bool(said)
    out = capsys.readouterr().out
    assert said in out and out.count("\n") == (1 if said else 0)


@pytest.mark.parametrize(
    ("s", "tried", "kept", "rules", "line"),
    [
        (Settings(), True, sha(RULES), RULES, "off"),
        (ON, False, None, RULES, "on, not tried"),
        (ON, True, sha(RULES), RULES, "up until {} unless confirmed"),  # 2 minutes of the try's 3 left
        (ON, False, sha(RULES), RULES, "up, confirmed {}"),
        (ON, False, sha(RULES), "changed\n", homewall.CHANGED),
    ],
)
def test_home_alone_says_the_state_in_one_line(tmp_path, s, tried, kept, rules, line):
    h = home(tmp_path, rules=rules)
    if tried:
        tried_at_boot(h)
    if kept:
        with open(h.confirmed, "w", encoding="utf-8") as fh:
            fh.write(f"{kept} {T:.0f}\n")
    later = homewall.Home(**{**h.__dict__, "boot_clock": lambda: BOOT + 60})  # a minute into the try
    # the gateway's local time, read here: the time zone is the test's, not the collection's
    when = (
        time.strftime("%H:%M", time.localtime(T + 120))
        if tried
        else time.strftime("%Y-%m-%d", time.localtime(T))
    )
    assert homewall.state(s, later) == line.format(when)


# ---- the command and its ledger line ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("argv", "uid", "said"),
    [
        (["home"], 1000, "tvgw home: the home-side wall is root's: run it with sudo\n"),
        (["home", "try", "--timer"], 0, "tvgw home: --timer goes with off only\n"),
    ],
)
def test_the_command_is_roots_and_timer_goes_with_off(tmp_path, monkeypatch, capsys, argv, uid, said):
    monkeypatch.setattr(cli.os, "geteuid", lambda: uid)
    assert cli.main(["--conf", str(tmp_path / "missing.conf"), *argv]) == 2
    assert capsys.readouterr().err == said


@pytest.mark.parametrize(
    ("argv", "called"),
    [
        ([], "state"),
        (["try"], "try_"),
        (["confirm"], "confirm"),
        (["off"], "off"),
        (["off", "--timer"], "off"),
        (["boot"], "boot"),
    ],
)
def test_each_action_reaches_its_function(tmp_path, monkeypatch, capsys, argv, called):
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    seen = []
    for name in ("state", "try_", "confirm", "off", "boot"):
        monkeypatch.setattr(homewall, name, lambda *a, name=name, **k: seen.append((name, k)) or 0)
    assert cli.main(["--conf", str(tmp_path / "missing.conf"), "home", *argv]) == 0
    assert seen == [(called, {"timer": "--timer" in argv} if called == "off" else {})]


@pytest.mark.parametrize("event", ledger.HOME_WALL_EVENTS)
def test_each_spool_line_of_the_wall_is_a_class_b_change(event):
    row = ledger._spool_row(["1765000000", "home", "wall", event], Settings(), None)
    assert (row.source, row.kind, row.subject, row.t) == ("home", "home_wall", event, 1765000000.0)
    assert ledger.KINDS["home_wall"][:2] == ("B", 1) and "home_wall" in ledger.GROUPS["Gateway"]
    assert ledger._spool_row(["1765000000", "home", "wall", "other"], Settings(), None) is None


# ---- what the wall would refuse ------------------------------------------------------------------------


def heard(*rows: tuple[str, str, int]) -> str:
    """`ss -H -tulpn`: each (protocol, local address and port, pid)."""
    return "".join(
        f'{proto}   LISTEN 0      50     {local}    0.0.0.0:*    users:(("x",pid={pid},fd=5))\n'
        for proto, local, pid in rows
    )


def listening(tmp_path, *rows: tuple[str, str, str]) -> tuple[homewall.Home, str]:
    """A gateway whose services each listen on one (protocol, local address and port), unit `s<n>`, and
    the rendering of WEB=on, CAST=airplay, ssh on 22 and 2222 and HOME_PORTS="tcp:445 udp:9"."""
    text = rendered(
        tmp_path / "render", WEB="on", WEB_PORT="9443", CAST="airplay", HOME_PORTS="tcp:445 udp:9"
    ).replace("{ 22 }", "{ 22, 2222 }")
    h = home(tmp_path, rules=text, seen=look(heard(*((p, a, 100 + i) for i, (p, a, _) in enumerate(rows)))))
    for i, (_, _, unit) in enumerate(rows):
        (tmp_path / "proc" / str(100 + i)).mkdir(parents=True)
        (tmp_path / "proc" / str(100 + i) / "cgroup").write_text(f"0::{unit}\n", encoding="utf-8")
    return h, text


ADMITTED = [  # what the wall accepts from the home network, or never sees from it
    ("tcp", "0.0.0.0:22", "/system.slice/ssh.service"),  # ssh's ports
    ("tcp", "[::]:2222", "/system.slice/ssh.service"),
    ("tcp", "0.0.0.0:9443", "/system.slice/tvgw-web.service"),  # the page's
    ("udp", "0.0.0.0:5353", "/system.slice/avahi-daemon.service"),  # the cast door's
    ("tcp", "0.0.0.0:445", "/system.slice/smbd.service"),  # HOME_PORTS'
    ("udp", "0.0.0.0:9", "/system.slice/discard.service"),
    ("udp", "0.0.0.0%wlan0:68", "/system.slice/NetworkManager.service"),  # the address the router gives
    ("udp", "[::]:546", "/system.slice/systemd-networkd.service"),
    ("udp", "0.0.0.0%eth0:67", "/system.slice/dnsmasq.service"),  # bound to the TV's side
    ("tcp", "10.10.10.1:53", "/system.slice/AdGuardHome.service"),  # GW_IP
    ("tcp", "127.0.0.1:631", "/system.slice/cups.service"),  # loopback
    ("tcp", "0.0.0.0:7000", "/user.slice/user-1000.slice/session-2.scope"),  # no unit to name
]


@pytest.mark.parametrize("row", ADMITTED, ids=[f"{p} {a}" for p, a, _ in ADMITTED])
def test_nothing_the_wall_accepts_or_never_sees_is_named(tmp_path, row):
    h, text = listening(tmp_path, row)
    assert homewall.refused(ON, h, text) == []


def test_each_service_the_wall_would_refuse_is_named_once_by_unit_and_port_and_never_an_address(tmp_path):
    rows = [
        ("tcp", "0.0.0.0:3389", "/system.slice/xrdp.service"),
        ("tcp", "[::]:3389", "/system.slice/xrdp.service"),  # the same service on its second address
        ("udp", "192.0.2.5:445", "/system.slice/smbd.service"),  # HOME_PORTS' 445 is tcp
        ("tcp", "*:9", "/system.slice/discard.service"),  # and its 9 udp
        ("tcp", "0.0.0.0%wlan0:22", "/system.slice/other.service"),  # bound to the home side's interface
    ]
    h, text = listening(tmp_path, *rows, *ADMITTED)
    assert homewall.refused(ON, h, text) == [
        "  xrdp.service (tcp 3389)",
        "  smbd.service (udp 445)",
        "  discard.service (tcp 9)",
    ]


def test_try_names_what_it_will_refuse_before_it_arms_anything_and_goes_on(tmp_path, capsys):
    h, _ = listening(tmp_path, ("tcp", "0.0.0.0:3389", "/system.slice/xrdp.service"))
    assert homewall.try_(ON, h) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[:3] == [homewall.REFUSED, "  xrdp.service (tcp 3389)", homewall.KEEP_ONE]
    assert out[3] == "The home-side wall is up for 3 minutes." and len(out) == 6


@pytest.mark.parametrize(("switch", "shown"), [("on", True), ("off", False)])
def test_home_alone_lists_what_the_wall_refuses_after_its_line_only_with_the_wall_on(
    tmp_path, monkeypatch, capsys, switch, shown
):
    h, _ = listening(tmp_path, ("tcp", "0.0.0.0:3389", "/system.slice/xrdp.service"))
    (tmp_path / "tvgw.conf").write_text(f"HOME_WALL={switch}\n", encoding="utf-8")
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    monkeypatch.setattr(homewall, "Home", lambda **k: h)
    assert cli.main(["--conf", str(tmp_path / "tvgw.conf"), "home"]) == 0
    listed = [homewall.REFUSED, "  xrdp.service (tcp 3389)", homewall.KEEP_ONE]
    assert capsys.readouterr().out.splitlines()[1:] == (listed if shown else [])


def test_with_nothing_refused_or_nothing_rendered_nothing_is_said(tmp_path, capsys):
    h, _ = listening(tmp_path, ADMITTED[0])
    homewall.tell_refused(ON, h)
    (tmp_path / "bare").mkdir()
    homewall.tell_refused(ON, home(tmp_path / "bare", rules=None))
    assert capsys.readouterr().out == ""


# ---- verify's home_wall -------------------------------------------------------------------------------


KEPT = sha(RULES)


def wall(s=ON, listing=LISTING, tried="", kept=KEPT, rules=RULES, applied=LISTING) -> verify.Check:
    """verify's home_wall against a live table `listing` ("" for none) and the wall's four files."""
    run = lambda cmd: listing if cmd == ["nft", "-s", "list", "table", "inet", "tvgw_home"] else ""  # noqa: E731
    files = {
        homewall.TRIED: tried,
        homewall.CONFIRMED: f"{kept} {T:.0f}\n" if kept else "",
        homewall.RULES: rules,
        homewall.APPLIED: applied,
    }
    return verify.home_wall_check(s, run, lambda path: files.get(path, ""))


@pytest.mark.parametrize(
    ("c", "detail"),
    [
        (wall(), "up and confirmed"),
        (wall(applied=""), "up and confirmed"),  # no listing kept is no drift, as for the guard
        (wall(Settings(), listing=""), "off"),
        (wall(listing=""), verify.HOME_NOT_UP),
        (wall(tried=f"{BOOT} {sha(RULES)}\n"), verify.HOME_UNCONFIRMED),
        (wall(applied=LISTING + "# by hand\n"), verify.HOME_DRIFTED),  # drift
        (wall(rules="changed\n"), verify.HOME_DRIFTED),  # a changed rendering
        (wall(kept=None), verify.HOME_DRIFTED),  # loaded, and never confirmed
        (wall(Settings()), verify.HOME_LOADED_OFF),
    ],
)
def test_home_wall_warns_unless_the_wall_is_as_home_wall_asks_and_never_fails(c, detail):
    assert c.ok and c.warn is (detail not in ("up and confirmed", "off")) and c.detail == detail
    assert not c.held


def test_home_wall_says_its_sentences_exactly():
    assert verify.HOME_NOT_UP == "HOME_WALL=on but the home-side wall is not up: sudo tvgw home try"
    assert verify.HOME_UNCONFIRMED == "the home-side wall is up but not confirmed: it comes down by itself"
    assert verify.HOME_DRIFTED == (
        "the home-side wall's rules are not the ones in /etc/tvgw/home.nft: sudo tvgw home try"
    )
    assert (
        verify.HOME_LOADED_OFF == "HOME_WALL is off but the home-side wall is loaded: run the installer again"
    )
