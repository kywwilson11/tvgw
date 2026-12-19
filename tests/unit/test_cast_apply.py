"""(cast) The cast door in the firewall (design decision 126): with CAST=off, the default, every apply and
the guard are byte for byte what they were before the key existed; with CAST=airplay, the door's rules
stand once each, where the decision puts them, with the conf's names and addresses.

"What they were" is today's deploy/nftables/tvgw-apply and guard.nft.template with the door cut out (the
(cast) blocks, and the few lines outside them that `without_the_door` names), as the other features' tests
do. So a later change to every apply is made once, in the script, and the comparison stays about the door."""

import re
import shutil
import subprocess
from pathlib import Path

import pytest
import test_apply
import test_apply_inplace
import test_guard_install
import vnet
from conftest import ROOT
from test_apply import CONF, PROC, chain, run_apply
from test_clock_port import supported, tvgw_says
from test_fwcheck import SETTINGS

from tvgw import config, verify

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="tvgw-apply is a bash script")

GUARD = (ROOT / "deploy" / "nftables" / "guard.nft.template").read_text(encoding="utf-8")
BLOCKS = re.compile(r"# ---- \(cast\) begin.*?# ---- \(cast\) end ----\n", re.S)
# the lines outside the blocks that name the door: the record's input, and the probe's skip of the
# door's rules (a filter that a shut door never meets)
OUTSIDE = re.compile(
    r"^.*\bCAST_INPUT\b.*\n|^\t+# \(cast\) the door's own rules.*\n\t+case \$line in \"iifname .*\n", re.M
)
HOLES = re.compile(r"\$\{?CAST_[A-Z]+\}?")  # the door's places in a rule: empty with the door shut
GUARD_LINES = re.compile(r"^#@cast .*\n", re.M)  # the guard's door lines, kept only by CAST=airplay


def without_the_door(script: str) -> str:
    """The script as it ran before the door: its blocks and the lines naming CAST_INPUT cut out, its
    holes empty, and cast_listing, which is nft's listing where no set is filled, as that listing."""
    cut = HOLES.sub("", OUTSIDE.sub("", BLOCKS.sub("", script))).replace(
        "cast_listing ", "nft -s list table "
    )
    assert len(BLOCKS.findall(script)) == 2 and not re.search(r"CAST_|\$\{?CAST\b", cut)
    return cut


EPOCH = re.compile(r"\b1[7-9]\d{8}\b")  # a time the script wrote: the two runs are seconds apart
# (revert) the hash of the script itself, among the inputs it records: a new script is a new input
SCRIPT = re.compile(r"^script=[0-9a-f]{64}$", re.M)


def tree(d: Path) -> dict[str, str]:
    """Every file an apply left in its stubs' log, its run directory and its state, by path, with the
    run's own directory, the times and the script's own hash taken out."""
    return {
        str(p.relative_to(d)): SCRIPT.sub(
            "script=HASH", EPOCH.sub("EPOCH", p.read_text(encoding="utf-8").replace(str(d), "DIR"))
        )
        for top in ("stub", "run", "state")
        for p in sorted((d / top).rglob("*"))
        if p.is_file()
    }


def both(tmp_path, monkeypatch, conf: str, stubs: dict | None = None, runs: int = 1):
    """The script before the door and today's, each run `runs` times on the same conf in a directory of
    its own: what each printed and left behind."""
    seen = []
    for side, text in (("new", test_apply.APPLY), ("old", without_the_door(test_apply.APPLY))):
        d = tmp_path / side
        # as test_fwcheck renders: the copy in which ntp=resolved is built, and a tvgw that answers
        monkeypatch.setattr(
            test_apply, "APPLY", supported(text).replace("/usr/local/bin/tvgw", f"{d}/bin/tvgw")
        )
        outs = [
            run_apply(d, conf=conf, proc=(*PROC, f"net/ipv4/conf/{vnet.VPN_IF}/forwarding"), stubs=stubs)
            for _ in range(runs)
        ]
        seen.append(
            (
                [
                    (o.returncode, o.stdout.replace(str(d), "DIR"), o.stderr.replace(str(d), "DIR"))
                    for o in outs
                ],
                tree(d),
            )
        )
    return seen


DOOR_SHUT = {
    **{name: vnet.render_conf(settings) for name, settings in SETTINGS.items() if "CAST" not in settings},
    "the default conf": CONF,
    "the default conf, CAST=off said": CONF + "CAST=off\n",
    "CAST= left empty": CONF + "CAST=\n",
    "a pinned TV, CAST=off": CONF + "TV_IP=10.10.10.50\nTV_MAC=02:00:00:00:00:50\nCAST=off\n",
}


@pytest.mark.parametrize("name", DOOR_SHUT)
def test_with_the_door_shut_every_apply_is_byte_for_byte_what_the_script_before_it_did(
    tmp_path, monkeypatch, name
):
    """Every script nft is fed, every call of nft and ip, every record and file the apply keeps
    (settings.applied, ruleset.applied, last-good) and every line it prints, on every gateway the
    firewall model checks and on the default conf with the key absent, off or empty."""
    new, old = both(tmp_path, monkeypatch, DOOR_SHUT[name], stubs={"tvgw": tvgw_says("")})
    assert new[0][0][0] == 0, new[0][0][2]
    assert new == old


def test_with_the_door_shut_an_apply_in_place_is_what_it_was(tmp_path, monkeypatch):
    """On an nft that remembers what it was given (design decision 110): the second apply changes the
    tables in place, its listings and their records as before."""
    stubs = {"nft": test_apply_inplace.REMEMBERING_NFT, "tvgw": tvgw_says("")}
    new, old = both(tmp_path, monkeypatch, CONF + "CAST=off\n", stubs=stubs, runs=2)
    assert "tvgw: load: unchanged" in new[0][1][1]  # the same apply twice: decision 136 says so
    assert new == old


SIDE = {"__TV_IF__": "eth0", "__TV_NET__": "10.10.10.0/24", "__GW_IP__": "10.10.10.1"}  # test_guard_install's


def rendered(tmp_path, cast: str | None) -> str:
    """The guard as install.sh renders it (render_guard), with CAST as given or unset."""
    rc, err, _ = test_guard_install.run(
        tmp_path, 'render_guard >"$STATE/guard"', env_extra={} if cast is None else {"CAST": cast}
    )
    assert rc == 0, err
    return (tmp_path / "state" / "guard").read_text(encoding="utf-8")


@pytest.mark.parametrize("cast", [None, "off", ""])
def test_with_the_door_shut_the_rendered_guard_is_byte_for_byte_the_guard_before_it(tmp_path, cast):
    before = GUARD_LINES.sub("", GUARD)
    for placeholder, value in SIDE.items():
        before = before.replace(placeholder, value)
    assert rendered(tmp_path, cast) == before


def test_the_guard_drift_check_reads_a_listing_without_the_door_as_it_did(tmp_path):
    """A live listing that differs from the unit's is drift, as before; one that is the same is not."""
    run = tmp_path / "state"
    run.mkdir(parents=True)
    (run / "run-guard.applied").write_text("table inet tvgw_guard {\n}\n", encoding="utf-8")
    (run / "active-tvgw-guard").touch()
    for live, drifted in (
        ("table inet tvgw_guard {\n}\n", False),
        ("table inet tvgw_guard {\n\tchain x {\n\t}\n}\n", True),
    ):
        (run / "live").write_text(live, encoding="utf-8")
        rc, err, _ = test_guard_install.run(tmp_path, "if guard_drifted; then exit 3; fi")
        assert rc == (3 if drifted else 0), err


# ---- CAST=airplay ---------------------------------------------------------------------------------------
EVENTS = "net/netfilter/nf_conntrack_events"
PINNED = "TV_IP=10.10.10.50\nTV_MAC=02:00:00:00:00:50\n"  # made-up, as the virtual tier's TV
AIRPLAY = CONF + PINNED + "CAST=airplay\n"
HOME = "ip daddr != { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } "


def airplay(tmp_path, conf: str = AIRPLAY):
    out = run_apply(tmp_path, conf=conf, proc=(*PROC, EVENTS), stubs={"tvgw": tvgw_says("")})
    assert out.returncode == 0, out.stderr
    return test_apply.scripts(tmp_path)


def test_the_door_stands_once_each_where_the_decision_puts_it_with_the_confs_names(tmp_path):
    conf = AIRPLAY.replace("WAN_IF=wlan0", "WAN_IF=enp9s0") + "TV_IF=enp1s0\n"
    proc = (*(p.replace("/eth0/", "/enp1s0/").replace("/wlan0/", "/enp9s0/") for p in PROC), EVENTS)
    out = run_apply(tmp_path, conf=conf, proc=proc, stubs={"tvgw": tvgw_says("")})
    assert out.returncode == 0, out.stderr
    text = test_apply.ruleset(tmp_path)
    assert text.count("set cast_peers {") == 1
    assert "\tset cast_peers { type ipv4_addr; flags dynamic,timeout; timeout 60s; size 64; }\n" in text
    pre_nat = chain(text, "pre_nat")
    assert pre_nat[-2:] == [
        'iifname "enp9s0" ip saddr @lan4 fib daddr type local tcp dport 7000 counter dnat ip to 10.10.10.50:7000'
        ' comment "cast: AirPlay from the home network to the TV"',
        'iifname "enp9s0" ip saddr @cast_peers fib daddr type local meta l4proto { tcp, udp } th dport 32768-65535'
        ' counter dnat ip to 10.10.10.50 comment "cast: a casting device\'s other connections to the TV"',
    ]
    assert all("TV DNS aimed elsewhere" in line for line in pre_nat[-4:-2])  # after the two DNS rules
    forward = chain(text, "forward")
    at = forward.index("ct state established,related accept")
    assert forward[at - 1] == (
        'iifname "enp9s0" oifname "enp1s0" ip daddr 10.10.10.50 tcp dport 7000 ct status dnat'
        ' update @cast_peers { ip saddr timeout 60s } comment "cast: who holds an AirPlay connection"'
    )
    assert forward[at + 1] == (
        'iifname "enp9s0" oifname "enp1s0" ip daddr 10.10.10.50 ct status dnat counter accept'
        ' comment "cast: connections the gateway handed to the TV"'
    )
    assert chain(text, "tv_out")[:2] == [
        'oifname "enp9s0" ip daddr @cast_peers meta l4proto udp counter accept'
        ' comment "cast: the TV\'s timing to a device that is casting"',
        'oifname != "enp9s0" counter drop comment "only via the chosen uplink"',
    ]
    events = [line for line in chain(text, "ct_events") if "ct event set" in line]
    assert events == [
        'iifname "enp1s0" ip saddr 10.10.10.0/24 ct state new ip daddr != @cast_peers ct event set destroy'
        ' comment "flow log: TV connections only"'
    ]
    every = "\n".join(test_apply.scripts(tmp_path))
    assert every.count("cast:") == 5 and every.count("@cast_peers") == 4


def test_the_two_counts_a_cast_would_feed_leave_the_home_network_out(tmp_path):
    every = airplay(tmp_path, AIRPLAY + "DNSGATE_FILL=inpath\nLIVE_READING=on\n")
    counting = [
        line
        for script in every
        for line in script.splitlines()
        if "ct state new" in line
        and "ip daddr != 10.10.10.1 " in line
        and ("tvgw_gate" in line or "tvgw_attn" in line)
    ]
    assert len(counting) == 5, counting  # the gate's two, the attention count's three
    assert all(f"ip daddr != 10.10.10.1 {HOME}ip daddr != @" in line for line in counting)


@pytest.mark.parametrize(
    ("conf", "says"),
    [
        (CONF + PINNED + "CAST=yes\n", "tvgw: CAST must be off or airplay"),
        (
            AIRPLAY.replace("UPLINK=direct", "UPLINK=vpn") + "VPN_IF=tun0\n",
            "tvgw: " + config.CAST_NEEDS_DIRECT,
        ),
        (CONF + "CAST=airplay\n", "tvgw: CAST=airplay needs TV_IP"),
        (CONF + "TV_IP=10.10.20.50\nCAST=airplay\n", "TV_IP=10.10.20.50"),  # outside TV_NET
    ],
)
def test_a_door_that_cannot_lead_to_the_tv_is_refused_before_anything_is_loaded(tmp_path, conf, says):
    out = run_apply(tmp_path, conf=conf, proc=(*PROC, EVENTS))
    assert out.returncode == 1 and says in out.stderr, out.stderr
    assert test_apply.nft_changes(tmp_path) == []


def test_the_record_holds_the_key_only_where_the_door_is_open_and_verify_compares_it(tmp_path):
    airplay(tmp_path)
    written = config.parse_conf((tmp_path / "run" / "tvgw" / "settings.applied").read_text(encoding="utf-8"))
    assert set(written) == set(verify.APPLY_KEYS) | set(verify.APPLY_RECORDS) | {"CAST"}
    assert written["CAST"] == "airplay" and verify.apply_settings(AIRPLAY)["CAST"] == "airplay"
    for record in (*(k for k in written if k not in verify.APPLY_RECORDS),):
        assert verify.apply_settings(AIRPLAY)[record] == written[record], record
    assert verify.apply_settings(AIRPLAY) != verify.apply_settings(CONF + PINNED)  # an unapplied change
    assert "CAST" not in verify.apply_settings(CONF + PINNED + "CAST=off\n")
    assert "CAST=airplay" in (tmp_path / "run" / "tvgw" / "inputs.applied").read_text(encoding="utf-8")


def test_the_apply_keeps_no_casting_device_in_its_records(tmp_path):
    """The listing the apply keeps (ruleset.applied) and compares for its change in place, and the one
    last-good keeps on disk, leave out the set's elements: the devices casting now."""
    live = (
        "table inet tvgw {\n\tset cast_peers {\n\t\ttype ipv4_addr\n\t\tsize 64\n\t\tflags dynamic,timeout\n"
        "\t\ttimeout 1m\n\t\telements = { 192.0.2.7 timeout 1m expires 52s,\n\t\t\t     192.0.2.8 timeout 1m }\n"
        "\t}\n\tchain forward {\n\t}\n}\n"
    )
    (tmp_path / "live").write_text(live, encoding="utf-8")
    nft = test_apply.STUBS["nft"].replace(
        "printf 'table inet tvgw {\\n}\\n' ;;", f"cat '{tmp_path / 'live'}' ;;"
    )
    assert nft != test_apply.STUBS["nft"]
    out = run_apply(tmp_path, conf=AIRPLAY, proc=(*PROC, EVENTS), stubs={"nft": nft, "tvgw": tvgw_says("")})
    assert out.returncode == 0, out.stderr
    kept = (tmp_path / "run" / "tvgw" / "ruleset.applied").read_text(encoding="utf-8")
    assert "192.0.2" not in kept and "\tset cast_peers {\n\t\ttype ipv4_addr\n" in kept
    assert kept == live.replace(
        "\t\telements = { 192.0.2.7 timeout 1m expires 52s,\n\t\t\t     192.0.2.8 timeout 1m }\n", ""
    )
    assert "192.0.2" not in "".join(
        p.read_text(encoding="utf-8", errors="replace")
        for p in (tmp_path / "state").rglob("*")
        if p.is_file()
    )


def test_the_probes_twin_stands_beside_the_door_without_its_rules(tmp_path):
    every = airplay(tmp_path, AIRPLAY + "TV_PROBE=on\n")
    text = "\n".join(every)
    assert "the probe's rules could not be made" not in text
    probe = [line for line in text.splitlines() if " probe_" in line and line.startswith("add rule")]
    assert probe, "no probe rules"
    assert not [line for line in probe if "ct status dnat" in line]
    assert any(
        line.endswith('probe_out oifname "wlan0" ip daddr @cast_peers meta l4proto udp accept')
        for line in probe
    )


def test_with_the_door_open_the_guard_lets_the_doors_packets_past_its_lan_drop_and_nothing_else(tmp_path):
    """The marked lines, unmarked and with the TV side filled in, stand just before the guard's own drop
    toward the home network; every other line is the guard before the door."""
    guard = rendered(tmp_path, "airplay")
    assert "#@cast" not in guard and "__TV_" not in guard and "__GW_IP__" not in guard
    lines = guard.splitlines()
    drop = next(i for i, line in enumerate(lines) if '"guard: TV never to the LAN"' in line)
    assert lines[drop - 4 : drop] == [
        "add set inet tvgw_guard cast_peers { type ipv4_addr; flags dynamic,timeout; timeout 60s; size 64; }",
        'add rule inet tvgw_guard forward iifname != "eth0" oifname "eth0" ip daddr 10.10.10.0/24 tcp dport 7000'
        ' ct status dnat update @cast_peers { ip saddr timeout 60s } comment "guard: who holds a cast connection"',
        'add rule inet tvgw_guard forward iifname "eth0" ct direction reply ct status dnat counter accept'
        ' comment "guard: the TV\'s answers on a cast connection"',
        'add rule inet tvgw_guard forward iifname "eth0" ip daddr @cast_peers meta l4proto udp counter accept'
        ' comment "guard: the TV\'s timing to a device that is casting"',
    ]
    assert lines[drop - 9].startswith("# (cast) CAST=airplay only")
    assert lines[: drop - 9] + lines[drop:] == rendered(tmp_path, None).splitlines()


INSTALL = (ROOT / "deploy" / "install.sh").read_text(encoding="utf-8")
REFUSED = INSTALL[INSTALL.index("# ---- (cast) begin") : INSTALL.index("# ---- (cast) end ----")]
ENABLED = INSTALL[
    INSTALL.index("# (cast) The TV's AirPlay record, read every hour") : INSTALL.index("# ---- (web) begin")
]
LISTENER = 'LISTEN 0 4096 0.0.0.0:7000 0.0.0.0:* users:(("example-receiver",pid=9,fd=5))'


def install(tmp_path, block: str, avahi: bool = True, listening: str = "", fail: str = "", **conf: str):
    """One of install.sh's cast blocks in bash -e, with only fakes of ss, systemctl and avahi-daemon on the
    path (and sed and head), its avahi directory under tmp_path. Returns (status, stderr, calls)."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    stubs = {
        "ss": f"#!/bin/sh\necho \"ss $*\" >>\"$LOG\"\nprintf '%s' '{listening}'\n",
        "systemctl": f'#!/bin/sh\necho "systemctl $*" >>"$LOG"\ncase "$*" in *{fail or "-"}*) [ -z "{fail}" ] ;; esac\n',
    }
    if avahi:
        stubs["avahi-daemon"] = "#!/bin/sh\nexit 0\n"
    for name, body in stubs.items():
        (bin_dir / name).write_text(body, encoding="utf-8")
        (bin_dir / name).chmod(0o755)
    for tool in ("sed", "head", "rm"):
        (bin_dir / tool).unlink(missing_ok=True)
        (bin_dir / tool).symlink_to(shutil.which(tool))
    services = tmp_path / "avahi"
    services.mkdir(exist_ok=True)
    (services / "tvgw-cast.service").write_text("<service-group/>\n", encoding="utf-8")
    script = "\n".join(
        (
            'die() { echo "tvgw: $*" >&2; exit 1; }',
            *(f"{key}={value}" for key, value in conf.items()),
            "CAST_TV_IP=${TV_IP:-}",
            block.replace("/etc/avahi/services/", f"{services}/"),
        )
    )
    log = tmp_path / "calls"
    log.write_text("", encoding="utf-8")
    out = subprocess.run(
        [shutil.which("bash"), "-e", "-c", script],
        env={"PATH": str(bin_dir), "LOG": str(log)},
        capture_output=True,
        text=True,
        check=False,
    )
    return out.returncode, out.stderr, log.read_text(encoding="utf-8")


@pytest.mark.parametrize("conf", [{}, {"CAST": "off"}, {"CAST": ""}])
def test_with_the_door_shut_the_installer_asks_nothing_refuses_nothing_and_takes_the_announcement_away(
    tmp_path, conf
):
    assert install(tmp_path, REFUSED, avahi=False, listening=LISTENER, **conf) == (0, "", "")
    rc, err, calls = install(tmp_path, ENABLED, **conf)
    assert (rc, err) == (0, "")
    assert calls == "systemctl disable --now tvgw-cast.timer\n"
    assert not (tmp_path / "avahi" / "tvgw-cast.service").exists()


@pytest.mark.parametrize(
    ("conf", "avahi", "listening", "says"),
    [
        ({"CAST": "yes"}, True, "", "tvgw: CAST must be off or airplay"),
        (
            {"CAST": "airplay", "TV_IP": "10.10.10.50", "UPLINK": "vpn"},
            True,
            "",
            "tvgw: " + config.CAST_NEEDS_DIRECT,
        ),
        ({"CAST": "airplay"}, True, "", "tvgw: CAST=airplay needs TV_IP"),
        (
            {"CAST": "airplay", "TV_IP": "10.10.10.50"},
            False,
            "",
            "tvgw: CAST=airplay needs avahi-daemon to announce the TV on the home network: sudo apt install avahi-daemon",
        ),
        (
            {"CAST": "airplay", "TV_IP": "10.10.10.50"},
            True,
            LISTENER,
            "tvgw: CAST=airplay hands this computer's port 7000 to the TV, and example-receiver is listening on it",
        ),
    ],
)
def test_the_installer_refuses_a_door_it_cannot_open_before_it_writes_anything(
    tmp_path, conf, avahi, listening, says
):
    rc, err, _ = install(tmp_path, REFUSED, avahi=avahi, listening=listening, **conf)
    assert (rc, err) == (1, says + "\n")


def test_with_the_door_open_the_installer_enables_the_timer_and_asks_the_tv_once(tmp_path):
    conf = {"CAST": "airplay", "TV_IP": "10.10.10.50"}
    rc, err, calls = install(tmp_path, REFUSED, **conf)
    assert (rc, err, calls) == (0, "", "ss -Hltnp sport = :7000\n")
    rc, err, calls = install(tmp_path, ENABLED, **conf)
    assert (rc, err) == (0, "")
    assert calls == "systemctl enable --now tvgw-cast.timer\nsystemctl start tvgw-cast.service\n"
    assert (tmp_path / "avahi" / "tvgw-cast.service").exists(), "the announcement is the unit's to write"
    rc, err, _ = install(tmp_path, ENABLED, fail="start", **conf)
    assert rc == 0 and "the TV's AirPlay record was not read" in err
