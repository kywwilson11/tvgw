"""The guard (design decision 42): the template and its unit as text, the co-tenant drop-ins, avahi's
deny line, and the four `tvgw verify` checks, with every system call faked and every file in tmp_path.
(decision 129) The second drop-in that keeps a co-tenant out of tvgw's files, and the `listeners` check."""

import json
import os
import re
import stat

import pytest
from conftest import ROOT

from tvgw import cli, config, guard, verify
from tvgw.config import Settings

DEPLOY = ROOT / "deploy"
TEMPLATE = (DEPLOY / "nftables" / "guard.nft.template").read_text(encoding="utf-8")
UNIT = (DEPLOY / "systemd" / "tvgw-guard.service").read_text(encoding="utf-8")
APPLY = (DEPLOY / "nftables" / "tvgw-apply").read_text(encoding="utf-8")
INSTALL = (DEPLOY / "install.sh").read_text(encoding="utf-8")
COMMENT = re.compile(r'comment "([^"]+)"')
S = Settings()


# ---- the setting ----------------------------------------------------------------------------------


def test_the_default_co_tenants_are_the_ones_the_gateway_measured():
    assert config.co_tenants(S.co_tenant_units) == (
        "smbd",
        "nmbd",
        "xrdp",
        "shairport-sync",
        "nqptp",
        "avahi-daemon",
        "ssh",
        "jupyterhub",
    )
    assert config.co_tenants("none") == ()
    assert config.co_tenants("smbd.service smbd qbittorrent-nox@ ") == ("smbd", "qbittorrent-nox@")


@pytest.mark.parametrize(
    "value", ["dnsmasq", "nginx.service", "AdGuardHome", "tvgw-pcap", "tvgw", "a/b", "-x"]
)
def test_a_unit_the_tv_depends_on_or_no_unit_name_is_refused(value):
    """A filter on dnsmasq or AdGuard Home would take the TV's DHCP or DNS away."""
    with pytest.raises(ValueError, match="CO_TENANT_UNITS"):
        config.co_tenants(f"smbd {value}")


def test_the_setting_is_read_and_checked_by_load(tmp_path):
    conf = tmp_path / "tvgw.conf"
    conf.write_text('CO_TENANT_UNITS="smbd xrdp"\n', encoding="utf-8")
    assert config.load(conf).co_tenant_units == "smbd xrdp"
    conf.write_text('CO_TENANT_UNITS="smbd dnsmasq"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="dnsmasq serves the TV"):
        config.load(conf)
    conf.write_text("CO_TENANT_UNITS=\n", encoding="utf-8")  # empty keeps the default, as the shell's :=
    assert config.load(conf).co_tenant_units == S.co_tenant_units


def test_the_example_conf_names_the_default():
    example = config.parse_conf((DEPLOY / "tvgw.conf.example").read_text(encoding="utf-8"))
    assert example["CO_TENANT_UNITS"] == S.co_tenant_units


# ---- the template and its unit --------------------------------------------------------------------


def rendered(tv_if="eth0", tv_net="10.10.10.0/24", gw_ip="10.10.10.1") -> str:
    return TEMPLATE.replace("__TV_IF__", tv_if).replace("__TV_NET__", tv_net).replace("__GW_IP__", gw_ip)


def test_the_template_takes_exactly_the_three_tv_side_placeholders_and_no_site_address():
    assert set(re.findall(r"__[A-Z_]+__", TEMPLATE)) == {"__TV_IF__", "__TV_NET__", "__GW_IP__"}
    assert not re.search(r"\b10\.10\.10\.\d", TEMPLATE)  # the TV side comes from the settings only
    assert "__" not in rendered()


def test_install_renders_the_guard_with_render_dnsmasqs_convention(tmp_path):
    """The sed in install.sh fills each placeholder the template has, for any TV side."""
    import shutil
    import subprocess

    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is not installed here")
    start = INSTALL.index("render_guard() {")
    fn = INSTALL[start : INSTALL.index("\n}\n", start) + 3]
    full = rendered("lan1", "172.16.4.0/22", "172.16.4.1").splitlines(keepends=True)
    # (cast) the lines marked `#@cast ` are kept, unmarked, only with CAST=airplay (design decision 126)
    for cast, want in (
        ("", "".join(line for line in full if not line.startswith("#@cast "))),
        ("CAST=airplay ", "".join(line.removeprefix("#@cast ") for line in full)),
    ):
        script = f"{cast}TV_IF=lan1 TV_NET=172.16.4.0/22 GW_IP=172.16.4.1\n{fn}\nrender_guard\n"
        out = subprocess.run(
            [bash, "-euo", "pipefail", "-c", script],
            cwd=DEPLOY,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        assert out.returncode == 0, out.stderr
        assert out.stdout == want


def test_the_guard_is_one_transaction_of_adds_and_flushes():
    """`add` keeps what exists and `flush chain` empties it in the same transaction: a reload never
    leaves a moment with no chain. No `delete table`, which would."""
    # (cast) with the door's lines unmarked, as CAST=airplay renders them: its set is added, never flushed,
    # so a reload keeps the devices casting now
    door = "add set inet tvgw_guard cast_peers "
    unmarked = (ln.removeprefix("#@cast ") for ln in TEMPLATE.splitlines())
    statements = [ln for ln in unmarked if ln.strip() and not ln.startswith("#")]
    assert all(
        ln.startswith(("add table ", "add chain ", "flush chain ", "add rule ", door)) for ln in statements
    )
    assert "delete" not in "\n".join(statements)
    for chain in guard.CHAINS:
        assert (
            f"add chain inet tvgw_guard {chain} {{ type filter hook {chain} priority filter + 10;" in TEMPLATE
        )
        assert f"flush chain inet tvgw_guard {chain}" in TEMPLATE
    first_rule = next(i for i, ln in enumerate(statements) if ln.startswith("add rule"))
    assert all(not ln.startswith("add rule") for ln in statements[:first_rule])
    # (cast) but the door's set, which stands beside its rules, just before the LAN drop
    assert all(ln.startswith(("add rule", door)) for ln in statements[first_rule:])


def test_every_guard_counter_has_a_comment_of_its_own():
    """verify stores counters by comment, so each must be unique, and none may be one of inet tvgw's,
    or the brief would add the guard's packets to a tvgw line."""
    counted = [ln for ln in TEMPLATE.splitlines() if " counter " in ln and ln.startswith("add rule")]
    comments = [COMMENT.search(ln).group(1) for ln in counted if COMMENT.search(ln)]
    assert len(comments) == len(counted), "a counter without a comment"
    assert len(set(comments)) == len(comments)
    assert all(c.startswith("guard: ") for c in comments)
    tvgw = set(re.findall(r'comment \\?"([^"\\]+)\\?"', APPLY))
    assert not tvgw & set(comments)
    for rule in guard.KEY_RULES:
        assert f'comment "{rule}"' in TEMPLATE, rule


def test_the_guards_input_chain_allows_what_inet_tvgws_does_and_drops_last():
    """In the order 11 F6 gives: the source check before anything answers, DHCP before the address
    check (a DISCOVER goes to 255.255.255.255), the final drop last."""
    rules = [
        ln.split("input ", 1)[1]
        for ln in TEMPLATE.splitlines()
        if ln.startswith("add rule inet tvgw_guard input")
    ]
    order = [
        'iifname != "__TV_IF__" accept',
        "ip saddr != { 0.0.0.0, __TV_NET__ }",
        "ct state established,related accept",
        "udp sport 68 udp dport 67 accept",
        "ip daddr != __GW_IP__",
        "th dport 53 accept",
        "tcp dport { 80, 443 } accept",
        "icmp type echo-request limit rate 5/second accept",
    ]
    at = [next(i for i, r in enumerate(rules) if needle in r) for needle in order]
    assert at == sorted(at)
    assert rules[-1] == f'counter drop comment "{guard.FINAL_DROP}"'


def test_the_tv_api_rule_lives_in_the_guard_and_spares_root():
    rule = next(ln for ln in TEMPLATE.splitlines() if "TV API from root only" in ln)
    assert rule.startswith("add rule inet tvgw_guard output") and "meta skuid != 0" in rule
    assert "tcp dport { 3000, 3001 }" in rule


def test_the_unit_is_never_stopped_and_loads_before_the_network():
    """Modelled on Debian trixie's nftables.service (DefaultDependencies=no, Wants= and Before=
    network-pre.target, Conflicts= and Before= shutdown.target, WantedBy=sysinit.target), with no
    ExecStop and manual stops refused, so nothing but `nft delete table` lifts the guard."""
    lines = UNIT.splitlines()
    for want in (
        "DefaultDependencies=no",
        "Wants=network-pre.target",
        "Before=network-pre.target tvgw.service shutdown.target",
        "Conflicts=shutdown.target",
        "RefuseManualStop=yes",
        "Type=oneshot",
        "RemainAfterExit=yes",
        "ExecStart=/usr/sbin/nft -f /etc/tvgw/guard.nft",
        "ExecReload=/usr/sbin/nft -f /etc/tvgw/guard.nft",
        "WantedBy=sysinit.target",
    ):
        assert want in lines, want
    assert not [ln for ln in lines if ln.startswith("ExecStop")]
    assert "GUARD=/etc/tvgw/guard.nft" in INSTALL.splitlines()


def test_nothing_restarts_or_stops_the_guard():
    """A restart is refused (RefuseManualStop also refuses restarts) and a stop would be one too; the
    install reloads an active guard and starts an inactive one."""
    for path in (DEPLOY / "install.sh", *(ROOT / "packaging" / "scripts").iterdir()):
        text = path.read_text(encoding="utf-8")
        for verb in ("restart", "stop", "disable --now", "try-restart"):
            assert not re.search(rf"systemctl (-q )?{verb} tvgw-guard", text), (path.name, verb)
    assert "systemctl reload-or-restart tvgw-guard.service" in INSTALL


# ---- the co-tenant drop-ins -----------------------------------------------------------------------


def test_the_dropin_denies_the_tv_subnet_and_keeps_the_gateways_own_address():
    text = guard.dropin("10.10.10.0/24", "10.10.10.1")
    assert "[Service]\nIPAddressDeny=10.10.10.0/24\nIPAddressAllow=10.10.10.1/32\n" in text
    assert "[Socket]\n" in guard.dropin("10.10.10.0/24", "10.10.10.1", "Socket")


def test_the_plan_writes_what_is_installed_and_removes_what_is_no_longer_wanted(tmp_path):
    d = str(tmp_path)
    old = os.path.join(d, "cups.service.d", guard.DROPIN)
    same = os.path.join(d, "smbd.service.d", guard.DROPIN)
    p = guard.plan(
        ["smbd", "xrdp", "ssh", "nqptp"],
        unit_files={"smbd.service", "xrdp.service", "ssh.service", "qbittorrent-nox@.service"},
        active_sockets={"ssh.socket"},
        present={old: "x", same: guard.dropin("10.10.10.0/24", "10.10.10.1")},
        tv_net="10.10.10.0/24",
        gw_ip="10.10.10.1",
        unit_dir=d,
    )
    assert sorted(os.path.relpath(x, d) for x in p.writes) == [
        f"qbittorrent-nox@.service.d/{guard.DROPIN}",  # a template, whatever the setting says
        f"qbittorrent-nox@.service.d/{guard.KEPT_OUT}",  # (decision 129) and kept out of tvgw's files
        f"smbd.service.d/{guard.KEPT_OUT}",
        f"ssh.service.d/{guard.DROPIN}",  # ssh and xrdp start sessions: the first drop-in only
        f"ssh.socket.d/{guard.DROPIN}",  # socket-activated: the socket systemd listens on too
        f"xrdp.service.d/{guard.DROPIN}",
    ]
    assert "[Socket]" in p.writes[os.path.join(d, "ssh.socket.d", guard.DROPIN)]
    assert p.removes == [old]  # nqptp is not installed: skipped without a word; smbd's first is already right
    assert (
        p.changed and p.lines()[0].startswith("wrote ") and p.lines(dry_run=True)[0].startswith("would write")
    )


def test_apply_writes_atomically_and_removes_an_empty_directory(tmp_path):
    d = str(tmp_path)
    p = guard.plan(["smbd"], {"smbd.service"}, set(), {}, "10.10.10.0/24", "10.10.10.1", d)
    guard.apply(p)
    present = guard.present_dropins(d)
    assert list(present) == [
        os.path.join(d, "smbd.service.d", name) for name in (guard.DROPIN, guard.KEPT_OUT)
    ]
    assert stat.S_IMODE(os.stat(next(iter(present))).st_mode) == 0o644
    again = guard.plan(["smbd"], {"smbd.service"}, set(), present, "10.10.10.0/24", "10.10.10.1", d)
    assert not again.changed
    gone = guard.plan(["none-here"], set(), set(), present, "10.10.10.0/24", "10.10.10.1", d)
    guard.apply(gone)
    assert guard.present_dropins(d) == {} and not (tmp_path / "smbd.service.d").exists()


def test_gather_asks_systemd_once_for_files_and_once_for_sockets(monkeypatch):
    calls = []

    def run(cmd):
        calls.append(cmd)
        if cmd[1] == "list-unit-files":
            return "smbd.service enabled enabled\nxrdp.service masked enabled\n"
        return "ssh.socket loaded active listening OpenBSD SSH\n"

    files, sockets = guard.gather(["smbd", "xrdp", "ssh"], run)
    assert files == {"smbd.service"} and sockets == {"ssh.socket"}  # a masked unit cannot run
    always = [f"{u}.service" for u in guard.ALWAYS]
    assert calls[0][-6:] == ["smbd.service", "xrdp.service", "ssh.service", *always]
    calls.clear()
    monkeypatch.setattr(guard, "ALWAYS", ("qbittorrent-nox@",))
    assert guard.gather([], run)[1] == set()  # a template only: no list-units with no pattern
    assert [c[1] for c in calls] == ["list-unit-files"]


NET, GW = "10.10.10.0/24", "10.10.10.1"


def test_a_torrent_client_gets_the_filter_as_a_plain_unit_or_a_template_whatever_the_setting_says(tmp_path):
    """(decision 129) A torrent client's web page listens on every address by default, and qBittorrent is
    installed as a plain service as often as from its template."""
    d = str(tmp_path)
    files = {"qbittorrent-nox.service", "transmission-daemon.service", "qbittorrent-nox@.service"}
    p = guard.plan([], files, set(), {}, NET, GW, d)
    assert sorted(os.path.relpath(x, d) for x in p.writes if x.endswith(guard.DROPIN)) == [
        f"qbittorrent-nox.service.d/{guard.DROPIN}",
        f"qbittorrent-nox@.service.d/{guard.DROPIN}",
        f"transmission-daemon.service.d/{guard.DROPIN}",
    ]
    assert guard.wanted_units(config.co_tenants("none")) == guard.ALWAYS


KEPT = "InaccessiblePaths=-/var/lib/tvgw -/etc/tvgw -/var/log/tvgw -/opt/AdGuardHome"
NNP = (
    "# it runs as an ordinary user: it may never become root (sudo, a setuid program)\nNoNewPrivileges=yes\n"
)


def test_the_kept_out_dropin_hides_tvgws_files_and_takes_root_away_when_asked():
    root = guard.kept_out(False)
    assert root.startswith("# tvgw (design decision 129): ") and root.endswith(f"\n[Service]\n{KEPT}\n")
    assert "It takes effect when the service next starts." in root
    assert guard.kept_out(True) == root + NNP


def test_every_line_tvgw_writes_for_someone_elses_service_is_one_systemd_takes():
    """A drop-in systemd refuses leaves the service as it was at best: only these directives, in the
    sections systemd.exec(5) and systemd.resource-control(5) put them, each path absolute and marked with
    the `-` that makes a missing one harmless."""
    texts = [
        guard.dropin(NET, GW),
        guard.dropin(NET, GW, "Socket"),
        guard.kept_out(False),
        guard.kept_out(True),
    ]
    for text in texts:
        lines = [x for x in text.splitlines() if x and not x.startswith("#")]
        assert lines[0] in ("[Service]", "[Socket]") and all("[" not in x for x in lines[1:])
        for key, _, value in (x.partition("=") for x in lines[1:]):
            allowed = {"IPAddressDeny", "IPAddressAllow"}
            if lines[0] == "[Service]":
                allowed |= {"InaccessiblePaths", "NoNewPrivileges"}
            assert key in allowed, (key, lines[0])
            if key == "InaccessiblePaths":
                assert all(re.fullmatch(r"-/[a-zA-Z/]+", path) for path in value.split()), value
            if key == "NoNewPrivileges":
                assert value == "yes"


def test_the_second_dropin_goes_beside_the_first_for_every_service_but_one_that_starts_sessions(tmp_path):
    """Never for a name in SESSIONS and never for a socket."""
    d = str(tmp_path)
    others = ("smbd", "shairport-sync", "nqptp", "avahi-daemon")
    files = {f"{u}.service" for u in (*guard.SESSIONS, *others)} | {"qbittorrent-nox@.service"}
    p = guard.plan([*guard.SESSIONS, *others], files, {"ssh.socket", "smbd.socket"}, {}, NET, GW, d)
    kept = {
        os.path.relpath(x, d).split(".service.d/")[0]: text for x, text in p.writes.items() if KEPT in text
    }
    assert sorted(kept) == sorted((*others, "qbittorrent-nox@"))
    assert all(x.endswith(f".service.d/{guard.KEPT_OUT}") for x in p.writes if KEPT in p.writes[x])
    assert all(os.path.join(d, f"{u}.service.d", guard.DROPIN) in p.writes for u in guard.SESSIONS)
    assert os.path.join(d, "smbd.socket.d", guard.DROPIN) in p.writes
    assert not any(x.startswith(os.path.join(d, "smbd.socket.d", guard.KEPT_OUT)) for x in p.writes)


def test_only_a_torrent_client_that_is_not_root_gets_no_new_privileges(tmp_path):
    """A co-tenant that is not in ALWAYS never gets NoNewPrivileges, whatever user it runs as: the line
    also drops a capability its program file carries (setcap), and that service would stop working at its
    next restart. A plain torrent unit gets it when its User= is not root, the template always (each
    instance runs as the user it is named for), and a torrent unit that runs as root does not."""
    d = str(tmp_path)
    others = ("smbd", "shairport-sync", "nqptp", "avahi-daemon")
    files = {f"{u}.service" for u in (*others, *guard.ALWAYS)}
    users = {"smbd": "", "shairport-sync": "shairport-sync", "nqptp": "nqptp", "avahi-daemon": "avahi"}
    users |= {"qbittorrent-nox": "media", "transmission-daemon": "root"}
    p = guard.plan(others, files, set(), {}, NET, GW, d, users)
    kept = {
        os.path.relpath(x, d).split(".service.d/")[0]: text for x, text in p.writes.items() if KEPT in text
    }
    assert sorted(kept) == sorted((*others, *guard.ALWAYS))
    assert {u for u, text in kept.items() if text.endswith(NNP)} == {"qbittorrent-nox", "qbittorrent-nox@"}
    assert not any("NoNewPrivileges" in kept[u] for u in (*others, "transmission-daemon"))
    for root in ("", "root", "0"):
        assert not guard.gets_no_root("qbittorrent-nox", root)
    assert guard.gets_no_root("transmission-daemon", "debian-transmission")
    unknown = guard.plan([], {"qbittorrent-nox.service"}, set(), {}, NET, GW, d)  # no User= asked: none set
    assert not unknown.writes[os.path.join(d, "qbittorrent-nox.service.d", guard.KEPT_OUT)].endswith(NNP)


def test_users_asks_only_each_installed_plain_torrent_unit_one_at_a_time():
    calls = []

    def run(cmd):
        calls.append(cmd)
        return {"qbittorrent-nox.service": "media\n", "transmission-daemon.service": "\n"}[cmd[-1]]

    files = {"smbd.service", "shairport-sync.service", "qbittorrent-nox@.service", "qbittorrent-nox.service"}
    assert guard.users(files | {"transmission-daemon.service"}, run) == {
        "qbittorrent-nox": "media",
        "transmission-daemon": "",
    }
    assert calls == [
        ["systemctl", "show", "-p", "User", "--value", f"{u}.service"]
        for u in ("qbittorrent-nox", "transmission-daemon")
    ]
    assert guard.users(files - {"qbittorrent-nox.service"}, run) == {}  # the template has no User= to ask


def test_both_dropins_are_written_once_and_go_together(tmp_path):
    """An unchanged file is not rewritten (verify reads its time against the service's start), and a unit
    taken out of the list loses both."""
    d = str(tmp_path)
    p = guard.plan(["smbd"], {"smbd.service"}, set(), {}, NET, GW, d)
    guard.apply(p)
    present = guard.present_dropins(d)
    first, second = (os.path.join(d, "smbd.service.d", name) for name in (guard.DROPIN, guard.KEPT_OUT))
    assert sorted(present) == [first, second] and present[second] == guard.kept_out(False)
    assert stat.S_IMODE(os.stat(second).st_mode) == 0o644
    assert not guard.plan(["smbd"], {"smbd.service"}, set(), present, NET, GW, d).changed
    gone = guard.plan(["none-here"], {"smbd.service"}, set(), present, NET, GW, d)
    assert gone.removes == [first, second] and gone.lines(dry_run=True) == [
        f"would remove {first}",
        f"would remove {second}",
    ]
    guard.apply(gone)
    assert guard.present_dropins(d) == {} and not (tmp_path / "smbd.service.d").exists()


def test_tvgw_guard_names_both_dropins_in_its_dry_run_and_when_it_writes_them(tmp_path, monkeypatch, capsys):
    conf = tmp_path / "tvgw.conf"
    conf.write_text('CO_TENANT_UNITS="smbd xrdp"\n', encoding="utf-8")
    units = tmp_path / "units"

    def run(cmd):
        if "list-unit-files" in cmd:
            return "smbd.service enabled enabled\nxrdp.service enabled enabled\nqbittorrent-nox.service enabled\n"
        return (
            "media\n"
            if cmd == ["systemctl", "show", "-p", "User", "--value", "qbittorrent-nox.service"]
            else ""
        )

    monkeypatch.setattr(guard, "run_cmd", run)
    cmd = ["--conf", str(conf), "guard", "cotenants", "--unit-dir", str(units)]
    paths = [
        f"{units}/{u}.service.d/{name}"
        for u in ("qbittorrent-nox", "smbd")
        for name in (guard.DROPIN, guard.KEPT_OUT)
    ]
    paths.append(f"{units}/xrdp.service.d/{guard.DROPIN}")
    assert cli.main([*cmd, "--dry-run"]) == 0
    assert capsys.readouterr().out == "".join(f"would write {x}\n" for x in paths) and not units.exists()
    assert cli.main(cmd) == 0
    assert capsys.readouterr().out == "".join(f"wrote {x}\n" for x in paths)
    assert (units / "qbittorrent-nox.service.d" / guard.KEPT_OUT).read_text(encoding="utf-8").endswith(NNP)
    assert (units / "smbd.service.d" / guard.KEPT_OUT).read_text(encoding="utf-8") == guard.kept_out(False)
    conf.write_text('CO_TENANT_UNITS="xrdp"\n', encoding="utf-8")
    assert cli.main([*cmd, "--dry-run"]) == 0
    assert capsys.readouterr().out == "".join(f"would remove {x}\n" for x in paths[2:4])
    assert cli.main(cmd) == 0
    assert capsys.readouterr().out == "".join(f"removed {x}\n" for x in paths[2:4])
    assert not (units / "smbd.service.d").exists() and (units / "xrdp.service.d" / guard.DROPIN).exists()


# ---- avahi ----------------------------------------------------------------------------------------

AVAHI = "[server]\n#host-name=foo\nuse-ipv4=yes\n#deny-interfaces=eth1\n\n[wide-area]\nenable-wide-area=yes\n"


def test_avahi_gets_the_tv_port_in_its_server_section_once():
    out = guard.avahi_deny(AVAHI, "eth0")
    assert out.startswith(f"[server]\n{guard.AVAHI_MARK}\ndeny-interfaces=eth0\n#host-name=foo")
    assert "#deny-interfaces=eth1" in out  # the commented example is left alone
    assert guard.avahi_deny(out, "eth0") is None


def test_an_existing_deny_list_keeps_its_entries():
    text = "[server]\ndeny-interfaces=wg0 , docker0\r\n[reflector]\n"
    assert guard.avahi_deny(text, "eth0") == "[server]\ndeny-interfaces=wg0, docker0, eth0\r\n[reflector]\n"
    assert guard.avahi_deny("[server]\ndeny-interfaces = eth0,wg0\n", "eth0") is None
    assert guard.avahi_deny("[wide-area]\nx=1", "eth0") == (
        f"[wide-area]\nx=1\n\n[server]\n{guard.AVAHI_MARK}\ndeny-interfaces=eth0\n"
    )


def test_editing_avahi_keeps_the_mode_and_backs_up_once(tmp_path):
    conf = tmp_path / "avahi-daemon.conf"
    conf.write_text(AVAHI, encoding="utf-8")
    conf.chmod(0o640)
    assert guard.edit_avahi(str(conf), "eth0") is True
    assert (tmp_path / "avahi-daemon.conf.tvgw-backup").read_text(encoding="utf-8") == AVAHI
    assert stat.S_IMODE(conf.stat().st_mode) == 0o640 and "deny-interfaces=eth0" in conf.read_text(
        encoding="utf-8"
    )
    assert guard.edit_avahi(str(conf), "eth0") is False  # nothing to do
    assert guard.edit_avahi(str(conf), "eth1") is True
    assert (tmp_path / "avahi-daemon.conf.tvgw-backup").read_text(
        encoding="utf-8"
    ) == AVAHI  # still the first
    assert guard.edit_avahi(str(tmp_path / "missing.conf"), "eth0") is False
    assert conf.read_text(encoding="utf-8").count("deny-interfaces=") == 2  # the example, and eth1 alone


def test_tvgws_own_avahi_line_follows_tv_if_and_comes_out_when_avahi_is_not_listed():
    """The line under AVAHI_MARK is tvgw's: a TV_IF change replaces the port rather than adding one
    beside it, and taking avahi-daemon out of CO_TENANT_UNITS (tv_if None) takes the line out."""
    ours = guard.avahi_deny(AVAHI, "eth0")
    moved = guard.avahi_deny(ours, "eth1")
    assert moved == ours.replace("deny-interfaces=eth0\n", "deny-interfaces=eth1\n")
    assert guard.avahi_deny(moved, None) == AVAHI and guard.avahi_deny(AVAHI, None) is None
    theirs = "[server]\ndeny-interfaces=wg0\n"  # the owner's own list, eth0 appended: it stays
    assert guard.avahi_deny(guard.avahi_deny(theirs, "eth0"), None) is None


# ---- the CLI install.sh runs ------------------------------------------------------------------------


def test_tvgw_guard_prints_only_what_it_changed(tmp_path, monkeypatch, capsys):
    conf = tmp_path / "tvgw.conf"
    conf.write_text('CO_TENANT_UNITS="smbd avahi-daemon"\nTV_IF=eth1\n', encoding="utf-8")
    units, avahi = tmp_path / "units", tmp_path / "avahi.conf"
    avahi.write_text(AVAHI, encoding="utf-8")
    monkeypatch.setattr(
        guard, "run_cmd", lambda cmd: "smbd.service enabled enabled\n" if "list-unit-files" in cmd else ""
    )
    base = ["--conf", str(conf), "guard"]
    extra = ["--unit-dir", str(units), "--avahi-conf", str(avahi)]
    assert cli.main([*base, "cotenants", "--dry-run", *extra]) == 0
    assert capsys.readouterr().out.startswith("would write ") and not units.exists()
    assert cli.main([*base, "cotenants", *extra]) == 0
    assert capsys.readouterr().out == (
        f"wrote {units}/smbd.service.d/{guard.DROPIN}\nwrote {units}/smbd.service.d/{guard.KEPT_OUT}\n"
    )
    assert cli.main([*base, "cotenants", *extra]) == 0
    assert capsys.readouterr().out == ""  # install.sh daemon-reloads only on output
    assert cli.main([*base, "avahi", *extra]) == 0
    assert capsys.readouterr().out == f"changed {avahi}\n" and "deny-interfaces=eth1" in avahi.read_text(
        encoding="utf-8"
    )
    assert cli.main([*base, "avahi", *extra]) == 0 and capsys.readouterr().out == ""
    conf.write_text('CO_TENANT_UNITS="smbd"\n', encoding="utf-8")
    other = tmp_path / "other.conf"
    other.write_text(AVAHI, encoding="utf-8")
    assert cli.main([*base, "avahi", "--avahi-conf", str(other)]) == 0  # avahi not listed: left alone
    assert other.read_text(encoding="utf-8") == AVAHI and capsys.readouterr().out == ""
    assert cli.main([*base, "avahi", "--dry-run", *extra]) == 0  # tvgw's own line would come out
    assert capsys.readouterr().out == f"would change {avahi}\n" and "deny-interfaces=eth1" in avahi.read_text(
        encoding="utf-8"
    )
    assert cli.main([*base, "avahi", *extra]) == 0
    assert capsys.readouterr().out == f"changed {avahi}\n" and avahi.read_text(encoding="utf-8") == AVAHI


# ---- what verify reads ----------------------------------------------------------------------------

LISTING = rendered()  # stands in for nft's own listing: verify looks for the same spellings
NFT_LISTING = """table inet tvgw_guard {
	chain input {
		type filter hook input priority filter + 10; policy accept;
		counter drop comment "guard: TV may not reach other Pi services"
		ip saddr != { 0.0.0.0, 10.10.10.0/24 } counter drop comment "guard: spoofed source"
		ip daddr != 10.10.10.1 counter drop comment "guard: the gateway address only (weak host)"
	}
	chain forward {
		type filter hook forward priority filter + 10; policy accept;
		counter drop comment "guard: TV never to the LAN"
	}
	chain output {
		type filter hook output priority filter + 10; policy accept;
		counter drop comment "guard: TV API from root only"
	}
}
"""


def present(listing=NFT_LISTING, baseline=""):
    run = lambda cmd: listing if cmd == ["nft", "-s", "list", "table", "inet", "tvgw_guard"] else ""  # noqa: E731
    return verify.guard_present_check(run, lambda path: baseline if path == verify.GUARD_APPLIED else "")


def test_guard_present_needs_the_table_its_three_hooks_and_its_key_rules():
    assert present().ok and present().detail.startswith("no baseline")
    assert present(baseline=NFT_LISTING).ok and present(baseline=NFT_LISTING).detail == ""
    gone = present("")
    assert not gone.ok and "not loaded" in gone.detail
    unhooked = present(NFT_LISTING.replace("hook output priority filter + 10", "hook output priority filter"))
    assert not unhooked.ok and unhooked.detail == "missing: chain output"
    no_api = present(NFT_LISTING.replace("TV API from root only", "x"))
    assert not no_api.ok and '"guard: TV API from root only"' in no_api.detail
    edited = present(baseline=NFT_LISTING + "\n# by hand")
    assert not edited.ok and edited.detail == "differs from what tvgw-guard loaded"


def guard_listing(final: int) -> str:
    rule = {
        "rule": {
            "comment": guard.FINAL_DROP,
            "expr": [{"counter": {"packets": final, "bytes": 0}}, {"drop": None}],
        }
    }
    return json.dumps({"nftables": [{"table": {"name": "tvgw_guard"}}, rule]})


def after_apply(final: int | None) -> str:
    tvgw = json.dumps({"nftables": [{"rule": {"comment": "DoT/DoQ", "expr": [{"counter": {"packets": 9}}]}}]})
    return tvgw + ("\n" + guard_listing(final) if final is not None else "") + "\n"


@pytest.mark.parametrize(
    ("loaded", "now", "base", "warn", "says"),
    [
        (True, 7, 7, False, "nothing past inet tvgw"),
        (True, 9, 7, True, "2 packets inet tvgw accepted"),
        (True, 3, 7, False, "reloaded since"),
        (True, 3, None, False, "no guard counter in the last apply"),
        (False, 40, 7, False, "the guard holds alone (40 dropped)"),
    ],
)
def test_guard_quiet_warns_only_when_the_guard_dropped_what_tvgw_accepted(loaded, now, base, warn, says):
    c = verify.guard_quiet_check(loaded, guard_listing(now), after_apply(base))
    assert c.ok and c.warn is warn and says in c.detail
    assert c.line().startswith("WARN" if warn else "OK  ")
    assert verify.guard_quiet_check(True, "", after_apply(1)).detail == "no guard counter to read"


def shown(units: dict[str, tuple[str, str, str]]) -> str:
    return "\n\n".join(
        f"Id={u}\nLoadState={load}\nActiveState={state}\nIPAddressDeny={deny}"
        for u, (load, state, deny) in units.items()
    )


def cotenants(s, units, instances=""):
    def run(cmd):
        if cmd[:2] == ["systemctl", "list-units"]:
            return instances
        if cmd[:2] == ["systemctl", "show"]:
            return shown(units)
        return ""

    return verify.cotenants_check(s, run)


def test_cotenants_denied_reads_systemds_own_view_of_each_unit():
    s = Settings(co_tenant_units="smbd xrdp ssh")
    ok = cotenants(
        s,
        {
            "smbd.service": ("loaded", "active", "10.10.10.0/24"),
            "xrdp.service": ("loaded", "active", "any"),
            "ssh.service": ("not-found", "inactive", ""),
            "ssh.socket": ("loaded", "inactive", ""),  # installed, not in use: no filter needed
        },
    )
    assert ok.ok and not ok.warn and ok.detail == "smbd.service, xrdp.service"
    bare = cotenants(
        s,
        {
            "smbd.service": ("loaded", "active", "10.10.0.0/16"),
            "xrdp.service": ("loaded", "active", "192.0.2.0/24"),
        },
    )
    assert bare.ok and bare.warn and bare.detail.startswith("no IPAddressDeny=10.10.10.0/24: xrdp.service")
    instance = cotenants(
        s,
        {"qbittorrent-nox@media.service": ("loaded", "active", "")},
        instances="qbittorrent-nox@media.service loaded active running qBittorrent\n",
    )
    assert instance.warn and "qbittorrent-nox@media.service" in instance.detail
    assert cotenants(Settings(co_tenant_units="none"), {}).detail == "no co-tenant installed"


PATHS = "-/var/lib/tvgw -/etc/tvgw -/var/log/tvgw -/opt/AdGuardHome"
BOOT = 1_000_000.0  # the wall time the monotonic clock started
RESTART = "{0} is kept out of the gateway's files only after its next restart: sudo systemctl restart {0}"


def running(unit, sub="running", user="", paths=PATHS, nnp="no", started=5.0):
    """One unit as `systemctl show` prints it, filtered, started `started` seconds after boot."""
    return {
        "Id": unit,
        "LoadState": "loaded",
        "ActiveState": "active",
        "SubState": sub,
        "IPAddressDeny": NET,
        "IPAddressAllow": f"{GW}/32",
        "User": user,
        "InaccessiblePaths": paths,
        "NoNewPrivileges": nnp,
        "ExecMainStartTimestampMonotonic": str(int(started * 1e6)),
    }


def kept(*blocks, written=None, asked=None):
    s = Settings(co_tenant_units="smbd shairport-sync xrdp")
    text = "\n\n".join("\n".join(f"{k}={v}" for k, v in b.items()) for b in blocks)

    def mtime(path):
        (asked if asked is not None else []).append(path)
        return written

    return verify.cotenants_check(
        s, lambda cmd: text if cmd[:2] == ["systemctl", "show"] else "", mtime, BOOT
    )


def test_cotenants_denied_names_each_running_service_not_yet_kept_out_of_tvgws_files():
    """(decision 129) systemd's own view lacks the four paths, or NoNewPrivileges where the drop-in sets
    it, or the drop-in was written after the service started: the restart that puts it in force."""
    ok = kept(
        running("smbd.service"),
        running("shairport-sync.service", user="shairport-sync"),  # not a torrent client: no line wanted
        running("qbittorrent-nox.service", user="media", nnp="yes"),
        running("transmission-daemon.service", user="root"),  # a torrent client as root: no line wanted
    )
    assert ok.ok and not ok.warn
    assert (
        ok.detail
        == "smbd.service, shairport-sync.service, qbittorrent-nox.service, transmission-daemon.service"
    )
    for block in (
        running("smbd.service", paths=""),
        running("smbd.service", paths=PATHS.replace(" -/opt/AdGuardHome", "")),
        running("qbittorrent-nox.service", user="media"),  # a torrent client as an ordinary user, without it
        running("qbittorrent-nox@media.service", user="media"),  # a template's instance
    ):
        c = kept(block)
        assert c.ok and c.warn and c.detail == RESTART.format(block["Id"]), c.detail
    asked = []
    late = kept(
        running("smbd.service"), written=BOOT + 6, asked=asked
    )  # the reload loaded it, the process not
    assert late.warn and late.detail == RESTART.format("smbd.service")
    assert asked == [os.path.join(guard.UNIT_DIR, "smbd.service.d", guard.KEPT_OUT)]
    assert not kept(running("smbd.service"), written=BOOT + 4).warn  # started after it was written
    two = kept(running("smbd.service", paths=""), running("transmission-daemon.service", user="nobody"))
    assert two.detail == "; ".join(RESTART.format(u) for u in ("smbd.service", "transmission-daemon.service"))


def test_cotenants_denied_asks_no_restart_of_a_session_a_stopped_service_or_tvgws_own():
    quiet = kept(
        running("xrdp.service", paths=""),  # it starts sessions: never kept out
        running("smbd.service", sub="dead", paths=""),  # not running: its next start takes the drop-in
        running(verify.WEB_UNIT, paths=""),  # tvgw's own page
        running("shairport-sync.service", paths=PATHS.replace("-", "")),  # the paths without their marks
        running("nqptp.service", paths="", started=0),  # not in the list
    )
    assert quiet.ok and not quiet.warn, quiet.detail


def ss(*rows: tuple[str, int]) -> str:
    """`ss -H -tulpn`: the local address and port, and the process that holds the socket."""
    return "".join(
        f'tcp   LISTEN 0      50     {local}    0.0.0.0:*    users:(("x",pid={pid},fd=5))\n'
        for local, pid in rows
    )


def listeners(rows, cgroups, filtered=""):
    shown = []

    def run(cmd):
        if cmd == ["ss", "-H", "-tulpn"]:
            return ss(*rows)
        if cmd[:2] == ["systemctl", "show"]:
            shown.append(cmd)
            return filtered
        return ""

    files = {f"/proc/{pid}/cgroup": f"0::{path}\n" for pid, path in cgroups.items()}
    return verify.listeners_check(Settings(), run, lambda path: files.get(path, "")), shown


QUIET = {  # pid: (where it listens, its cgroup)
    20: ("0.0.0.0:8443", "/system.slice/tvgw-web.service"),  # tvgw's own
    21: ("0.0.0.0:3000", "/system.slice/AdGuardHome.service"),  # those that serve the TV
    22: ("0.0.0.0%eth0:67", "/system.slice/dnsmasq.service"),
    23: ("[::]:80", "/system.slice/nginx.service"),
    24: ("127.0.0.1:631", "/system.slice/cups.service"),  # loopback
    25: ("[::1]:631", "/system.slice/cups.service"),
    26: ("10.10.10.1:5353", "/system.slice/other.service"),  # GW_IP, the TV side's own address
    27: ("0.0.0.0:445", "/system.slice/smbd.service"),  # a co-tenant cotenants_denied reads
    28: ("*:8080", r"/system.slice/system-qbittorrent\x2dnox.slice/qbittorrent-nox@media.service"),
    29: ("0.0.0.0:7000", "/user.slice/user-1000.slice/session-2.scope"),  # a login's own program
    30: ("0.0.0.0%wlan0:68", "/system.slice/NetworkManager.service"),  # the system's own address clients
    31: ("*:68", "/system.slice/dhcpcd.service"),
    32: ("[::]:546", "/system.slice/systemd-networkd.service"),
}


def test_listeners_is_silent_for_tvgw_the_tvs_services_loopback_gw_ip_the_co_tenants_and_address_clients():
    c, shown = listeners(
        [(local, pid) for pid, (local, _) in QUIET.items()], {p: g for p, (_, g) in QUIET.items()}
    )
    assert (
        c.ok
        and not c.warn
        and c.detail == "no service listens on the home network without a filter against the TV"
    )
    assert shown == []  # no unit to ask about


def test_listeners_names_each_service_on_the_home_network_with_no_filter_of_its_own_and_nothing_else():
    rows = [
        ("0.0.0.0:8999", 10),
        ("[::]:9091", 11),
        ("*:5000", 12),
        ("192.0.2.5%wlan0:68", 13),
        ("0.0.0.0:22", 14),
        ("0.0.0.0:5355", 15),  # a resolver beside the address clients: what the check is for
    ]
    rows += [("[::]:8999", 10)]  # the same service on its second address: named once
    cgroups = {10: "/system.slice/a.service", 11: "/system.slice/b.service", 12: "/system.slice/c.service"}
    cgroups |= {13: "/system.slice/d.service", 14: "/system.slice/e.service"}
    cgroups |= {15: "/system.slice/systemd-resolved.service"}
    own = f"Id=e.service\nIPAddressDeny={NET}\nIPAddressAllow={GW}/32\n\nId=d.service\nIPAddressDeny=\nIPAddressAllow="
    c, shown = listeners(
        rows + [(local, pid) for pid, (local, _) in QUIET.items()],
        cgroups | {p: g for p, (_, g) in QUIET.items()},
        own,
    )
    assert c.ok and c.warn and not c.held
    assert c.detail == "; ".join(
        f"{u} listens on the home network and has no filter against the TV: add it to CO_TENANT_UNITS in"
        " /etc/tvgw/tvgw.conf"
        for u in ("a.service", "b.service", "c.service", "d.service", "systemd-resolved.service")
    )
    for planted in ("8999", "0.0.0.0", "192.0.2", "wlan0", "::"):
        assert planted not in c.detail
    units = ["a.service", "b.service", "c.service", "d.service", "e.service", "systemd-resolved.service"]
    assert shown == [
        ["systemctl", "show", "-p", "Id", "-p", "IPAddressDeny", "-p", "IPAddressAllow", "--", *units]
    ]
    assert verify.FAIL_AFTER["listeners"] == verify.WARN  # a warning, for good


def test_guard_denies_covers_a_supernet_and_any_but_not_a_smaller_prefix():
    assert guard.denies("10.10.10.0/24", "10.10.10.0/24") and guard.denies(
        "10.0.0.0/8 ::1/128", "10.10.10.0/24"
    )
    assert guard.denies("any", "10.10.10.0/24") and not guard.denies("10.10.10.0/25", "10.10.10.0/24")
    assert not guard.denies("", "10.10.10.0/24") and not guard.denies("junk", "10.10.10.0/24")


@pytest.mark.parametrize(
    ("cap", "warn", "says"),
    [
        ("0000000000000000", False, "CapEff 0000000000000000: none"),
        ("0000000000000400", False, "net_bind_service"),
        ("0000000000003000", True, "holds net_admin and net_raw"),
        ("0000000000001000", True, "holds net_admin"),
    ],
)
def test_dnsmasq_caps_decodes_the_running_daemons_mask(cap, warn, says):
    def run(cmd):
        return "77\n" if cmd[-1] == "dnsmasq.service" else ""

    c = verify.dnsmasq_caps_check(
        run, lambda path: f"Name:\tdnsmasq\nCapEff:\t{cap}\n" if path == "/proc/77/status" else ""
    )
    assert c.ok and c.warn is warn and says in c.detail
    down = verify.dnsmasq_caps_check(lambda cmd: "0\n", lambda path: "")
    assert down.ok and down.detail == "dnsmasq is not running"


@pytest.mark.parametrize(
    ("bnd", "warn"),
    [
        ("00000000000004c3", False),  # the drop-in's bounding set
        ("000001ffffffffff", True),  # systemd's default: every capability, so no drop-in
        ("0000000000002000", True),  # net_raw alone
        (None, False),  # no CapBnd line: nothing to judge
    ],
)
def test_dnsmasq_caps_warns_when_the_bounding_set_says_the_drop_in_is_missing(bnd, warn):
    """With dhcp-broadcast and no-ping, CapEff is empty whether or not the drop-in is there; only the
    bounding set tells a drop-in install.sh refused and removed from one in place."""

    def run(cmd):
        return "77\n" if cmd[-1] == "dnsmasq.service" else ""

    status = "Name:\tdnsmasq\nCapEff:\t0000000000000000\n" + (f"CapBnd:\t{bnd}\n" if bnd else "")
    c = verify.dnsmasq_caps_check(run, lambda path: status if path == "/proc/77/status" else "")
    assert c.ok and c.warn is warn and c.detail.startswith("CapEff 0000000000000000: none")
    assert ("the hardening drop-in is not in place" in c.detail) is warn
    assert guard.cap_mask("CapBnd:\t00000000000004c3\n", "CapBnd") == 0x4C3
    assert guard.cap_names(0x4C3) == ["chown", "dac_override", "setgid", "setuid", "net_bind_service"]


def test_cap_names_follow_the_kernels_numbering():
    assert guard.cap_names(1 << 12 | 1 << 13) == ["net_admin", "net_raw"]
    assert guard.cap_names(1 << 40) == ["checkpoint_restore"] and guard.cap_names(1 << 50) == ["cap50"]
    assert (
        guard.cap_eff("CapInh:\t0\nCapEff:\t00000000a80425fb\n") == 0xA80425FB and guard.cap_eff("") is None
    )


def test_a_warning_is_not_a_failure():
    r = verify.Result(checks=[verify.Check("x", True, "d", warn=True), verify.Check("y", True)])
    assert r.ok and r.failures == [] and r.checks[0].line() == "WARN x: d"
