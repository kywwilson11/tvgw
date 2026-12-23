"""(design decision 152) tvgw's read lines in the additions to the system's AppArmor profile for tshark:
install.sh's block and postrm's removal, run here on fixtures, the workflow's rendering of the same file, and
the doctor's warning."""

import shlex
import shutil
import subprocess
from pathlib import Path

import pytest
from conftest import ROOT
from test_container_harness import load_workflow
from test_packaging import INSTALL, SCRIPTS, block, calls, moved, stub

from tvgw import config, doctor

DEPLOY = ROOT / "deploy"
TEMPLATE = (DEPLOY / "apparmor" / "tshark.local").read_text(encoding="utf-8")
BASH = shutil.which("bash")
PCAP = config.Settings().pcap_dir
MADE = "# tvgw made this file."
LOCAL = Path("etc/apparmor.d/local/tshark")


def rendered(pcap: str = PCAP, made: bool = False) -> str:
    text = TEMPLATE.replace("@PCAP_DIR@", pcap)
    return text.replace("\n", f"\n{MADE}\n", 1) if made else text


def system(root: Path, local: str | None = None, profile: bool = True, disabled: bool = False) -> Path:
    aa = root / "etc" / "apparmor.d"
    aa.mkdir(parents=True)
    if profile:
        (aa / "tshark").write_text("profile tshark /usr/bin/tshark {\n}\n", encoding="utf-8")
    if disabled:
        (aa / "disable").mkdir()
        (aa / "disable" / "tshark").touch()
    if local is not None:
        (aa / "local").mkdir()
        (root / LOCAL).write_text(local, encoding="utf-8")
    return root / LOCAL


def in_root(script: str, root: Path) -> str:
    return moved(script, root).replace("/sys/module", f"{root}/sys/module")


def shell(argv: list[str], root: Path, enabled: str = "exit 0", parser: str | None = "exit 0"):
    """`argv` with AppArmor's two tools stubbed, on a PATH that holds the few programs the two scripts run
    and nothing else, so a missing parser is missing wherever this computer keeps its own."""
    stub(root / "bin", "aa-enabled", enabled)
    if parser is not None:
        stub(root / "bin", "apparmor_parser", parser)
    (root / "tools").mkdir(exist_ok=True)
    for name in ("awk", "cat", "cmp", "grep", "install", "rm", "sh"):
        if not (root / "tools" / name).exists():
            (root / "tools" / name).symlink_to(shutil.which(name))
    env = {"PATH": f"{root / 'bin'}:{root / 'tools'}"}
    out = subprocess.run(argv, cwd=DEPLOY, env=env, capture_output=True, text=True, encoding="utf-8")
    assert out.returncode == 0, out.stderr
    return out


def install(root: Path, pcap: str = PCAP, **tools):
    body = in_root(block(INSTALL, "tvgw-apparmor"), root)
    script = f"set -euo pipefail\n{body}tshark_apparmor {shlex.quote(pcap)}\n"
    return shell([BASH, "-c", script], root, **tools)


def remove(root: Path, arg: str = "remove", **tools):
    path = root / "postrm"
    path.write_text(in_root((SCRIPTS / "postrm").read_text(encoding="utf-8"), root), encoding="utf-8")
    for name in ("systemctl", "nmcli", "nginx", "sysctl"):
        stub(root / "bin", name)
    return shell(["sh", str(path), arg], root, **tools)


def reloads(root: Path) -> int:
    return calls(root).count(f"apparmor_parser -r {root}/etc/apparmor.d/tshark")


def test_the_installer_gives_the_lines_for_the_directory_the_hourly_job_reads():
    assert f"\ntshark_apparmor {PCAP}\n" in INSTALL
    rules = [ln.strip() for ln in TEMPLATE.splitlines() if not ln.startswith("#")]
    assert rules == ['"@PCAP_DIR@/" r,', '"@PCAP_DIR@/*" r,'], "read, and nothing else"


def test_a_system_with_no_profile_for_tshark_gets_nothing_and_hears_nothing(tmp_path):
    local = system(tmp_path, profile=False)
    out = install(tmp_path)
    assert not local.parent.exists() and calls(tmp_path) == [] and out.stdout + out.stderr == ""


@pytest.mark.parametrize("pcap", [PCAP, "/srv/a & b/pcap"])
def test_a_missing_additions_file_is_made_with_the_block_and_the_profile_loaded_again(tmp_path, pcap):
    local = system(tmp_path)
    install(tmp_path, pcap)
    assert local.read_text(encoding="utf-8") == rendered(pcap, made=True)
    assert local.stat().st_mode & 0o777 == 0o644 and reloads(tmp_path) == 1
    assert list(local.parent.iterdir()) == [local]


OLD = rendered("/old/pcap")
OWNERS = [
    # (what the file held, what it holds after an install)
    ("/a r,\n", "/a r,\n" + rendered()),
    ("/a r,\n" + OLD + "/b r,\n", "/a r,\n" + rendered() + "/b r,\n"),
    (OLD + "/b r,\n" + OLD, rendered() + "/b r,\n"),
    # a begin with no end is the owner's line: what follows it is never taken for tvgw's
    ("# tvgw begin\n/a r,\n", "# tvgw begin\n/a r,\n" + rendered()),
    ("# tvgw begin\n/a r,\n" + OLD, "# tvgw begin\n/a r,\n" + rendered()),
    (rendered("/old/pcap", made=True), rendered(made=True)),
    ("", rendered()),
]


@pytest.mark.parametrize(("before", "after"), OWNERS)
def test_only_tvgws_block_changes_and_the_file_keeps_its_mode(tmp_path, before, after):
    local = system(tmp_path, local=before)
    local.chmod(0o600)
    install(tmp_path)
    assert local.read_text(encoding="utf-8") == after
    assert local.stat().st_mode & 0o777 == 0o600 and reloads(tmp_path) == 1
    install(tmp_path)
    assert local.read_text(encoding="utf-8") == after and reloads(tmp_path) == 1
    assert list(local.parent.iterdir()) == [local]


@pytest.mark.parametrize(
    ("enabled", "parameter", "disabled", "loaded"),
    [
        ("exit 0", None, False, 1),
        ("exit 1", "Y", False, 1),
        ("exit 1", "N", False, 0),
        ("exit 1", None, False, 0),
        ("exit 0", "Y", True, 0),  # loading a disabled profile would put it back in force
    ],
)
@pytest.mark.parametrize("run", [install, remove])
def test_the_profile_is_loaded_again_only_where_apparmor_is_on_and_holds_it(
    tmp_path, run, enabled, parameter, disabled, loaded
):
    system(tmp_path, local=OLD, disabled=disabled)
    if parameter:
        path = tmp_path / "sys" / "module" / "apparmor" / "parameters" / "enabled"
        path.parent.mkdir(parents=True)
        path.write_text(f"{parameter}\n", encoding="utf-8")
    run(tmp_path, enabled=enabled)
    assert reloads(tmp_path) == loaded


@pytest.mark.parametrize("run", [install, remove])
def test_a_parser_that_is_missing_or_fails_stops_nothing_and_a_failure_names_the_command(tmp_path, run):
    system(tmp_path / "missing", local=OLD)
    assert run(tmp_path / "missing", parser=None).stderr.count("apparmor_parser") == 0
    system(tmp_path / "failing", local=OLD)
    err = run(tmp_path / "failing", parser="exit 1").stderr
    assert f"run: sudo apparmor_parser -r {tmp_path}/failing/etc/apparmor.d/tshark" in err


REMOVED = [
    # (what the file held, what removal leaves of it; None: no file)
    (rendered(made=True), None),
    (rendered(made=True) + "/b r,\n", "/b r,\n"),
    (rendered(), ""),
    ("/a r,\n" + rendered() + "/b r,\n", "/a r,\n/b r,\n"),
    ("# tvgw begin\n/a r,\n" + rendered(), "# tvgw begin\n/a r,\n"),
]


@pytest.mark.parametrize("arg", ["remove", "purge"])
@pytest.mark.parametrize(("before", "after"), REMOVED)
def test_removing_the_package_takes_the_block_and_only_a_file_tvgw_made_and_emptied(
    tmp_path, arg, before, after
):
    local = system(tmp_path, local=before)
    local.chmod(0o600)
    remove(tmp_path, arg)
    left = local.read_text(encoding="utf-8") if local.exists() else None
    assert left == after and reloads(tmp_path) == 1
    assert list(local.parent.iterdir()) == ([] if after is None else [local])
    assert after is None or local.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(("local", "profile"), [("/a r,\n", True), (None, True), (rendered(), False)])
def test_removal_loads_nothing_where_there_is_no_block_or_no_profile(tmp_path, local, profile):
    path = system(tmp_path, local=local, profile=profile)
    remove(tmp_path)
    assert reloads(tmp_path) == 0
    assert local != "/a r,\n" or path.read_text(encoding="utf-8") == local


def test_the_workflow_gives_the_runner_the_block_the_installer_writes(tmp_path):
    (job,) = load_workflow()["jobs"].values()
    (line,) = (ln for s in job["steps"] for ln in s.get("run", "").splitlines() if ln.startswith("sed "))
    render, _ = line.split(" | sudo tee ")
    out = subprocess.run(render, shell=True, cwd=ROOT, capture_output=True, text=True, check=True)
    local = system(tmp_path)
    install(tmp_path)
    assert out.stdout == local.read_text(encoding="utf-8").replace(f"{MADE}\n", "")


ENFORCED = "nvidia_modprobe (enforce)\ntshark (enforce)\n"


@pytest.mark.parametrize(
    ("profiles", "local", "warns"),
    [
        (ENFORCED, None, True),
        (ENFORCED, "/a r,\n", True),
        (ENFORCED, OLD, True),
        (ENFORCED, f'{OLD}  "{PCAP}/*" r,\n', True),
        (ENFORCED, f'  "{PCAP}/*" r,\n', True),  # the line outside tvgw's block is not tvgw's block
        (ENFORCED, "/a r,\n" + rendered(made=True) + "/b r,\n", False),
        ("tshark (complain)\ntshark//dumpcap (enforce)\n", None, False),
        (None, None, False),
    ],
)
def test_the_doctor_warns_where_an_enforced_profile_lacks_the_captures_lines(
    tmp_path, profiles, local, warns
):
    for name, text in (("profiles", profiles), ("local", local)):
        if text is not None:
            (tmp_path / name).write_text(text, encoding="utf-8")
    notes = doctor.apparmor_notes(PCAP, str(tmp_path / "profiles"), str(tmp_path / "local"))
    assert notes == ([doctor.APPARMOR_NOTE.format(PCAP)] if warns else [])


def test_the_doctor_says_nothing_of_an_additions_file_it_cannot_read(tmp_path):
    (tmp_path / "profiles").write_text(ENFORCED, encoding="utf-8")
    assert doctor.apparmor_notes(PCAP, str(tmp_path / "profiles"), str(tmp_path)) == []


def test_the_doctors_notes_ask_about_the_settings_capture_directory(monkeypatch, tmp_path, lg):
    monkeypatch.setattr(doctor, "apparmor_notes", lambda pcap_dir: [f"asked {pcap_dir}"])
    env = doctor.live_env(config.Settings(pcap_dir="/srv/pcap"), lg, str(tmp_path / "tvgw.conf"))
    assert "asked /srv/pcap" in env.notes()
