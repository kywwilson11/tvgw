"""install.sh's way to run the firewall's apply under its unit's sandbox, and out of it (design decision 164), run
for real against fakes of systemctl, journalctl and tvgw-apply, its paths moved under tmp_path. Every install runs
the apply under tvgw.service, so a sandbox line that stops it on some computer shows then and not at the next
start, and the unit loses its sandbox until the next version instead of the TV its internet."""

import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field

import pytest
from conftest import ROOT

DEPLOY = ROOT / "deploy"
INSTALL = (DEPLOY / "install.sh").read_text(encoding="utf-8")
SHIPPED = (DEPLOY / "systemd" / "unconfined.conf").read_text(encoding="utf-8")
BASH = shutil.which("bash")
pytestmark = pytest.mark.skipif(BASH is None, reason="needs bash")

BLOCK = INSTALL[INSTALL.index("# ---- (confined) begin") : INSTALL.index("# ---- (confined) end ----")]

# tvgw.service is active while $STATE/active exists. Its start and its reload run the apply, which leaves with
# $UNDER under the sandbox and with $BARE where the drop-in took it out; run directly it leaves with $APPLY. systemd
# takes 3 as a success, and a run that leaves with "timeout" is one systemd stopped at the unit's limit
SYSTEMCTL = r"""#!/bin/sh
echo "systemctl $*" >>"$LOG"
[ "$1" = -q ] && shift
case "$1" in
is-active) [ -e "$STATE/active" ] ;;
restart | reload)
	code=$UNDER
	[ ! -e "$ETC/systemd/system/tvgw.service.d/unconfined.conf" ] || code=$BARE
	echo "$code" >"$STATE/status"
	case $code in 0 | 3) touch "$STATE/active" ;; *) exit 1 ;; esac ;;
show)
	code=$(cat "$STATE/status")
	case "$*" in
	*ExecReload*) echo "ExecReload={ path=/x ; argv[]=/x ; pid=7 ; code=exited ; status=$code/WORDS }" ;;
	*) [ "$code" = timeout ] && echo ReloadResult=timeout || echo ReloadResult=exit-code ;;
	esac ;;
esac
"""
JOURNALCTL = r"""#!/bin/sh
case "$*" in *"-u tvgw.service -t tvgw-apply"*) echo "the apply's own words" ;; *-n*) echo "why it failed" ;; esac
"""
APPLY = '#!/bin/sh\necho "tvgw-apply $*" >>"$LOG"\nexit "$APPLY"\n'
TVGW = '#!/bin/sh\necho "tvgw $VERSION"\n'


@dataclass
class Ran:
    rc: int
    err: str
    calls: list[str]


@dataclass
class Gateway:
    """A computer whose firewall's unit is up (`active`) or not, and whose apply leaves with `under` under the
    sandbox and with `apply` without it; `bare`, where given, is how it leaves under the unit without it."""

    root: os.PathLike
    under: str = "0"
    apply: str = "0"
    bare: str = ""
    active: bool = True
    version: str = "0.9.0"
    dropin: os.PathLike = field(init=False)
    note: os.PathLike = field(init=False)
    held: os.PathLike = field(init=False)

    def __post_init__(self):
        etc, state = self.root / "etc", self.root / "state"
        for made in (etc, state, self.root / "bin"):
            made.mkdir()
        self.dropin = etc / "systemd/system/tvgw.service.d/unconfined.conf"
        self.note, self.held = state / "apply-unconfined", state / "apply-held"

    def install(self) -> Ran:
        """The installer's step, in bash -e as install.sh runs it."""
        bin_dir, state, log = self.root / "bin", self.root / "state", self.root / "calls"
        fakes = {"systemctl": SYSTEMCTL, "journalctl": JOURNALCTL, "tvgw": TVGW, "tvgw-apply": APPLY}
        for name, body in {**fakes, "sync": "#!/bin/sh\n"}.items():
            (bin_dir / name).write_text(body, encoding="utf-8")
            (bin_dir / name).chmod(0o755)
        (state / "active").unlink(missing_ok=True)
        if self.active:
            (state / "active").touch()
        block = (
            BLOCK.replace("/etc/systemd/", f"{self.root}/etc/systemd/")
            .replace("/var/lib/tvgw/", f"{state}/")
            .replace("/usr/local/sbin/", f"{bin_dir}/")
        )
        assert not re.findall(r"(?<![\w./-])/(?:etc|var|usr)/\S*", block.replace(str(self.root), "ROOT"))
        log.write_text("", encoding="utf-8")
        env = {
            **os.environ,
            "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
            **{"LOG": str(log), "STATE": str(state), "ETC": str(self.root / "etc")},
            **{
                "UNDER": self.under,
                "APPLY": self.apply,
                "BARE": self.bare or self.apply,
                "VERSION": self.version,
            },
        }
        call = f"{block}\nrc=0\napply_firewall || rc=$?\nexit $rc"
        out = subprocess.run(
            [BASH, "-euo", "pipefail", "-c", call],
            cwd=DEPLOY,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        return Ran(out.returncode, out.stderr, log.read_text(encoding="utf-8").splitlines())


@pytest.fixture
def gw(tmp_path) -> Gateway:
    return Gateway(tmp_path)


@pytest.mark.parametrize("status", ["0", "3"])
def test_the_apply_runs_under_its_unit_and_its_own_status_comes_back(gw, status):
    """An apply the gateway undid leaves with 3, which systemd takes as a success: the installer must still
    hear of it. What the apply says is printed, as when the installer ran it itself."""
    gw.under = status
    ran = gw.install()
    assert ran.rc == int(status) and "the apply's own words" in ran.err and "WARNING" not in ran.err
    assert "systemctl reload tvgw.service" in ran.calls
    assert not [c for c in ran.calls if c.startswith("tvgw-apply") or "restart" in c]
    assert not gw.dropin.exists() and not gw.note.exists()


def test_a_unit_that_is_not_up_is_started(gw):
    gw.active = False
    ran = gw.install()
    assert ran.rc == 0 and "systemctl restart tvgw.service" in ran.calls
    assert not [c for c in ran.calls if c.startswith("tvgw-apply") or "reload " in c]


@pytest.mark.parametrize("status", ["0", "3"])
@pytest.mark.parametrize("active", [True, False])
def test_a_sandbox_that_stops_the_apply_is_taken_out_and_the_firewall_is_in_force(gw, active, status):
    gw.under, gw.apply, gw.active = "1", status, active
    ran = gw.install()
    assert (
        ran.rc == int(status) and "WARNING: the firewall's apply failed under its unit's sandbox" in ran.err
    )
    assert gw.dropin.read_text(encoding="utf-8") == SHIPPED
    head, *said = gw.note.read_text(encoding="utf-8").splitlines()
    assert re.fullmatch(r"\d+ 0\.9\.0", head) and said == ["why it failed"]
    assert gw.note.stat().st_mode & 0o777 == 0o600
    applied = ran.calls.index("tvgw-apply --retry")  # what the stopped apply was doing, not held back
    assert "systemctl daemon-reload" in ran.calls[applied:]
    # a unit whose start failed is started again without the sandbox; one that was up stays up
    assert ("systemctl restart tvgw.service" in ran.calls[applied:]) is not active


def test_an_apply_that_was_held_back_is_not_forced_by_a_sandbox_that_fails(gw):
    """--retry applies what the gateway undid once more, which is the owner's to ask for."""
    gw.under = "1"
    gw.held.write_text("1793000000 reverted dot x -\n", encoding="utf-8")
    assert "tvgw-apply " in gw.install().calls


def test_an_apply_that_fails_either_way_stops_the_install_and_leaves_the_sandbox(gw):
    gw.under = gw.apply = "2"
    ran = gw.install()
    assert ran.rc == 1 and ran.calls[-1] == "tvgw-apply --retry"
    assert not gw.dropin.exists() and not gw.note.exists() and "sandbox" not in ran.err


def test_an_apply_that_ran_into_the_units_time_limit_says_nothing_of_the_sandbox(gw):
    gw.under = "timeout"
    ran = gw.install()
    assert ran.rc == 0 and "tvgw-apply --retry" in ran.calls and not gw.dropin.exists()


def test_the_sandbox_stays_out_for_this_version_and_is_tried_again_by_the_next(gw):
    gw.under = "1"
    gw.install()
    note = gw.note.read_text(encoding="utf-8")
    ran = gw.install()  # the same version: no second try, and the day it was first taken out stays
    assert ran.rc == 0 and "WARNING" not in ran.err and "tvgw-apply --retry" not in ran.calls
    assert gw.dropin.exists() and gw.note.read_text(encoding="utf-8") == note
    gw.version = "0.10.0"
    ran = gw.install()  # the next one, whose sandbox fails as well
    assert "WARNING" in ran.err and gw.dropin.exists()
    assert gw.note.read_text(encoding="utf-8").split()[1] == "0.10.0"
    gw.version, gw.under = "0.11.0", "0"
    ran = gw.install()
    assert ran.rc == 0 and not gw.dropin.exists() and not gw.note.exists()
    assert ran.calls.index("systemctl daemon-reload") < ran.calls.index("systemctl reload tvgw.service")


@pytest.mark.parametrize(("under", "apply", "rc"), [("2", "2", 1), ("timeout", "0", 0)])
def test_a_sandbox_that_failed_before_stays_out_while_nothing_shows_that_it_works(gw, under, apply, rc):
    """The next version's install took the drop-in out to try again, and its apply failed for a reason of its own:
    left so, the next start of the computer would meet the sandbox that is known to stop the apply."""
    gw.under = "1"
    gw.install()
    note = gw.note.read_text(encoding="utf-8")
    gw.under, gw.apply, gw.version = under, apply, "0.10.0"
    ran = gw.install()
    assert ran.rc == rc and "WARNING" not in ran.err and ran.calls.count("systemctl daemon-reload") == 2
    assert gw.dropin.read_text(encoding="utf-8") == SHIPPED
    assert gw.note.read_text(encoding="utf-8") == note  # so the next install of this version tries once more


def test_a_unit_that_fails_without_its_sandbox_too_is_not_taken_for_one_more_sandbox_fault(gw):
    gw.under = "1"
    gw.install()
    note = gw.note.read_text(encoding="utf-8")
    gw.bare = "1"  # and directly it works
    ran = gw.install()
    assert ran.rc == 0 and "WARNING" not in ran.err and gw.note.read_text(encoding="utf-8") == note


def test_an_apply_that_fails_without_the_sandbox_too_leaves_the_record_of_the_first_time(gw):
    gw.under = "1"
    gw.install()
    note = gw.note.read_text(encoding="utf-8")
    gw.apply = "2"
    assert gw.install().rc == 1 and gw.note.read_text(encoding="utf-8") == note
