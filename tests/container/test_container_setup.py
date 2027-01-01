"""The install page, followed on an empty computer (docs/install/README.md): its own commands, in its order,
typed by a user who is not root, with Enter at every question of `tvgw setup`, which is what the page promises
is enough.

Three ways there, each on a computer of its own: the page's one line; the same line while the TV's port is
missing, a network adapter not plugged in yet, which stops half way, and then again; and the source checkout of docs/install/advanced.md.

What is not as on the pages. The release is this checkout's own build, served in place of GitHub's
(conftest.py's `release`, bare/usr/local/bin/curl); AdGuard Home's is its real one. The source is this checkout,
copied where the page clones the released one. The TV is the tier's own, cabled where the page says to cable
it: no card is written, and no TV's menus are seen. It announces an LG's host name and answers nothing, so
setup asks about its brand and about pairing too. Each test is one part of the page and needs the ones before
it."""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterator

import ctr
import pytest
from ctr import GUEST, GW_IP, PI_TV_IF, PI_WAN_IF, TV_MAC

pytestmark = pytest.mark.container

PAGE, ADVANCED = (
    (ctr.ROOT / "docs" / "install" / name).read_text(encoding="utf-8")
    for name in ("README.md", "advanced.md")
)
# `ssh` is how the reader reaches the gateway, and the tests are on it already
TYPED = [c for c in ctr.page_commands(PAGE) if not c[1].startswith("ssh ")]
(ONE_LINE,) = [c for c in TYPED if "get.sh" in c[1]]
AFTER = TYPED[TYPED.index(ONE_LINE) + 1 :]
SOURCE = ctr.page_commands(ctr.section(ADVANCED, "## Install from a source checkout").partition("\n### ")[0])


@pytest.fixture(scope="module", params=["one-line", "one-line-before-the-port", "source"])
def way(request) -> str:
    return request.param


@pytest.fixture(scope="module")
def computer(way, new_computer, docker, release) -> Iterator[ctr.Gateway]:
    with new_computer(f"setup-{way}") as gw:
        docker("cp", f"{release}/.", f"{gw.name}:/srv/tvgw-release")
        gw.sh("chmod -R a+rX /srv/tvgw-release")  # the page's user reads it, as anyone reads GitHub's
        yield gw


def type_as_owner(gw: ctr.Gateway, command: tuple[str, str], through: str = "", timeout: float = 900):
    """One command of the page, in the login shell of the user the reader made; its output is kept."""
    folder, line = command
    typed = shlex.join(["runuser", "-u", "owner", "--", "bash", "-lc", f"cd {folder} && {line}"])
    out = gw.sh(f"{through} {typed} </dev/null 2>&1", check=False, timeout=timeout)
    gw.keep_next("page", f"$ {line}\n{out.stdout}exit {out.returncode}\n")
    return out


def package(gw: ctr.Gateway) -> str:
    """dpkg's word on tvgw's package."""
    return gw.sh("dpkg-query -W -f '${db:Status-Status}' tvgw").stdout


def test_enter_at_every_question_ends_in_a_gateway_that_holds(computer, way):
    """What a new owner met: a traceback before the first question, then the template's example router as the
    answer Enter gives, and before both a dozen lines to paste."""
    last = ONE_LINE
    if way == "one-line-before-the-port":
        # a real port without its cable stops the same way; NetworkManager brings a veth up without one
        out = type_as_owner(computer, ONE_LINE)
        assert out.returncode == 1 and package(computer) == "half-configured", out.stdout[-3000:]
        assert out.stdout.rstrip().endswith("run the same command again: it goes on from here"), out.stdout[
            -900:
        ]
    if way == "source":
        *first, last = SOURCE
        for command in first:
            if "git clone" in command[1]:
                computer.copy_source()
                continue
            out = type_as_owner(computer, command)
            assert out.returncode == 0, f"{command[1]}\n{out.stdout[-3000:]}"
    router = ctr.default_gateway(computer.sh("ip -4 route show default").stdout, PI_WAN_IF)
    computer.add_tv(PI_TV_IF, hostname="LGwebOSTV")
    out = type_as_owner(computer, last, through=f"python3 -I {GUEST}/enter.py 2400", timeout=2500)
    said = out.stdout.replace("\r", "")
    assert out.returncode == 0, said[-5000:]
    assert "\nResult: the gateway holds. All " in said and not re.search(r"^ *FAIL", said, re.M), said[-5000:]
    # a question the page does not prepare its reader for is a fault of the page's
    named = tuple(re.findall(r"`([^`\n]+)`", PAGE if last is ONE_LINE else PAGE + ADVANCED))
    asked = ctr.QUESTION.findall(said)
    assert len(asked) > 5 and [q for q in asked if not q.startswith(named)] == []
    conf = dict(re.findall(r"^([A-Z_]+)=([^\s#]*)", computer.read("/etc/tvgw/tvgw.conf"), re.M))
    wrote = {k: conf.get(k) for k in ("TV_MAC", "WAN_IF", "WAN_GW", "WAN_GW_MODE", "WEB")}
    assert wrote == {
        "TV_MAC": TV_MAC,
        "WAN_IF": PI_WAN_IF,
        "WAN_GW": router,
        "WAN_GW_MODE": "auto",
        "WEB": "on",
    }


def test_the_one_line_leaves_a_package_dpkg_calls_whole_and_nothing_of_its_own(computer, way):
    if way == "source":
        pytest.skip("a source install has no package")
    left = "ls -d /usr/sbin/policy-rc.d /opt/.tvgw-adguard /tmp/tvgw-get.* 2>/dev/null"
    assert package(computer) == "installed" and computer.sh(left, check=False).stdout == ""


def test_the_tv_reaches_out_through_the_gateway_and_every_check_still_passes(computer):
    """After setup's last step, the page on the phone, which runs once the checks have passed."""
    lease = computer.lease()
    assert (lease["router"], lease["dns"]) == (GW_IP, GW_IP), lease
    opened, said = computer.tv_connects(computer.outside_address())
    assert opened, said
    verdict = ctr.settle(computer.verify, computer.settling(), timeout=600)
    assert verdict.rc == 0, verdict.summary()


def test_the_pages_last_commands_work(computer):
    for command in AFTER:
        out = type_as_owner(computer, command)
        assert out.returncode == 0, f"{command[1]}\n{out.stdout[-3000:]}"


def test_setup_again_on_a_gateway_that_holds_changes_nothing_and_enter_leaves_it_alone(computer, way):
    if way != "one-line":
        pytest.skip("the same program each way")
    out = type_as_owner(computer, ("~", "sudo tvgw setup"), through=f"python3 -I {GUEST}/enter.py 600")
    assert out.returncode == 0 and "nothing to write" in out.stdout, out.stdout[-3000:]
    assert "the gateway already runs with these settings" in out.stdout
