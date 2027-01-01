"""The install page, followed on an empty computer (docs/install/README.md): its own commands, in its order,
typed by a user who is not root, and then `tvgw setup` with Enter at every question, which is what the page
promises is enough.

Two things are not as on the page. The source is this checkout, copied where the page clones the released
one, and the TV is the tier's own, cabled where the page says to cable it: no card is written, and no TV's
menus are seen. The TV announces an LG's host name and answers nothing, so setup asks about its brand and
about pairing too. Each test is one part of the page and needs the ones before it."""

from __future__ import annotations

import re
import shlex

import ctr
import pytest
from ctr import GUEST, GW_IP, PI_TV_IF, PI_WAN_IF, TV_MAC

pytestmark = pytest.mark.container

PAGE = (ctr.ROOT / "docs" / "install" / "README.md").read_text(encoding="utf-8")
# `ssh` is how the reader reaches the gateway, and the tests are on it already
COMMANDS = [(folder, line) for folder, line in ctr.page_commands(PAGE) if not line.startswith("ssh ")]
SETUP = next(i for i, (_, line) in enumerate(COMMANDS) if "tvgw setup" in line)


def type_as_owner(gw: ctr.Gateway, folder: str, line: str, through: str = "", timeout: float = 900):
    """One command of the page, in the login shell of the user the reader made; its output is kept."""
    typed = shlex.join(["runuser", "-u", "owner", "--", "bash", "-lc", f"cd {folder} && {line}"])
    out = gw.sh(f"{through} {typed} </dev/null 2>&1", check=False, timeout=timeout)
    gw.keep(
        f"page-{COMMANDS.index((folder, line)) + 1:02}.txt", f"$ {line}\n{out.stdout}exit {out.returncode}\n"
    )
    return out


def test_the_pages_commands_put_tvgw_and_its_filter_on_an_empty_computer(computer):
    for folder, line in COMMANDS[:SETUP]:
        if "git clone" in line:
            computer.copy_source()
            continue
        out = type_as_owner(computer, folder, line)
        assert out.returncode == 0, f"{line}\n{out.stdout[-3000:]}"
    assert "set it up without its wizard" in out.stdout  # the last one is the filter's, and the page says so


def test_setup_with_enter_at_every_question_ends_in_a_gateway_that_holds(computer):
    """What a new owner met: a traceback before the first question, then the template's example router as the
    answer Enter gives."""
    router = ctr.default_gateway(computer.sh("ip -4 route show default").stdout, PI_WAN_IF)
    computer.add_tv(PI_TV_IF, hostname="LGwebOSTV")
    enter = f"python3 -I {GUEST}/enter.py 1500"
    out = type_as_owner(computer, *COMMANDS[SETUP], through=enter, timeout=1600)
    said = out.stdout.replace("\r", "")
    assert out.returncode == 0, said[-5000:]
    assert "\nResult: the gateway holds. All " in said and not re.search(r"^ *FAIL", said, re.M), said[-5000:]
    # a question the page does not prepare its reader for is a fault of the page's
    named = tuple(re.findall(r"`([^`\n]+)`", PAGE))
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


def test_the_tv_reaches_out_through_the_gateway_and_every_check_still_passes(computer):
    """After setup's last step, the page on the phone, which runs once the checks have passed."""
    lease = computer.lease()
    assert (lease["router"], lease["dns"]) == (GW_IP, GW_IP), lease
    opened, said = computer.tv_connects(computer.outside_address())
    assert opened, said
    verdict = ctr.settle(computer.verify, computer.settling(), timeout=600)
    assert verdict.rc == 0, verdict.summary()


def test_the_pages_last_commands_work(computer):
    for folder, line in COMMANDS[SETUP + 1 :]:
        out = type_as_owner(computer, folder, line)
        assert out.returncode == 0, f"{line}\n{out.stdout[-3000:]}"
