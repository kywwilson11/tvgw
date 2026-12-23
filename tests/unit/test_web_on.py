"""(web) `tvgw web on` and `tvgw web off` (design decision 153), with stand-ins for the password prompt,
openssl, qrencode and systemctl."""

from __future__ import annotations

import contextlib
import dataclasses
import os
import ssl
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import ROOT

from tvgw import cli, config, setup, web, webauth

PASSWORD = "correct horse battery"
PEM = ssl.DER_cert_to_PEM_cert(b"2" * 64)
NOW = 1_800_000_000.0
UNIT, SOCKET = "tvgw-web.service", "tvgw-act.socket"
ASKED = "May the page also"


class Gateway:
    """A settings file, the page's own files, and what the command ran and said."""

    def __init__(self, tmp: Path, conf: str):
        self.conf = tmp / "tvgw.conf"
        self.conf.write_text(conf, encoding="utf-8")
        self.dropin = tmp / "tvgw-web.service.d" / "not-from-tv.conf"
        self.days_left: float | None = None  # of the certificate on disk; None: it cannot be read
        self.failing: str | None = None  # the systemctl call that fails, as "verb unit"
        self.made, self.ran, self.said, self.questions = [], [], [], []
        self.tmp = tmp

    def settings(self) -> config.Settings:
        return dataclasses.replace(
            config.load(self.conf),
            web_password=str(self.tmp / "web-password"),
            web_cert=str(self.tmp / "web-cert.pem"),
            web_key=str(self.tmp / "web-key.pem"),
        )

    def openssl(self, cmd):
        self.made.append(cmd)
        Path(cmd[cmd.index("-keyout") + 1]).write_text("KEY", encoding="ascii")
        Path(cmd[cmd.index("-out") + 1]).write_text(PEM, encoding="ascii")
        self.days_left = int(cmd[cmd.index("-days") + 1])
        return SimpleNamespace(returncode=0, stderr="")

    def query(self, cmd):
        if self.days_left is None:
            return ""
        end = time.gmtime(NOW + self.days_left * 86400)
        return "notAfter=" + time.strftime("%b %d %H:%M:%S %Y GMT", end)

    def systemctl(self, args):
        self.ran.append(" ".join(args))
        return int(self.ran[-1] == self.failing)

    def on(self, *, tty=True, reply="", **kw) -> int:
        def answer(question):
            self.questions.append(question)
            if isinstance(reply, BaseException):
                raise reply
            return reply

        self.said.clear()
        self.ran.clear()
        kw = {
            "euid": lambda: 0,
            "tty": lambda: tty,
            "reply": answer,
            "ask": lambda prompt: PASSWORD,
            "openssl": self.openssl,
            "query": self.query,
            "systemctl": self.systemctl,
            "qr": lambda url: [f"QR({url})"],
            "find": lambda dev: "192.0.2.5",
            "hostname": lambda: "Gw",
            "gid": lambda: 7,
            "lock": lambda out: contextlib.nullcontext(),
            "dropin_path": str(self.dropin),
            "now": NOW,
            "out": self.said.append,
        } | kw
        return web.switch_on(self.settings(), str(self.conf), **kw)

    def off(self, **kw) -> int:
        self.said.clear()
        self.ran.clear()
        kw = {
            "euid": lambda: 0,
            "systemctl": self.systemctl,
            "lock": lambda out: contextlib.nullcontext(),
            "out": self.said.append,
        } | kw
        return web.switch_off(self.settings(), str(self.conf), **kw)

    @property
    def text(self) -> str:
        return "\n".join(self.said)


@pytest.fixture(autouse=True)
def anyone_may_chown(monkeypatch):
    monkeypatch.setattr(os, "chown", lambda p, u, g: None)


@pytest.fixture()
def gw(tmp_path) -> Gateway:
    return Gateway(tmp_path, "# my gateway\nWEB=off  # the page\nJOURNAL_DAYS=30\n")


HEAD = f"\n{config.ADDED_HEADER}\n"


@pytest.mark.parametrize(
    ("before", "actions", "after"),
    [
        ("# c\nWEB=off  # the page\n", False, "# c\nWEB=on   # the page\n"),
        ("# c\nWEB=off  # the page\n", True, "# c\nWEB=on   # the page\n" + HEAD + "WEB_ACTIONS=on\n"),
        ("# c\n", False, "# c\n" + HEAD + "WEB=on\n"),
        ("WEB=on\nWEB_ACTIONS=on\n", True, "WEB=on\nWEB_ACTIONS=on\n"),
        ("WEB=off\nWEB_ACTIONS=on\n", True, "WEB=on\nWEB_ACTIONS=on\n"),
        ("WEB=off\nWEB_ACTIONS=on\n", False, "WEB=on\nWEB_ACTIONS=off\n"),
    ],
)
def test_on_writes_only_the_keys_that_differ_and_keeps_the_rest_of_the_file(tmp_path, before, actions, after):
    gw = Gateway(tmp_path, before)
    gw.conf.chmod(0o640)
    assert gw.on(actions=actions) == 0
    got = gw.conf.read_text(encoding="utf-8")
    assert got == after
    assert gw.conf.stat().st_mode & 0o777 == 0o640
    wrote = before != after
    assert ("Wrote " in gw.text) is wrote and (" already has " in gw.text) is not wrote


@pytest.mark.parametrize(
    ("had", "kw", "asked", "buttons"),
    [
        (False, {"reply": "y"}, True, True),
        (False, {"reply": " YES "}, True, True),
        (False, {"reply": ""}, True, False),
        (False, {"reply": "n"}, True, False),
        (False, {"reply": "maybe"}, True, False),
        (False, {"reply": EOFError()}, True, False),
        (False, {"tty": False}, False, False),
        (False, {"tty": False, "actions": True}, False, True),
        (False, {"actions": False, "reply": "y"}, False, False),
        # buttons that are on stay on unless the owner says no: a second `web on` takes nothing away
        (True, {"reply": ""}, True, True),
        (True, {"reply": "maybe"}, True, True),
        (True, {"reply": EOFError()}, True, True),
        (True, {"reply": " No "}, True, False),
        (True, {"tty": False}, False, True),
        (True, {"tty": False, "actions": False}, False, False),
    ],
)
def test_the_buttons_are_asked_for_at_a_terminal_only_and_default_to_what_is_set(gw, had, kw, asked, buttons):
    """Before, the question's default was always no, so running `web on` a second time and pressing Enter,
    or running it with no terminal, switched off buttons the owner had switched on."""
    Path(gw.settings().web_password).write_text(webauth.hash_password(PASSWORD), encoding="utf-8")
    if had:
        gw.conf.write_text(gw.conf.read_text(encoding="utf-8") + "WEB_ACTIONS=on\n", encoding="utf-8")
    assert gw.on(**kw) == 0
    mark = "[Y/n] " if had else "[y/N] "
    assert [q.startswith(ASKED) and q.endswith(mark) for q in gw.questions] == [True] * asked
    assert gw.settings().web_actions == ("on" if buttons else "off")
    assert (f"enable --now {SOCKET}" in gw.ran) is buttons
    assert (f"disable --now {SOCKET}" in gw.ran) is not buttons


def test_on_makes_what_is_missing_starts_the_page_and_ends_with_its_address(gw):
    assert gw.on(actions=False) == 0
    s = gw.settings()
    assert webauth.check_password(PASSWORD, webauth.read_hash(s.web_password))
    assert len(gw.made) == 1 and Path(s.web_cert).read_text() == PEM
    assert gw.dropin.read_text() == web.dropin(s) and gw.dropin.stat().st_mode & 0o777 == 0o644
    assert gw.ran == [
        f"try-restart {UNIT}",  # the new password
        f"try-restart {UNIT}",  # the new certificate
        "daemon-reload",
        f"disable --now {SOCKET}",
        f"enable --now {UNIT}",
        f"restart {UNIT}",
    ]
    assert "Made a new certificate for the page, valid until " in gw.text and "It names:" not in gw.text
    end = gw.said[gw.said.index("") + 1 :]
    assert end[0] == "Open the page at: https://192.0.2.5:8443/ or https://gw.local:8443/"
    assert end[1] == f"The certificate's SHA-256 fingerprint: {web.fingerprint(PEM)}"
    assert "Add to Home Screen" in end[3] and end[4:] == ["QR(https://192.0.2.5:8443/)"]
    assert f"Enabled and started: {UNIT}." in gw.said and "home-side wall" not in gw.text


def test_on_twice_changes_nothing_the_second_time_and_off_keeps_the_password_and_certificate(gw):
    assert gw.on(actions=True) == 0
    s = gw.settings()
    kept = [Path(p).read_bytes() for p in (gw.conf, s.web_password, s.web_cert, s.web_key, gw.dropin)]
    assert gw.on(actions=True, tty=False) == 0
    assert gw.ran == ["daemon-reload", f"enable --now {UNIT}", f"enable --now {SOCKET}"]
    assert "A password is set; it is kept." in gw.said and "; it is kept." in gw.said[1]
    assert [Path(p).read_bytes() for p in (gw.conf, s.web_password, s.web_cert, s.web_key, gw.dropin)] == kept
    assert gw.off() == 0
    assert gw.ran == [f"disable --now {UNIT} {SOCKET}"]
    assert gw.settings().web == "off" and gw.settings().web_actions == "on"
    assert "password and certificate are kept" in gw.said[-1]
    assert gw.on(actions=True) == 0 and len(gw.made) == 1 and gw.settings().web == "on"
    assert [Path(p).read_bytes() for p in (s.web_password, s.web_cert, s.web_key)] == kept[1:4]


def test_a_changed_filter_or_setting_restarts_the_units_that_are_up(gw):
    assert gw.on(actions=True) == 0
    gw.dropin.write_text("old", encoding="utf-8")
    assert gw.on(actions=True) == 0
    assert gw.ran[-4:] == [
        f"enable --now {UNIT}",
        f"restart {UNIT}",
        f"enable --now {SOCKET}",
        f"restart {SOCKET}",
    ]


@pytest.mark.parametrize(
    ("days", "made"), [(None, True), (-1, True), (29.9, True), (30, False), (500, False)]
)
def test_a_certificate_is_made_only_when_none_is_good_for_thirty_days_more(gw, days, made):
    gw.days_left = days
    assert gw.on(actions=False) == 0
    assert len(gw.made) == made
    if made:
        assert gw.days_left == 397  # the life of a certificate made now


@pytest.mark.parametrize(
    ("kw", "code", "why"),
    [
        ({"euid": lambda: 1000}, 1, "run it with sudo: sudo tvgw web on"),
        ({"tty": False}, 2, "run sudo tvgw web password first"),
        ({"ask": lambda prompt: "short"}, 1, "Nothing was changed."),
        ({"openssl": lambda cmd: SimpleNamespace(returncode=1, stderr="boom")}, 1, "openssl failed: boom"),
    ],
)
def test_on_stops_before_the_settings_when_a_step_cannot_be_done(gw, kw, code, why):
    before = gw.conf.read_bytes()
    assert gw.on(**kw) == code
    assert why in gw.said[-1]
    assert gw.conf.read_bytes() == before and not gw.dropin.exists()
    assert not any(c.startswith(("enable", "daemon")) for c in gw.ran)


def test_on_never_makes_a_settings_file_and_off_needs_none(gw):
    gw.conf.unlink()
    assert web.switch_on(config.Settings(), str(gw.conf), euid=lambda: 0, out=gw.said.append) == 1
    assert "run sudo tvgw setup first" in gw.said[-1] and not gw.conf.exists()
    on = config.Settings(web="on")
    assert web.switch_off(on, str(gw.conf), euid=lambda: 0, systemctl=gw.systemctl,
                          lock=lambda out: contextlib.nullcontext(), out=gw.said.append) == 0  # fmt: skip
    assert not gw.conf.exists()


@pytest.mark.parametrize("failing", [f"enable --now {UNIT}", f"restart {UNIT}", f"enable --now {SOCKET}"])
def test_a_unit_that_does_not_start_is_named_and_no_address_is_offered(gw, failing):
    gw.failing = failing
    assert gw.on(actions=True) == 1
    unit = failing.split()[-1]
    assert gw.said[-1] == f"tvgw web on: {unit} did not start; see: journalctl -u {unit}"
    assert "Open the page" not in gw.text


def refused(out):
    raise setup.InstallBusy("another install is running")


@pytest.mark.parametrize("command", ["on", "off"])
def test_nothing_is_written_while_another_install_holds_the_lock(gw, command):
    before = gw.conf.read_bytes()
    assert getattr(gw, command)(lock=refused) == 1
    assert gw.said[-1] == f"tvgw web {command}: another install is running"
    assert gw.conf.read_bytes() == before


@pytest.mark.parametrize("command", ["on", "off"])
@pytest.mark.parametrize("fault", [ValueError("WEB: line 1 is not a plain line"), OSError("read-only")])
def test_a_settings_file_that_cannot_be_written_stops_the_command(gw, monkeypatch, command, fault):
    def save(path, changes):
        raise fault

    monkeypatch.setattr(config, "save_conf", save)
    if command == "off":
        gw.conf.write_text("WEB=on\n", encoding="utf-8")
    assert getattr(gw, command)() == 1
    assert gw.said[-1] == f"{gw.conf} was not written: {fault}"
    assert not any(c.startswith(("enable", "disable")) for c in gw.ran)


def test_off_needs_root_and_says_when_the_units_stay_up(gw):
    assert gw.off(euid=lambda: 1000) == 1 and "sudo tvgw web off" in gw.said[-1] and not gw.ran
    gw.failing = f"disable --now {UNIT} {SOCKET}"
    assert gw.off() == 1 and "did not stop" in gw.said[-1]


@pytest.mark.parametrize(
    ("settings", "find", "open_at", "qr", "also"),
    [
        ("WEB_BIND=loopback\n", "192.0.2.5", "https://127.0.0.1:8443/", False, "needs a tunnel"),
        ("WEB_PORT=9000\n", None, "https://gw.local:9000/", False, "has no IPv4 address yet"),
        ("HOME_WALL=on\n", "192.0.2.5", "https://192.0.2.5:8443/ or", True, "sudo tvgw home try"),
    ],
)
def test_the_end_gives_only_an_address_a_browser_can_open(tmp_path, settings, find, open_at, qr, also):
    gw = Gateway(tmp_path, settings)
    assert gw.on(actions=False, find=lambda dev: find) == 0
    assert f"Open the page at: {open_at}" in gw.text and also in gw.text
    assert ("QR(" in gw.text) is qr


def test_the_address_is_drawn_by_qrencode_when_it_is_installed():
    seen = []

    def run(cmd, **kw):
        seen.append((cmd, kw["timeout"]))
        return subprocess.CompletedProcess(cmd, 0, "top\nbottom\n", "")

    assert web.qr_lines("https://192.0.2.5:8443/", lambda name: f"/usr/bin/{name}", run) == ["top", "bottom"]
    cmd = ["/usr/bin/qrencode", "-t", "ANSIUTF8", "-m", "4", "https://192.0.2.5:8443/"]
    assert seen == [(cmd, web.QR_TIMEOUT)]
    assert "sudo apt install qrencode" in web.qr_lines("u", lambda name: None, run)[0] and len(seen) == 1


@pytest.mark.parametrize("fault", [1, OSError(), subprocess.TimeoutExpired("qrencode", 10)])
def test_a_qrencode_that_fails_or_hangs_costs_one_line(fault):
    def run(cmd, **kw):
        if isinstance(fault, BaseException):
            raise fault
        return subprocess.CompletedProcess(cmd, fault, "half a code", "")

    assert web.qr_lines("u", lambda name: name, run) == [
        "qrencode did not draw the QR code; type the address instead."
    ]


@pytest.mark.parametrize(
    ("argv", "called"),
    [
        (["on"], ("on", None)),
        (["on", "--actions"], ("on", True)),
        (["on", "--no-actions"], ("on", False)),
        (["off"], ("off", None)),
    ],
)
def test_the_command_line_reaches_both_with_the_settings_file_it_was_given(
    tmp_path, monkeypatch, argv, called
):
    seen = []
    monkeypatch.setattr(web, "switch_on", lambda s, conf, actions: seen.append(("on", actions, conf)) or 0)
    monkeypatch.setattr(web, "switch_off", lambda s, conf: seen.append(("off", None, conf)) or 0)
    conf = str(tmp_path / "tvgw.conf")
    assert cli.main(["--conf", conf, "web", *argv]) == 0
    assert seen == [(*called, conf)]


def test_the_filter_is_written_where_the_installer_writes_it():
    assert web.DROPIN in (ROOT / "deploy" / "install.sh").read_text(encoding="utf-8")
