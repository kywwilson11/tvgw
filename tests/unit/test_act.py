"""(web) `tvgw act`: the root helper behind the page's two actions, and the page's side of its socket (design
decision 149).

A request goes over a real socketpair to `act.serve`, with a real store and stand-ins for the two actions,
which test_listpause.py and test_localrules.py hold. The kernel's word for the peer is a stand-in too, since
no test runs as the page's user."""

from __future__ import annotations

import dataclasses
import itertools
import json
import os
import pwd
import signal
import socket
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

import pytest
from conftest import NOW, ROOT, UNITS

from tvgw import act, config, db, ledger, listguard, listpause, localrules
from tvgw.config import Settings

PAGE_UID = 990
HOUR, DAY = 3600, 86400
LISTED = "ads.example.net"  # a shared list refused it an hour ago
WHOLE = "doubleclick.net"  # a whole domain of tracking, which `tvgw allow` takes only with --force
LG_LIST, PRO, DOH, OWN_LIST = 72, 48, 1700000001, 1700000002  # AdGuard's ids of the lists it holds
URLS = {
    LG_LIST: "https://adguardteam.github.io/HostlistsRegistry/assets/filter_72.txt",
    PRO: "https://adguardteam.github.io/HostlistsRegistry/assets/filter_48.txt",
    DOH: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/doh.txt",
    OWN_LIST: "https://lists.example/added-by-the-owner.txt",
}
END_ARGV = ["tvgw", "pause", "--end", "--timer"]
BYPASS_HEAD = "[Adblock Plus]\n! Title: encrypted DNS servers\n"


def connection(wait: float) -> tuple[socket.socket, socket.socket]:
    """The caller's end and the helper's. The caller waits `wait` seconds at most for each read, so a reply
    whose end never comes fails its test and does not hang it."""
    ours, theirs = socket.socketpair()
    ours.settimeout(wait)
    return ours, theirs


@dataclasses.dataclass
class Helper:
    """The helper on one store, and what it asked of the two actions."""

    s: Settings
    prof: object
    asked: list = dataclasses.field(default_factory=list)
    outcome: object = dataclasses.field(default_factory=lambda: listpause.Outcome(listpause.OK, ["Done."]))

    def store(self):
        return db.connect(self.s.db_path)

    def answer(self, line: bytes) -> tuple[str, list[str]]:
        """What the caller of one connection reads, whole, after sending `line`."""
        ours, theirs = connection(wait=1)  # the reply is there once serve() has returned
        with ours, theirs:
            ours.sendall(line)
            ours.shutdown(socket.SHUT_WR)
            act.serve(theirs, self.s, self.prof, END_ARGV)
            word, *lines = ours.makefile(encoding="utf-8").read().splitlines()
        return word, lines

    def taken(self, *actions: tuple[float, str]) -> None:
        with self.store() as conn:
            db.set_meta(conn, act.META_KEY, json.dumps(actions))

    def counted(self) -> list:
        return json.loads(db.get_meta(self.store(), act.META_KEY) or "[]")

    def rules(self, *lines: str) -> None:
        """The owner's rules file, holding `lines`."""
        with open(self.s.local_rules, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")

    def adguard(self, *on: int) -> None:
        """AdGuard Home's settings, with the lists of `on` switched on."""
        lists = [{"id": i, "name": f"list {i}", "url": url, "enabled": i in on} for i, url in URLS.items()]
        Path(self.s.adguard_yaml).write_text(json.dumps({"filters": lists}), encoding="utf-8")

    @property
    def bypass(self) -> Path:
        """The file AdGuard Home keeps its list of encrypted-DNS servers in."""
        return Path(self.s.adguard_querylog).parent / "filters" / f"{DOH}.txt"

    def offered(self) -> list[tuple[str, str]]:
        return [(o.name, o.why) for o in act.offers(self.store(), NOW, self.s, self.prof)]


def scanned(conn, ids: tuple[int, ...] = tuple(URLS)) -> None:
    """What the hourly scan recorded of the lists AdGuard Home has on."""
    lists = [{"id": i, "name": f"list {i}", "url": URLS[i], "state": "ok"} for i in ids]
    db.set_meta(conn, listguard.META_KEY, json.dumps({"t": NOW - HOUR, "lists": lists}))


def looked_up(conn, name: str, t: float = NOW - HOUR, blocked: int = 1, filter_id: int | None = PRO) -> None:
    conn.execute(
        "INSERT INTO dns(t, qname, qtype, blocked, filter_id) VALUES (?, ?, 'A', ?, ?)",
        (t, name, blocked, filter_id),
    )


def paused(conn, ended: float | None = NOW - 60, reached: tuple[str, ...] = ()) -> None:
    p = listpause.Pause(
        NOW - 600, NOW + 300, 15, (("Pro", "https://lists.example/pro"),), ended, None, reached
    )
    db.set_meta(conn, listpause.META_KEY, p.as_json())


@pytest.fixture
def helper(tmp_path, lg, monkeypatch) -> Helper:
    s = Settings(
        web="on",
        web_actions="on",
        db_path=str(tmp_path / "tvgw.db"),
        state_dir=str(tmp_path),
        local_rules=str(tmp_path / "local.rules"),
        auto_rules=str(tmp_path / "auto.rules"),
        adguard_yaml=str(tmp_path / "AdGuardHome.yaml"),
        adguard_querylog=str(tmp_path / "data" / "querylog.json"),
    )
    h = Helper(s, lg)
    h.adguard(*URLS)
    h.bypass.parent.mkdir(parents=True)
    h.bypass.write_text(f"{BYPASS_HEAD}||resolver.example^\n", encoding="utf-8")

    def recorder(verb):
        def action(s, prof, *args, **kw):
            h.asked.append((verb, *args, kw))
            if isinstance(h.outcome, Exception):
                raise h.outcome
            return h.outcome

        return action

    monkeypatch.setattr(listpause, "start", recorder("pause"))
    monkeypatch.setattr(localrules, "allow", recorder("allow"))
    monkeypatch.setattr(act, "peer_uid", lambda conn: PAGE_UID)
    monkeypatch.setattr(
        pwd, "getpwnam", lambda name: types.SimpleNamespace(pw_uid={"tvgw-web": PAGE_UID}[name])
    )
    with h.store() as conn:
        scanned(conn)
        looked_up(conn, LISTED)
        looked_up(conn, WHOLE)
    return h


# ---- the two requests ----------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("line", "asked"),
    [
        (b"pause\n", ("pause", 15, {"argv": END_ARGV})),
        (f"allow {LISTED}\n".encode(), ("allow", LISTED, "from the page", {})),
    ],
)
def test_a_request_does_what_its_command_does_is_counted_and_is_one_line_in_the_journal(
    helper, capsys, line, asked
):
    """The minutes are the helper's, and `--force` is never passed."""
    assert helper.answer(line) == ("ok", ["Done."])
    assert helper.asked == [asked]
    assert helper.counted() == [[NOW, asked[0]]]
    assert capsys.readouterr().err == f"tvgw act: {line.decode().strip()}: ok\n"


@pytest.mark.parametrize(
    "line",
    [
        b"",
        b"\n",
        b"pause",  # no newline: the caller went away in the middle of it
        b"PAUSE\n",
        b" pause\n",
        b"pause \n",
        b"pause 60\n",
        b"pause\r\n",
        b"pause\npause\n",
        b"allow\n",
        b"allow \n",
        b"allow  ads.example.net\n",
        b"allow ads.example.net now\n",
        b"allow ads.example.net --force\n",
        b"allow ADS.example.net\n",
        b"allow ads.example.net/x\n",
        b"allow *.example.net\n",
        "allow \u0430ds.example.net\n".encode(),  # a Cyrillic letter
        b"allow \xff.example.net\n",
        b"allow " + b"a" * 254 + b"\n",
        b"allow " + b"a" * 5000 + b"\n",
        b"block ads.example.net\n",
    ],
)
def test_anything_but_the_two_requests_is_refused_and_does_nothing(helper, capsys, line):
    word, lines = helper.answer(line)
    assert (word, lines) == ("refused", ["The gateway takes `pause` or `allow <name>`, and nothing else."])
    assert helper.asked == [] and helper.counted() == []
    said = capsys.readouterr().err
    assert said.startswith("tvgw act: not a request: ") and said.endswith(": refused\n")
    assert said.count("\n") == 1 and len(said) < 400


def test_a_caller_that_sends_nothing_is_let_go(helper, monkeypatch):
    """It holds the one connection the socket gives, so its time to send a line is bounded."""
    monkeypatch.setattr(act, "READ_WAIT", 0.05)
    ours, theirs = connection(wait=1)
    with ours, theirs:
        assert act.serve(theirs, helper.s, helper.prof, END_ARGV).word == "refused"


def test_a_caller_that_stays_on_the_line_is_not_waited_for_once_it_is_answered(helper):
    """The helper reads what is left of the request before it closes, and nothing more can come."""
    ours, theirs = connection(wait=1)
    with ours, theirs:
        ours.sendall(b"pause\nand more")
        began = time.monotonic()
        assert act.serve(theirs, helper.s, helper.prof, END_ARGV).word == "refused"
        assert time.monotonic() - began < act.READ_WAIT / 2


def test_a_caller_that_sends_a_byte_at_a_time_has_10_seconds_for_all_of_them(monkeypatch):
    """The time is the line's, not each read's: here every byte takes 4 seconds."""
    waits = []

    def recv(n):
        if waits[-1] < 1:
            raise TimeoutError
        return b"x"

    clock = itertools.count(0, 4)
    monkeypatch.setattr(act, "time", types.SimpleNamespace(monotonic=lambda: next(clock)))
    assert act._read_line(types.SimpleNamespace(settimeout=waits.append, recv=recv)) == b"xx"
    assert waits == [6, 2, 0.001]


# ---- who asks ------------------------------------------------------------------------------------------
@pytest.mark.parametrize("uid", [0, PAGE_UID + 1, OSError("not this kernel")])
def test_any_caller_but_the_pages_user_is_refused_root_included(helper, monkeypatch, capsys, uid):
    def peer(conn):
        if isinstance(uid, OSError):
            raise uid
        return uid

    monkeypatch.setattr(act, "peer_uid", peer)
    assert helper.answer(b"pause\n") == ("refused", ["Only the gateway's page (tvgw-web) may ask this."])
    assert helper.asked == [] and helper.counted() == []
    assert capsys.readouterr().err == "tvgw act: a caller that is not tvgw-web: refused\n"


def test_with_no_such_user_on_the_computer_nobody_is_answered(helper, monkeypatch):
    monkeypatch.setattr(act, "USER", "tvgw-gone")
    assert helper.answer(b"pause\n")[0] == "refused" and helper.asked == []


def test_the_peers_user_is_the_second_field_of_the_kernels_word():
    asked = []

    def getsockopt(*args):
        asked.append(args)
        return act.UCRED.pack(4321, PAGE_UID, PAGE_UID + 1)

    assert act.peer_uid(types.SimpleNamespace(getsockopt=getsockopt)) == PAGE_UID
    assert asked == [(socket.SOL_SOCKET, act.SO_PEERCRED, 12)]


@pytest.mark.parametrize(
    ("web", "web_actions", "on"), [("on", "on", True), ("on", "off", False), ("off", "on", False)]
)
def test_the_page_acts_only_with_both_settings_on(helper, web, web_actions, on):
    """The helper reads them too, so `off` counts before the installer has taken the socket away."""
    helper.s = dataclasses.replace(helper.s, web=web, web_actions=web_actions)
    assert act.enabled(helper.s) is on
    assert helper.answer(b"pause\n")[0] == ("ok" if on else "refused")
    assert bool(helper.asked) is on


def test_the_actions_are_off_until_the_settings_file_says_on(tmp_path):
    conf = tmp_path / "tvgw.conf"
    conf.write_text("WEB=on\n")
    assert not act.enabled(config.load(conf))
    conf.write_text("WEB=on\nWEB_ACTIONS=on\n")
    assert act.enabled(config.load(conf))
    conf.write_text("WEB=on\nWEB_ACTIONS=On\n")
    with pytest.raises(ValueError, match=r"WEB_ACTIONS='On' in tvgw\.conf: expected one of off, on"):
        config.load(conf)
    assert "WEB_ACTIONS" in config.writable_keys()


# ---- which names ---------------------------------------------------------------------------------------
def test_the_store_offers_what_the_last_pause_named_then_what_a_list_refused_in_seven_days(helper):
    week = NOW - 7 * DAY
    with helper.store() as conn:
        conn.execute("DELETE FROM dns")
        for name, t, blocked, filter_id in (
            ("edge.example.net", week, 1, 48),
            ("old.example.net", week - 1, 1, 48),
            ("newest.example.net", NOW - 5, 1, 72),
            ("newest.example.net", week, 1, 72),
            ("answered.example.net", NOW - 5, 0, 48),
            ("own-rule.example.net", NOW - 5, 1, 0),
            ("no-rule.example.net", NOW - 5, 1, None),
            ("printer.lan", NOW - 5, 1, 48),
            ("t-1-0123456789.example.net", NOW - 5, 1, 48),  # a title's tag (NAME_HMAC)
            ("both.example.net", NOW - 9, 1, 48),
        ):
            looked_up(conn, name, t, blocked, filter_id)
        paused(conn, reached=("second.example.net", "both.example.net", "<title>.example.net"))
        before = list(conn.iterdump())
        assert [(o.name, o.why) for o in act.offers(conn, NOW, helper.s, helper.prof)] == [
            ("second.example.net", act.BY_PAUSE),
            ("both.example.net", act.BY_PAUSE),
            ("newest.example.net", act.BY_LIST),
            ("edge.example.net", act.BY_LIST),
        ]
        act.left(conn, NOW)
        assert list(conn.iterdump()) == before  # both only read


def blocked_itself(h: Helper, name: str, day: float = NOW) -> None:
    localrules.add_machine_rule(h.s.auto_rules, f"||{name}^", "It reports viewing.", day)


def test_a_name_the_gateway_blocked_by_itself_is_offered_with_its_day_and_its_allow_goes_through(helper):
    blocked_itself(helper, "beacon.example.net")
    with open(helper.s.auto_rules, "a", encoding="utf-8") as fh:
        fh.write(
            "||noteless.example.net^\n@@||allowed.example.net^\n! 2026-10-01 taken back: back.example.net\n"
        )
    assert helper.offered()[:2] == [
        ("beacon.example.net", "The gateway blocked it on its own on 2026-10-26."),
        ("noteless.example.net", "The gateway blocked it on its own."),
    ]
    assert not {"allowed.example.net", "back.example.net"} & {name for name, _ in helper.offered()}
    assert helper.answer(b"allow beacon.example.net\n")[0] == "ok"
    assert helper.asked == [("allow", "beacon.example.net", act.REASON, {})]


@pytest.mark.parametrize(
    ("name", "near", "why"),
    [
        ("beacons.example", None, "is a whole domain, which the page never allows"),
        ("dns.resolver.example", None, "is on the shared list of encrypted lookup services"),
        ("beacon.example.net", "sub.beacon.example.net", "is not a name the page may allow"),
        ("beacon.example.net", "||sub.beacon.example.net^", "is blocked by your own rules"),
    ],
)
def test_a_block_of_the_gateways_own_loosens_nothing_else_the_helper_refuses(helper, name, near, why):
    """A whole domain, a name on the bypass list, one another list refuses under it, and one the owner blocks."""
    blocked_itself(helper, name)
    if near is not None and near.startswith("||"):
        helper.rules(near)
    elif near is not None:
        with helper.store() as conn:
            scanned(conn)
            looked_up(conn, near, filter_id=OWN_LIST)
    word, (said,) = helper.answer(f"allow {name}\n".encode())
    assert word == "refused" and why in said and helper.asked == []


def test_while_the_gateways_own_blocks_cannot_be_read_nothing_is_offered(helper):
    Path(helper.s.auto_rules).mkdir()
    assert helper.offered() == []


def test_an_empty_store_offers_nothing(tmp_path, helper):
    assert act.offers(db.connect(str(tmp_path / "new.db")), NOW, helper.s, helper.prof) == ()


@pytest.mark.parametrize(
    ("lists", "offered"),
    [
        ((PRO,), True),
        ((LG_LIST,), True),
        ((DOH,), False),
        ((OWN_LIST,), False),
        ((PRO, DOH), False),  # the bypass list refuses it too: an allow would lift that as well
        ((4711,), False),  # a list the scan does not know
        ((PRO, 4711), True),
    ],
)
@pytest.mark.parametrize("reached", [False, True], ids=["refused only", "reached during the pause"])
def test_only_what_the_tracker_lists_refuse_is_offered_or_allowed(helper, lists, offered, reached):
    """Any list's refusal once offered its name, so `allow` of an encrypted-DNS server was done."""
    name = "edge.example.org"
    with helper.store() as conn:
        for list_id in lists:
            looked_up(conn, name, filter_id=list_id)
        paused(conn, reached=(name,) if reached else ())
    offered = offered or (reached and not {DOH, OWN_LIST} & set(lists))
    assert (name in dict(helper.offered())) is offered
    assert helper.answer(f"allow {name}\n".encode())[0] == ("ok" if offered else "refused")
    assert bool(helper.asked) is offered


@pytest.mark.parametrize("refused", [f"dns.{LISTED}", LISTED.partition(".")[2]])
def test_a_name_above_or_under_one_another_list_refused_is_not_offered(helper, refused):
    """An allow reaches every name under its own, the encrypted-DNS server there too. And the rule that
    refused a name blocks those under it, which were offered."""
    with helper.store() as conn:
        looked_up(conn, refused, filter_id=DOH)
        looked_up(conn, "beside.example.org")
    assert [name for name, _ in helper.offered()] == ["beside.example.org"]


@pytest.mark.parametrize(
    ("line", "listed"),
    [
        (f"||{LISTED}^", True),
        ("||example.net^", True),
        (f"||doh.{LISTED}^", True),
        (f"0.0.0.0 {LISTED}", True),
        ("||beside.example.net^", False),
    ],
)
def test_a_name_the_bypass_list_holds_is_never_allowed_though_the_store_names_a_tracker_list(
    helper, line, listed
):
    """The store keeps one list for each refusal. A name on both lists whose row names the tracker list was
    offered and allowed, and so the TV could reach an encrypted-DNS server."""
    helper.bypass.write_text(f"{BYPASS_HEAD}||resolver.example^\n{line}\n", encoding="utf-8")
    word, (said, *_) = helper.answer(f"allow {LISTED}\n".encode())
    if listed:
        assert word == "refused" and "is on the shared list of encrypted lookup services" in said
        assert said.endswith(f"On the gateway, sudo tvgw allow {LISTED} does it.")
    assert (word == "refused", not helper.asked, not helper.counted()) == (listed,) * 3


def no_file(h: Helper) -> None:
    h.bypass.unlink()


def no_rule(h: Helper) -> None:
    h.bypass.write_text(BYPASS_HEAD, encoding="utf-8")


def an_unread_rule(h: Helper) -> None:
    h.bypass.write_text("||resolver.example^\n||dns.example^$unknown\n", encoding="utf-8")


def list_off(h: Helper) -> None:
    h.adguard(LG_LIST, PRO)


def half_written(h: Helper) -> None:
    Path(h.s.adguard_yaml).write_text("filters: [", encoding="utf-8")


def no_settings(h: Helper) -> None:
    os.unlink(h.s.adguard_yaml)


def not_text(h: Helper) -> None:
    Path(h.s.adguard_yaml).write_bytes(b"\xff\xfe")


@pytest.mark.parametrize(
    "spoil", [no_file, no_rule, an_unread_rule, list_off, half_written, no_settings, not_text]
)
def test_while_the_bypass_list_cannot_be_judged_no_name_is_allowed(helper, spoil):
    spoil(helper)
    word, (said,) = helper.answer(f"allow {LISTED}\n".encode())
    assert word == "refused" and "could not be checked, so the page allows no name now" in said
    assert said.endswith(f"On the gateway, sudo tvgw allow {LISTED} does it.")
    assert helper.asked == [] and helper.counted() == []
    assert helper.answer(b"pause\n")[0] == "ok"  # which never touches that list


def test_a_list_the_last_scan_found_off_offers_nothing_until_the_next(helper):
    """A scan in the middle of a pause leaves the paused lists out, and an id nothing explains is no
    tracker list's."""
    with helper.store() as conn:
        scanned(conn, (DOH,))
    assert helper.offered() == []


@pytest.mark.parametrize(
    ("name", "rule", "whose"),
    [
        ("homeprv.lgtvcommon.com", "", "the TV's profile"),  # a red line: `$important`
        ("x.homeprv.lgtvcommon.com", "", "the TV's profile"),
        ("telemetry.media.example", "", "the TV's profile"),  # a block without `$important`
        ("us-ad-lgsmartad-com.aws-prd.net", "", "the TV's profile"),  # a regex, a red line
        ("a-panel.media.example", "", "the TV's profile"),  # and one that is none
        (LISTED, f"||{LISTED}^", "your own rules"),
        (LISTED, "||example.net^", "your own rules"),
        (LISTED, f"||deep.{LISTED}^", "your own rules"),
        (LISTED, "||other.example.net^", None),
        (LISTED, f"@@||x.{LISTED}^$important", None),
        (LISTED, "||*.example.net^", None),  # in neither form: AdGuard never gets it
    ],
)
def test_a_name_the_profile_or_the_owner_blocks_now_is_neither_offered_nor_allowed(helper, name, rule, whose):
    """A list refused it on Monday and the owner blocked it on Tuesday: the page's allow on Wednesday once
    deleted the owner's block, or outranked the one above it or the profile's."""
    plain = ("||telemetry.media.example^", r"/^[a-z]-panel\.media\./")  # two blocks of an app's own names
    helper.prof = dataclasses.replace(helper.prof, custom_rules=(*helper.prof.custom_rules, *plain))
    helper.rules(rule)
    with helper.store() as conn:
        looked_up(conn, name)
        paused(conn, reached=(name,))
    assert (name in dict(helper.offered())) is (whose is None)
    word, lines = helper.answer(f"allow {name}\n".encode())
    if whose is None:
        assert word == "ok"
    else:
        said = f"{name}, or a name under it, is blocked by {whose}, which the page never lifts."
        assert (word, lines) == ("refused", [f"{said} On the gateway, sudo tvgw allow {name} does it."])
        assert helper.asked == [] and helper.counted() == []


def test_while_the_owners_rules_cannot_be_read_nothing_is_offered_or_allowed(helper):
    os.mkdir(helper.s.local_rules)
    assert helper.offered() == []
    assert helper.answer(f"allow {LISTED}\n".encode())[0] == "failed"
    assert helper.asked == [] and helper.counted() == []


@pytest.mark.parametrize(
    ("name", "why", "command"),
    [
        ("other.example.net", "is not a name the page may allow", "other.example.net"),
        ("sub.ads.example.net", "is not a name the page may allow", "sub.ads.example.net"),
        (WHOLE, "is blocked by the TV's profile", f"{WHOLE} --force"),
        ("tracker.example", "is a whole domain, which the page never allows", "tracker.example"),
        ("smetrics.com", "is a whole domain, which the page never allows", "smetrics.com"),
    ],
)
def test_a_name_the_page_may_not_allow_is_refused_with_the_command_that_does_it(helper, name, why, command):
    """A whole domain was refused only where the profile knew it for tracking, so most trackers' passed."""
    if "whole domain" in why:
        with helper.store() as conn:
            looked_up(conn, name)
    word, (line,) = helper.answer(f"allow {name}\n".encode())
    assert word == "refused" and why in line
    assert line.endswith(f"On the gateway, sudo tvgw allow {command} does it.")
    assert helper.asked == [] and helper.counted() == []


# ---- the allows that stay --------------------------------------------------------------------------------
def test_the_page_holds_ten_allows_at_one_time_and_the_eleventh_is_refused(helper):
    """Each stays until `tvgw unallow`, so three a day had no total. The owner's own allows and blocks, and
    one of his that took --force, are none of the page's."""
    page = localrules.note("allow", act.REASON, NOW - DAY)
    ten = [line for i in range(10) for line in (page, f"@@||a{i}.example.org^$important")]
    own = [
        localrules.note("allow", "from the page of a book", NOW),
        "@@||b.example.org^$important",
        localrules.note("allow", act.REASON, NOW, forced=True),
        "@@||c.example.org^$important",
        localrules.note("block", act.REASON, NOW),
        "||d.example.org^",
    ]
    helper.rules(*own, *ten[2:])
    assert helper.answer(f"allow {LISTED}\n".encode())[0] == "ok"
    helper.rules(*own, *ten)
    assert helper.answer(f"allow {LISTED}\n".encode()) == (
        "refused",
        [
            "10 names the page allowed are still allowed, and it may hold 10 at most. On the gateway, sudo tvgw"
            " rules --local lists them, and sudo tvgw unallow NAME takes one out."
        ],
    )
    assert len(helper.asked) == len(helper.counted()) == 1


# ---- a stop in the middle --------------------------------------------------------------------------------
@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGHUP, signal.SIGINT])
def test_a_signal_during_an_allow_arrives_after_its_ledger_line(helper, monkeypatch, sig):
    """The apply holds the signals off itself and lets them in as it returns: the unit's stop at its time
    limit then ended the helper with the rule in force and no line that says so."""
    spool, seen = Path(ledger.spool_path(helper.s)), []

    def arrived(*_):
        seen.append(spool.read_text(encoding="utf-8") if spool.exists() else "no ledger line")

    monkeypatch.undo()  # the real localrules.allow, whose own apply is stood in for
    monkeypatch.setattr(act.time, "time", lambda: NOW)
    monkeypatch.setattr(localrules, "_default_apply", lambda *a: lambda: signal.raise_signal(sig))
    old = signal.signal(sig, arrived)
    try:
        reply = act._act(helper.s, helper.prof, "allow", LISTED, END_ARGV, NOW)
        assert not signal.pthread_sigmask(signal.SIG_BLOCK, ()) & {sig}  # and nothing is held off after it
    finally:
        signal.signal(sig, old)
    assert reply.word == "ok" and len(seen) == 1
    assert f"owner\tallow\t{LISTED}" in seen[0]


# ---- how often -----------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("verb", "line", "what"),
    [
        ("pause", b"pause\n", "pauses the lists"),
        ("allow", f"allow {LISTED}\n".encode(), "allows a name"),
    ],
)
def test_the_fourth_in_24_hours_is_refused_until_the_first_is_a_day_old(helper, verb, line, what):
    """The other verb's actions do not count against this one."""
    other = "allow" if verb == "pause" else "pause"
    others = [(NOW - 10, other)] * 2
    helper.taken((NOW - DAY + 60, verb), (NOW - 3600, verb), (NOW - 60, verb), *others)
    assert act.left(helper.store(), NOW) == {verb: 0, other: 1}
    assert helper.answer(line) == (
        "refused",
        [
            f"The page {what} at most 3 times in 24 hours; the next is possible at 10:01. On the gateway, sudo"
            f" tvgw {verb} has no such limit."
        ],
    )
    assert helper.asked == []
    helper.taken((NOW - DAY, verb), (NOW - 3600, verb), (NOW - 60, verb), *others)
    assert act.left(helper.store(), NOW) == {verb: 1, other: 1}
    assert helper.answer(line)[0] == "ok"
    assert [t for t, _ in helper.counted()] == [NOW - 3600, NOW - 60, NOW - 10, NOW - 10, NOW]
    assert helper.answer(line)[0] == "refused"


@pytest.mark.parametrize("row", ["{", "7", "[7]", '[["soon", "pause"]]', "null"])
def test_a_count_that_cannot_be_read_is_none_and_the_next_action_writes_it_whole(helper, row):
    with helper.store() as conn:
        db.set_meta(conn, act.META_KEY, row)
    assert act.left(helper.store(), NOW) == {"pause": 3, "allow": 3}
    assert helper.answer(b"pause\n")[0] == "ok" and helper.counted() == [[NOW, "pause"]]


def test_a_second_pause_is_refused_as_the_command_refuses_it_and_costs_no_turn(helper):
    with helper.store() as conn:
        paused(conn, ended=None)
    word, (line,) = helper.answer(b"pause\n")
    assert word == "refused" and "already paused until 10:05" in line
    assert helper.asked == [] and helper.counted() == []


# ---- the reply -----------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("code", "word"),
    [(listpause.OK, "ok"), (listpause.REFUSED, "failed"), (listpause.DEFERRED, "deferred")],
)
@pytest.mark.parametrize("line", [b"pause\n", f"allow {LISTED}\n".encode()])
def test_the_first_line_says_how_the_action_ended_and_each_try_is_counted(helper, line, code, word):
    helper.outcome = listpause.Outcome(code, ["tvgw: a\x1b[2Jb\nok", "second"])
    assert helper.answer(line) == (word, ["tvgw: a\\x1b[2Jb\\x0aok", "second"])
    assert len(helper.counted()) == 1


def test_an_action_that_breaks_is_a_failed_reply_and_its_traceback_is_the_journals(helper, capsys):
    helper.outcome = RuntimeError("the disk is full")
    word, (line,) = helper.answer(b"pause\n")
    assert word == "failed" and "journalctl" in line and "disk" not in line
    said = capsys.readouterr().err
    assert "RuntimeError: the disk is full" in said and said.endswith("tvgw act: pause: failed\n")
    assert helper.counted() == [[NOW, "pause"]]


def test_a_reply_is_at_most_64_kib_of_whole_lines():
    fits = act._encoded(act.Reply("ok", ("x" * (64 * 1024 - 4),)))
    assert len(fits) == 64 * 1024 and fits.startswith(b"ok\nx")
    assert act._encoded(act.Reply("ok", ("y", "x" * (64 * 1024 - 5), "z"))) == b"ok\ny\n"


# ---- the page's side -----------------------------------------------------------------------------------
def answering(monkeypatch, tmp_path, answer) -> list[bytes]:
    """A helper's stand-in on a socket at `sock`, which hands its one connection to `answer`. The path is
    relative because a UNIX socket's is at most 104 bytes on macOS."""
    monkeypatch.chdir(tmp_path)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind("sock")
    server.listen()

    def run():
        with server, server.accept()[0] as conn:
            answer(conn)

    threading.Thread(target=run, daemon=True).start()


def test_the_page_asks_and_reads_the_whole_answer(monkeypatch, tmp_path):
    got = []

    def answer(conn):
        got.append(conn.recv(100))
        conn.sendall(b"ok\nThe lists are off")
        conn.sendall(" until 10:15 \u2026\nTry the app.\n".encode())

    answering(monkeypatch, tmp_path, answer)
    want = act.Reply("ok", ("The lists are off until 10:15 \u2026", "Try the app."))
    assert act.ask("pause", timeout=30, path="sock") == want
    assert got == [b"pause\n"]


def test_an_answer_is_read_though_the_helper_left_the_request_unread(monkeypatch, tmp_path):
    """Closed with a request it never read, the helper's end resets the connection after its answer."""

    def answer(conn):
        conn.recv(1)
        conn.sendall(b"refused\nNo.\n")

    answering(monkeypatch, tmp_path, answer)
    assert act.ask("pause", timeout=30, path="sock") == act.Reply("refused", ("No.",))


@pytest.mark.parametrize("said", [b"", b"done\n", b"okay\nfine\n"])
def test_a_helper_that_ends_without_one_of_its_words_is_a_failed(monkeypatch, tmp_path, said):
    """It died, or systemd closed a second connection while the first was being answered."""

    def answer(conn):
        conn.recv(100)
        conn.sendall(said)

    answering(monkeypatch, tmp_path, answer)
    assert act.ask("pause", timeout=30, path="sock") == act.Reply("failed", (act.NO_ANSWER,))


def test_a_helper_that_takes_too_long_is_a_failed(monkeypatch, tmp_path):
    done = threading.Event()
    answering(monkeypatch, tmp_path, lambda conn: done.wait(30))
    assert act.ask("pause", timeout=0.05, path="sock") == act.Reply("failed", (act.TOO_SLOW,))
    done.set()


def test_a_helper_that_is_not_there_or_does_not_listen_is_a_failed(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    failed = act.Reply("failed", (act.NO_HELPER,))
    assert act.ask("pause", path="sock") == failed
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as bound:
        bound.bind("sock")
        assert act.ask("pause", path="sock") == failed


# ---- as its unit starts it -------------------------------------------------------------------------------
def tvgw_act(stdin, code: str | None = None) -> subprocess.Popen:
    argv = ["-c", code] if code else ["-m", "tvgw", "--conf", os.devnull, "act"]
    return subprocess.Popen(
        [sys.executable, *argv],
        stdin=stdin,
        stdout=stdin if isinstance(stdin, socket.socket) else subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={**os.environ, "PYTHONPATH": str(ROOT / "src"), "PYTHONUTF8": "1"},
        text=True,
    )


def test_started_by_anything_but_its_socket_it_refuses_and_exits_1():
    p = tvgw_act(subprocess.DEVNULL)
    out, err = p.communicate(timeout=60)
    assert p.returncode == 1 and out.startswith("refused\n")
    assert err == "tvgw act: not started by its socket: refused\n"


@pytest.mark.parametrize("line", [b"pause\n", b"x" * 5000], ids=["a request", "more than a request"])
def test_the_command_answers_its_connection_and_refuses_whoever_runs_these_tests(line):
    """A caller refused for who it is has its line unread, and Linux resets a connection closed on unread
    bytes: the caller lost the reply that said why."""
    ours, theirs = connection(wait=60)
    with ours:
        ours.sendall(line)
        with theirs:
            p = tvgw_act(theirs)
        said = ours.makefile(encoding="utf-8").read()
    err = p.communicate(timeout=60)[1]
    assert said == "refused\nOnly the gateway's page (tvgw-web) may ask this.\n"
    assert p.returncode == 0 and err == "tvgw act: a caller that is not tvgw-web: refused\n"


def test_only_the_reply_reaches_the_caller_whatever_the_action_prints():
    """The connection is standard output too, and a line an action or one of its commands prints there would
    be read as the reply's first word."""
    noisy = (
        "import subprocess, sys; from tvgw import act\n"
        "def serve(conn, *a):\n"
        "    print('noise'); sys.stdout.flush(); subprocess.run(['echo', 'more noise'], check=True)\n"
        "    assert sys.stdin.read() == ''\n"
        "    conn.sendall(b'failed\\n'); return act.Reply('failed', ())\n"
        "act.serve = serve; sys.exit(act.main(None, None, []))"
    )
    ours, theirs = connection(wait=60)
    with ours:
        with theirs:
            p = tvgw_act(theirs, noisy)
        assert ours.makefile().read() == "failed\n"
    assert p.communicate(timeout=60)[1] == "noise\nmore noise\n" and p.returncode == 1


def test_the_page_loads_neither_action_to_ask_for_one():
    code = (
        "import sys; from tvgw import act; act.ask('pause', path='/nonexistent')\n"
        "print([m for m in ('tvgw.listpause', 'tvgw.localrules', 'tvgw.adguardcfg') if m in sys.modules])"
    )
    p = tvgw_act(subprocess.DEVNULL, code)
    assert p.communicate(timeout=60) == ("[]\n", "")


# ---- the units and the installer -------------------------------------------------------------------------
def unit(name: str) -> list[str]:
    return (UNITS / name).read_text(encoding="utf-8").splitlines()


def test_the_socket_is_the_pages_users_alone_one_connection_at_a_time_and_gone_when_stopped():
    lines = unit("tvgw-act.socket")
    for line in (
        f"ListenStream={act.SOCKET}",
        "ExecStartPre=/usr/bin/install -d -o root -g tvgw-web -m 0750 /run/tvgw-act",
        "SocketUser=root",
        f"SocketGroup={act.USER}",
        "SocketMode=0660",
        "DirectoryMode=0750",
        "RemoveOnStop=yes",
        "Accept=yes",
        "MaxConnections=1",
        "TriggerLimitIntervalSec=60",  # a page that floods the helper loses it
        "TriggerLimitBurst=12",
    ):
        assert line in lines, line


def test_the_helper_is_started_with_the_connection_and_reads_no_file_the_page_can_write():
    """The page's unit writes nowhere: its whole system is read-only and it names no path to write, no
    directory of its own and no capability. So nothing the helper reads as root can be the page's word."""
    helper_unit = unit("tvgw-act@.service")
    for line in (
        "ExecStart=/usr/local/bin/tvgw act",
        "Type=oneshot",
        "StandardInput=socket",
        "StandardOutput=socket",
        "StandardError=journal",
        "TimeoutStartSec=3min",
        "CollectMode=inactive-or-failed",
        "ReadWritePaths=/var/lib/tvgw /opt/AdGuardHome /etc/tvgw",
    ):
        assert line in helper_unit, line
    assert not [x for x in helper_unit if x.startswith(("User=", "Group=", "EnvironmentFile="))]
    page = unit("tvgw-web.service")
    assert {"User=tvgw-web", "ProtectSystem=strict", "PrivateTmp=yes", "CapabilityBoundingSet="} <= set(page)
    writes = ("ReadWritePaths=", "StateDirectory=", "RuntimeDirectory=", "CacheDirectory=", "LogsDirectory=")
    assert not [x for x in page if x.startswith((*writes, "ConfigurationDirectory=", "BindPaths="))]
    assert "AF_UNIX" in next(x for x in page if x.startswith("RestrictAddressFamilies="))


@pytest.mark.parametrize(
    ("web", "web_actions", "on"),
    [("on", "on", True), ("on", "off", False), ("off", "on", False), ("on", "", False), ("", "on", False)],
)
def test_the_installer_opens_the_socket_with_both_settings_on_and_takes_it_away_otherwise(
    web, web_actions, on
):
    install = (ROOT / "deploy" / "install.sh").read_text(encoding="utf-8")
    block = install[install.index("# The page's two actions") : install.index("# ---- (web) end")]
    script = f'set -eu\nsystemctl() {{ echo "$*" >&2; }}\nWEB={web}\nWEB_ACTIONS={web_actions}\n{block}'
    ran = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True).stderr
    if on:
        assert ran.splitlines() == ["enable tvgw-act.socket", "restart tvgw-act.socket"]
    else:
        assert ran == ""  # its output is thrown away: the unit may not be there yet
        assert "\tsystemctl disable --now tvgw-act.socket >/dev/null 2>&1 || true\n" in block


def test_the_package_takes_the_socket_away_before_the_page_and_removes_its_unit():
    prerm, postrm = (
        (ROOT / "packaging" / "scripts" / name).read_text(encoding="utf-8") for name in ("prerm", "postrm")
    )
    stop = "systemctl disable --now {} >/dev/null 2>&1 || true"
    assert 0 < prerm.index(stop.format("tvgw-act.socket")) < prerm.index(stop.format("tvgw-web.service"))
    assert "rm -f /etc/systemd/system/tvgw-*.socket" in postrm
