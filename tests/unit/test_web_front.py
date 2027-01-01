"""(web) The front page's cards, the page's two actions and what a phone's home screen asks for (design
decision 151). The server is test_web.py's, for real on loopback; the root helper, which test_act.py holds, is
a stand-in on a socket of its own that keeps every line it was sent."""

from __future__ import annotations

import ast
import dataclasses
import inspect
import json
import os
import re
import socket
import struct
import threading
import time
import urllib.parse
import zlib
from datetime import datetime
from pathlib import Path

import pytest
from conftest import NOW
from test_act import looked_up, paused, scanned
from test_web import AFTER, EVERY_PAGE, get, request, running, sign_in, site, store  # noqa: F401 (fixtures)

from tvgw import act, db, listpause, privacy, since, status, updates, verify, web, webpages

LISTED = "player.example.org"  # a shared list refused it an hour ago
OWNED = "img.cdn.example.com"  # the same, and the owner's allow of cdn.example.com covers it since
FORCE = "brightline.tv"  # a whole domain of tracking the profile does not block: `tvgw allow` needs --force
PLAIN = "example.org"  # a whole domain nothing knows as tracking: `tvgw allow` takes it without --force
AN_APP = "app.media.example"
HOUR = 3600


class Helper:
    """The root helper's stand-in: every line it got, and what it answers. Its socket's path is relative,
    because a UNIX socket's is at most 104 bytes on macOS."""

    path = "sock"

    def __init__(self):
        self.got: list[bytes] = []
        self.reply, self.wait = b"ok\nDone.\n", 0.0
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(self.path)
        self.server.listen()
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                conn = self.server.accept()[0]
            except OSError:  # the test is over
                return
            with conn:
                conn.settimeout(5)
                self.got.append(conn.recv(1000))
                time.sleep(self.wait)
                conn.sendall(self.reply)


@pytest.fixture
def helper(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    h = Helper()
    yield h
    h.server.close()


@pytest.fixture
def reading(site):  # noqa: F811 (test_web.py's fixture)
    """The page as WEB=on alone serves it."""
    return site


@pytest.fixture
def acting(reading):
    """The page with its actions on, on a store where a shared list refused four names."""
    with db.connect(reading.db_path) as conn:
        scanned(conn)
        for name in (LISTED, OWNED, FORCE, PLAIN):
            looked_up(conn, name)
            conn.execute(
                "INSERT INTO hosts(name, first_seen, last_seen, category, dns_n, last_blocked)"
                " VALUES (?, ?, ?, 'Other', 1, 1)",
                (name, NOW - HOUR, NOW - HOUR),
            )
    return dataclasses.replace(reading, web_actions="on")


@dataclasses.dataclass
class Browser:
    """Someone signed in, with the session's cookie and form token."""

    httpd: object
    session: str
    csrf: str

    def get(self, path: str, method: str = "GET", cookie: str = ""):
        jar = f"{web.SESSION_COOKIE}={self.session}{cookie}"
        return request(self.httpd, method, path, headers={"Cookie": jar})

    def page(self, path: str, cookie: str = "") -> str:
        """The body of a page that is there."""
        code, _, body = self.get(path, cookie=cookie)
        assert code == 200, path
        return body

    def post(self, path: str, form: dict | None = None, headers: dict | None = None):
        body = urllib.parse.urlencode({"csrf": self.csrf, **(form or {})})
        jar = {"Cookie": f"{web.SESSION_COOKIE}={self.session}"}
        return request(self.httpd, "POST", path, body, {**jar, **(headers or {})})


def signed_in(httpd) -> Browser:
    session = sign_in(httpd)[3]
    return Browser(
        httpd, session, re.search(r'name="csrf" value="(.{43})"', get(httpd, "/about", session)[2])[1]
    )


# ---- the two actions -----------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("reply", "title", "color"),
    [
        (b"ok\nThe lists are <off>.\n", "Done", "fine"),
        (b"refused\nThe lists are <off>.\n", "Not done", "doctor"),
        (b"deferred\nThe lists are <off>.\n", "Not yet", "doctor"),
        (b"failed\nThe lists are <off>.\n", "It did not work", "doctor"),
        (b"", "It did not work", "doctor"),  # a helper that died is an answer, never a server error
    ],
)
def test_a_pause_says_first_what_it_lifts_and_shows_the_helpers_own_answer(
    acting, lg, helper, reply, title, color
):
    helper.reply = reply
    with running(acting, lg, wall=NOW, helper=helper.path) as httpd:
        me = signed_in(httpd)
        before = me.page("/pause")
        code, _, after = me.post("/pause", {"minutes": "60", "name": LISTED, "confirm": "yes"})
    for line in listpause.describe(lg, acting, act.PAGE_MINUTES, NOW):
        assert webpages.esc(line.strip()) in before
    assert before.count('action="/pause"') == 1
    assert helper.got == [b"pause\n"]  # whatever else the form held
    assert code == 200 and f"<h1>{title}</h1>" in after and f'class="card status {color}"' in after
    assert ("The lists are &lt;off&gt;." if reply else act.NO_ANSWER) in after and 'href="/"' in after


@pytest.mark.parametrize("confirm", [None, "", "no", "YES"])
def test_a_name_is_allowed_only_after_the_question(acting, lg, helper, confirm):
    form = {"name": LISTED}
    with running(acting, lg, wall=NOW, helper=helper.path) as httpd:
        me = signed_in(httpd)
        code, _, asked = me.post("/allow", form if confirm is None else {**form, "confirm": confirm})
        assert code == 200 and f"Allow {LISTED}?" in asked and act.BY_LIST in asked and helper.got == []
        assert f'name="name" value="{LISTED}"' in asked and 'name="confirm" value="yes"' in asked
        code, _, after = me.post("/allow", {**form, "confirm": "yes"})
    assert code == 200 and "Done." in after and helper.got == [f"allow {LISTED}\n".encode()]


@pytest.mark.parametrize("form", [{}, {"confirm": "yes"}], ids=["asked", "confirmed"])
@pytest.mark.parametrize("verb", [act.PAUSE, act.ALLOW])
def test_a_button_with_no_turn_left_is_answered_from_the_store_and_the_helper_is_not_asked(
    acting, lg, helper, verb, form
):
    """Each press started the helper, and its socket shuts for good at the 13th in a minute: a signed-in
    person could so take both buttons away."""
    with db.connect(acting.db_path) as conn:
        db.set_meta(conn, act.META_KEY, json.dumps([(NOW - 60, verb)] * act.LIMIT))
        why = act.none_left(conn, verb, NOW)
    with running(acting, lg, wall=NOW, helper=helper.path) as httpd:
        me = signed_in(httpd)
        code, _, body = me.post(f"/{verb}", {"name": LISTED, **form})
        assert code == 200 and "<h1>Not done</h1>" in body and webpages.esc(why) in body
        assert "at most 3 times in 24 hours" in why and helper.got == []
        other = act.ALLOW if verb == act.PAUSE else act.PAUSE  # whose turns are its own
        assert "Done." in me.post(f"/{other}", {"name": LISTED, "confirm": "yes"})[2]
    assert len(helper.got) == 1


NOT_NAMES = (
    "", " ", ".", "..", "../sock", f"{LISTED}\n", f"{LISTED}\npause", f"{LISTED}\r\npause", f"{LISTED} x", f" {LISTED}",
    f"{LISTED}\x00", f"{LISTED.upper()}", f"{LISTED}.", f"{LISTED}/", "a" * 300, "café.example.org", "<b>.example.org",
)  # fmt: skip


@pytest.mark.parametrize("name", NOT_NAMES)
def test_what_is_not_a_name_never_reaches_the_helper_even_when_the_store_offers_it(
    acting, lg, helper, monkeypatch, name
):
    monkeypatch.setattr(act, "offers", lambda conn, now, s, prof: (act.Offer(name, act.BY_LIST),))
    with running(acting, lg, wall=NOW, helper=helper.path) as httpd:
        code, _, body = signed_in(httpd).post("/allow", {"name": name, "confirm": "yes"})
    assert code == 404 and helper.got == [] and "<b>.example.org" not in body


@pytest.mark.parametrize(
    "form",
    [{"name": "never.example.org"}, {"name": OWNED}, {"name": FORCE}, {"name": PLAIN}, {}],
    ids=lambda f: f.get("name"),
)
def test_a_name_not_offered_or_that_the_helper_would_refuse_is_not_asked_for(acting, lg, helper, form):
    with running(acting, lg, wall=NOW, helper=helper.path) as httpd:
        assert signed_in(httpd).post("/allow", {**form, "confirm": "yes"})[0] == 404
    assert helper.got == []


@pytest.mark.parametrize("path", ["/pause", "/allow"])
@pytest.mark.parametrize(
    ("form", "headers", "code"),
    [
        ({"csrf": ""}, {}, 403),
        ({"csrf": "B" * 43}, {}, 403),
        ({"csrf": "é" * 43}, {}, 403),
        ({}, {"Origin": "https://evil.example"}, 403),
        ({}, {"Origin": "http://127.0.0.1"}, 403),  # the page's own address, and not over TLS
        ({}, {"Sec-Fetch-Site": "cross-site"}, 403),
        ({}, {"Content-Type": "application/json"}, 415),
        ({}, {"Cookie": ""}, 303),  # signed out
        ({}, {"Cookie": f"{web.SESSION_COOKIE}={'A' * 43}"}, 303),
    ],
)
def test_an_action_takes_only_this_pages_own_form_from_someone_signed_in(
    acting, lg, helper, path, form, headers, code
):
    with running(acting, lg, wall=NOW, helper=helper.path) as httpd:
        got, h, _ = signed_in(httpd).post(path, {"name": LISTED, "confirm": "yes", **form}, headers)
        assert got == code and h.get("location") == (["/login"] if code == 303 else None)
        assert request(httpd, "POST", path, "name=x", headers)[0] != 200  # and with no token at all
    assert helper.got == []


def test_an_action_has_no_other_method_and_its_page_needs_a_session(acting, lg, helper):
    with running(acting, lg, wall=NOW, helper=helper.path) as httpd:
        me = signed_in(httpd)
        for method in ("GET", "HEAD"):
            code, h, _ = me.get("/allow", method)
            assert (code, h["allow"]) == (405, ["POST"])
            code, h, _ = request(httpd, method, "/pause")
            assert (code, h["location"]) == (303, ["/login"])
        assert me.get("/pause", "HEAD")[0] == 200
    assert helper.got == []


@pytest.mark.parametrize("web_actions", ["off", "on"])
def test_with_the_actions_off_there_is_no_button_and_no_route(acting, lg, helper, web_actions):
    s, on = dataclasses.replace(acting, web_actions=web_actions), web_actions == "on"
    with running(s, lg, wall=NOW, helper=helper.path) as httpd:
        me = signed_in(httpd)
        bodies = [me.get(path)[2] for path in (*EVERY_PAGE, f"/name/{LISTED}", "/nothing-here")]
        codes = [me.get("/pause")[0], me.get("/pause", "HEAD")[0], me.get("/allow")[0]]
        codes += [me.post(p, {"name": LISTED})[0] for p in ("/pause", "/allow")]
        signed_out = request(httpd, "GET", "/pause")[0]
        _, _, form = request(httpd, "GET", "/login")
    text = "".join(bodies)
    assert ('href="/pause"' in text, 'action="/allow"' in text) == (on, on)
    assert (codes, signed_out) == (([200, 200, 405, 200, 200], 303) if on else ([404] * 5, 404))
    assert ("Nothing on this page changes anything." in bodies[-2]) == (not on)  # the offered name's own page
    only_shows = "This page only shows; nothing on it changes the gateway.</footer>"
    can = "pause the shared lists for 15 minutes and allow a name they refused or the gateway blocked by itself, each at most 3 times a day;"
    assert all((only_shows in body, can in body) == (not on, on) for body in (*bodies, form))


def test_the_page_can_send_the_helper_two_lines_and_no_third():
    """Read from the module: whatever is added to it, only these two calls may reach the helper."""
    tree = ast.parse(Path(web.__file__).read_text(encoding="utf-8"))
    asked = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "ask"]
    lines = ["act.ask('pause', path=app.helper)", "act.ask(f'allow {name}', path=app.helper)"]
    assert [ast.unparse(n) for n in asked] == lines
    named = [
        ast.unparse(n) for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr in ("ask", "SOCKET")
    ]
    assert sorted(named) == ["act.SOCKET", "act.ask", "act.ask"]  # SOCKET: the App's default for `helper`
    assert "AF_UNIX" not in {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}


def test_a_page_that_asks_the_helper_has_the_time_the_helper_takes(acting, lg, helper, monkeypatch):
    assert inspect.signature(act.ask).parameters["timeout"].default < web.ACTION_DEADLINE
    helper.wait = 1.0
    with running(acting, lg, wall=NOW, helper=helper.path) as httpd:
        me = Browser(httpd, sign_in(httpd)[3], "")
        me.csrf = httpd.app.sessions.get(
            me.session, httpd.app.clock(), web.webauth.mark(httpd.app.password())
        ).csrf
        # only now: signing in hashes the password, which alone can take longer than this on a busy computer
        monkeypatch.setattr(web, "RESPONSE_DEADLINE", 0.3)
        for path in ("/pause", "/allow"):
            assert "Done." in me.post(path, {"name": LISTED, "confirm": "yes"})[2]


# ---- since you last looked -----------------------------------------------------------------------------
@pytest.fixture
def events(tmp_path, monkeypatch):
    """The gateway's log of changes: a restart two days ago and an update two hours ago."""
    log = tmp_path / "status-events.log"
    told = [
        (NOW - 48 * HOUR, since.BOOT, "a", "the gateway restarted"),
        (NOW - 2 * HOUR, since.UPDATE, "b", "it was updated"),
    ]
    log.write_text("".join(since.line_of(since.Event(*e)) for e in told), encoding="utf-8")
    monkeypatch.setattr(since, "LOG", str(log))
    return log


FIRST_LOOK = ("In the last 24 hours:", False, True)


@pytest.mark.parametrize(
    ("looked", "head", "restart", "update"),
    [
        (None, *FIRST_LOOK),
        ("", *FIRST_LOOK),
        ("soon", *FIRST_LOOK),
        (f"{NOW:.0f}0", *FIRST_LOOK),
        (f"0{NOW - 72 * HOUR:.0f}", *FIRST_LOOK),
        (f"{NOW:.1f}", *FIRST_LOOK),
        (f"{NOW + 1:.0f}", *FIRST_LOOK),  # a time that has not come
        (f"{NOW - 72 * HOUR:.0f}", "Since you last looked, 3 days ago:", True, True),
        (f"{NOW - 3 * HOUR:.0f}", "Since you last looked, 3 hours ago:", False, True),
        (f"{NOW - HOUR:.0f}", "Nothing has changed since you last looked, 60 minutes ago.", False, False),
        (f"{NOW:.0f}", "Nothing has changed since you last looked, under a minute ago.", False, False),
    ],
)
def test_the_front_page_says_what_changed_since_this_device_last_looked(
    reading,
    lg,
    events,
    looked,
    head,
    restart,
    update,
):
    cookie = "" if looked is None else f"; {web.LOOKED_COOKIE}={looked}"
    with running(reading, lg, wall=NOW) as httpd:
        body = signed_in(httpd).page("/", cookie=cookie)
    assert f"<p>{head}</p>" in body
    assert ("the gateway restarted" in body, "it was updated" in body) == (restart, update)


def test_only_a_look_at_the_front_page_moves_the_time_of_the_last_look(reading, lg, events):
    with running(reading, lg, wall=NOW + 0.9) as httpd:
        me = signed_in(httpd)
        assert me.get("/")[1]["set-cookie"] == [
            f"__Host-tvgw-looked={NOW:.0f}; Max-Age={400 * 86400}; Path=/; Secure; HttpOnly; SameSite=Strict"
        ]
        others = [me.get("/", "HEAD"), me.get("/about"), request(httpd, "GET", "/")]
    assert [h.get("set-cookie") for _, h, _ in others] == [None] * 3


def test_without_the_log_of_changes_the_front_page_has_no_such_card(reading, lg, monkeypatch, tmp_path):
    monkeypatch.setattr(since, "LOG", str(tmp_path / "none"))
    with running(reading, lg, wall=NOW) as httpd:
        code, _, body = signed_in(httpd).get("/")
    assert code == 200 and 'class="card changed"' not in body


# ---- needs you -----------------------------------------------------------------------------------------
def pause_row(s, **kw) -> None:
    with db.connect(s.db_path) as conn:
        paused(conn, **kw)


NEEDS = '<div class="card needs">'


@pytest.mark.parametrize(
    ("ended", "wall", "said"),
    [
        (
            None,
            NOW,
            "The shared blocklists are paused until 10:05, 5 minutes from now: Pro. They come back on",
        ),
        (
            None,
            NOW + 300,
            "should have ended at 10:05, and it is not over yet: sudo tvgw pause --end ends it now",
        ),
        (NOW - 60, NOW, None),
    ],
)
def test_a_pause_needs_the_owner_until_it_is_over(reading, lg, monkeypatch, ended, wall, said):
    monkeypatch.setattr(privacy, "not_done", lambda *a: 0)
    pause_row(reading, ended=ended)
    with running(reading, lg, wall=wall) as httpd:
        body = signed_in(httpd).page("/")
    assert (NEEDS in body) == (said is not None) and (said or "") in body


@pytest.mark.parametrize("note", [*status.UPDATE_NOTES, None])
def test_what_status_says_of_the_updates_needs_the_owner(reading, lg, monkeypatch, status_file, note):
    monkeypatch.setattr(privacy, "not_done", lambda *a: 0)
    notes = status_file.with_name(verify.NOTES)
    notes.write_text(f"{note} {NOW - 86400:.0f}\n" if note else "", encoding="utf-8")

    os.utime(notes, (NOW, NOW))  # its age counts
    with running(reading, lg, wall=NOW) as httpd:
        body = signed_in(httpd).page("/")
    assert (NEEDS in body) == (note is not None)
    for line in status.UPDATE_NOTES.get(note, ()):
        assert webpages.esc(line.format(updates.day(NOW - 86400))) in body


@pytest.mark.parametrize(
    ("n", "said"),
    [
        (0, None),
        (1, "1 account privacy switch is not marked done: on the gateway, sudo tvgw privacy lists it."),
        (3, "3 account privacy switches are not marked done: on the gateway, sudo tvgw privacy lists them."),
    ],
)
def test_the_privacy_switches_not_marked_done_are_counted_with_the_command(reading, lg, monkeypatch, n, said):
    monkeypatch.setattr(privacy, "not_done", lambda conn, done, now: n)
    with running(reading, lg, wall=NOW) as httpd:
        body = signed_in(httpd).page("/")
    assert (NEEDS in body) == bool(n) and (f"<p>{said}</p>" in body) == bool(n)


# ---- the pause's card ----------------------------------------------------------------------------------
@pytest.mark.parametrize("ended", ["never", None, NOW - 60])
def test_a_pause_is_offered_only_when_none_is_in_force(acting, lg, ended):
    if ended != "never":
        pause_row(acting, ended=ended)
    with running(acting, lg, wall=NOW) as httpd:
        me = signed_in(httpd)
        front, page = me.page("/"), me.page("/pause")
    ready = ended is not None
    assert ('href="/pause"' in front, 'action="/pause"' in page) == (ready, ready)
    assert ("already paused until 10:05" in page) == (not ready)


@pytest.mark.parametrize(
    ("used", "said"),
    [(1, None), (2, "has one {} left in these 24 hours"), (3, "has no {} left in these 24 hours")],
)
def test_what_is_left_of_the_days_actions_is_said_only_when_little_is(acting, lg, used, said):
    pause_row(acting, reached=(LISTED,))
    with db.connect(acting.db_path) as conn:
        db.set_meta(conn, act.META_KEY, json.dumps([(NOW - 60, v) for v in (act.PAUSE, act.ALLOW)] * used))
    with running(acting, lg, wall=NOW) as httpd:
        me = signed_in(httpd)
        front, page, name = (me.page(path) for path in ("/", "/pause", f"/name/{LISTED}"))
    for noun, bodies in (("pause", (front, page)), ("allow", (front, name))):
        for body in bodies:
            assert (said.format(noun) if said else "left in these") in body or not said
            assert said or "left in these" not in body
    buttons = (
        'href="/pause"' in front,
        'action="/pause"' in page,
        'action="/allow"' in front,
        'action="/allow"' in name,
    )
    assert buttons == (used < act.LIMIT,) * 4


def test_the_last_pauses_report_offers_its_three_likeliest_names_each_as_far_as_the_page_may(acting, lg):
    """A name the owner has allowed since, or a whole domain, has no button."""
    pause_row(acting, reached=(FORCE, OWNED, "second.example.org", "fourth.example.org"))
    with running(acting, lg, wall=NOW) as httpd:
        body = signed_in(httpd).page("/")
    shown = re.findall(r'<li><a href="/name/([^"]+)">.*?<br>(.*?)</li>', body)
    assert [name for name, _ in shown] == [FORCE, OWNED, "second.example.org"]
    assert [act.BY_PAUSE in rest for _, rest in shown] == [True] * 3
    assert ['action="/allow"' in rest for _, rest in shown] == [False, False, True]
    assert f"sudo tvgw allow {FORCE} --force" in shown[0][1] and "Allowed: your own rules" in shown[1][1]
    assert "sudo tvgw pause --report" in body and LISTED not in body  # refused, but not in the pause


@pytest.mark.parametrize("reached", [(), (LISTED,)])
@pytest.mark.parametrize(
    ("wall", "shown"), [("2026-10-26 23:59", True), ("2026-10-27 23:59", True), ("2026-10-28 00:00", False)]
)
def test_the_last_pauses_report_is_shown_until_the_next_days_end(acting, lg, reached, wall, shown):
    pause_row(acting, ended=NOW, reached=reached)
    with running(acting, lg, wall=datetime.fromisoformat(wall).timestamp()) as httpd:
        body = signed_in(httpd).page("/")
    assert ("The pause that ended at" in body) == shown and 'href="/pause"' in body
    assert ("has named nothing to allow" in body) == (shown and not reached)
    assert ('action="/allow"' in body) == (shown and bool(reached))


@pytest.mark.parametrize(
    ("name", "button", "said"),
    [
        (LISTED, True, f"sudo tvgw allow {LISTED}<"),
        (OWNED, False, f"sudo tvgw unallow {OWNED}<"),
        (FORCE, False, f"never allows. On the gateway: <code>sudo tvgw allow {FORCE} --force<"),
        (PLAIN, False, f"never allows. On the gateway: <code>sudo tvgw allow {PLAIN}<"),
        ("us.lgtvsdp.com", False, "This page cannot change this name."),
    ],
)
def test_a_names_page_has_the_button_only_for_a_name_the_page_may_allow(acting, lg, name, button, said):
    with running(acting, lg, wall=NOW) as httpd:
        code, _, body = signed_in(httpd).get(f"/name/{name}")
    assert code == 200 and ('action="/allow"' in body) == button and said in body
    assert body.count("sudo tvgw allow") <= 1


# ---- what no page says -----------------------------------------------------------------------------------
def test_no_page_says_which_app_was_in_front(acting, lg):
    """Design decision 76's promise to the household. A /receipt page gave each app with its times, and a
    /privacy page, open to everyone with the password, the apps of the last 30 days."""
    with db.connect(acting.db_path) as conn:
        for t in (NOW - 122 * HOUR, NOW - 121 * HOUR, NOW - 120 * HOUR):  # two hours, by hourly readings
            conn.execute("INSERT INTO tvstate(t, power, app) VALUES (?, 'Active', ?)", (t, AN_APP))
        assert AN_APP in "\n".join(privacy.render(privacy.report(conn, {}, NOW)))  # the command names it
    with running(acting, lg, wall=NOW) as httpd:
        me = signed_in(httpd)
        pages = [me.get(path)[2] for path in (*EVERY_PAGE, f"/name/{LISTED}", "/pause")]
        assert [me.get(path)[0] for path in ("/receipt", "/privacy")] == [404, 404]
    assert not any(AN_APP in body for body in pages)
    links = [link for body in pages for link in re.findall(r"<a .*?</a>", body, re.S)]
    assert links and not any(word in link.lower() for link in links for word in ("receipt", "privacy"))


@pytest.mark.parametrize("path", ["/", "/pause"])
def test_before_there_is_a_record_a_page_says_so(acting, lg, tmp_path, path):
    s = dataclasses.replace(acting, db_path=str(tmp_path / "none.db"))
    with running(s, lg, wall=NOW) as httpd:
        code, _, body = signed_in(httpd).get(path)
    assert code == (200 if path == "/" else 404) and "The gateway has no record yet." in body


# ---- on a phone's home screen --------------------------------------------------------------------------
def test_the_page_can_be_put_on_a_home_screen_without_a_session(reading, lg):
    with running(reading, lg) as httpd:
        _, _, page = request(httpd, "GET", "/login")
        code, h, manifest = request(httpd, "GET", "/manifest.webmanifest")
        assert code == 200 and h["content-type"] == ["application/manifest+json; charset=utf-8"]
        assert "manifest-src 'self'" in h["content-security-policy"][0]
        code, h, _ = request(httpd, "GET", "/icon.png")
        assert (code, h["content-type"]) == (200, ["image/png"])
        assert int(h["content-length"][0]) == len(webpages.ICON)
        assert request(httpd, "POST", "/icon.png", "a=1")[0] == 405
    got = json.loads(manifest)
    assert (got["name"], got["display"], got["start_url"]) == ("tvgw", "standalone", "/")
    assert got["background_color"] == got["theme_color"] and got["theme_color"] in webpages.STYLE
    assert got["icons"] == [{"src": "/icon.png", "sizes": "180x180", "type": "image/png"}]
    assert '<link rel="manifest" href="/manifest.webmanifest">' in page
    assert '<link rel="apple-touch-icon" href="/icon.png">' in page and "serviceWorker" not in page


def test_the_icon_is_a_whole_png_of_a_gate_on_the_pages_dark_color():
    data, chunks = webpages.ICON, {}
    assert data.startswith(b"\x89PNG\r\n\x1a\n")
    at = 8
    while at < len(data):
        (n,), kind = struct.unpack(">I", data[at : at + 4]), data[at + 4 : at + 8]
        chunks[kind], crc = data[at + 8 : at + 8 + n], data[at + 8 + n : at + 12 + n]
        assert crc == struct.pack(">I", zlib.crc32(kind + chunks[kind]))
        at += 12 + n
    assert list(chunks) == [b"IHDR", b"PLTE", b"IDAT", b"IEND"]
    assert struct.unpack(">IIBBBBB", chunks[b"IHDR"]) == (180, 180, 8, 3, 0, 0, 0)
    assert chunks[b"PLTE"].hex() == (webpages.DARK + webpages.MARK).replace("#", "")
    raw = zlib.decompress(chunks[b"IDAT"])
    rows = [raw[i : i + 181] for i in range(0, len(raw), 181)]
    assert len(rows) == 180 and all(len(r) == 181 and r[0] == 0 for r in rows)
    sampled = ["".join(".#"[r[1 + x]] for x in range(7, 180, 15)) for r in rows[7::15]]
    assert sampled == [*["............"] * 3, "...######...", *["...#....#..."] * 5, *["............"] * 3]


def test_a_link_in_a_list_is_large_enough_to_touch():
    """WCAG 2.2, 2.5.8: 24 by 24 CSS pixels, with 8 between."""
    rule = next(x for x in webpages.STYLE.splitlines() if "min-height:24px" in x)
    selectors, _, body = rule.rstrip("}").partition("{")
    assert {".links a", ".card li a", ".needs a", ".pager a", "td a"} == set(selectors.split(","))
    assert {"display:inline-block", "min-width:24px", "min-height:24px"} == set(body.split(";"))
    assert ".links li{margin:8px 0}" in webpages.STYLE and ".card li{margin:8px 0}" in webpages.STYLE
