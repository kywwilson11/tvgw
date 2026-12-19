"""(decision 114) Does the home router answer the gateway? The check `uplink_router`, what a recorded run keeps
of a silence, `tvgw status`'s sentences, the change ledger's rows, the brief's item and Uplink line, the
uplink report, the ingest's warning, the one try to rejoin the Wi-Fi, and every change of a check's level
with `tvgw verify --levels`.

The reference gateway's outage is replayed: the router silent from 13:53 with the Wi-Fi up, its lease gone
3 h 40 min later and the router's route with it, and an answer again 8 h 43 min after the first silent run.
Every check passed until the lease ran out, and no brief said when it began, how long it lasted or why.
A second night is played too: the Wi-Fi up, the lease given up and none given again, so there was no route
to ask the router by and the check said `not asked`. Addresses are RFC 5737; no detail and no line holds
the router's.
"""

import dataclasses
import json
import os
import stat

import pytest
from conftest import NOW, pin_paths
from ledger_store import H0, Synth
from test_uplink import wifi_day
from test_verify import ANSWERED, DEFAULT_VIA_ROUTER, PING_ROUTER, ROUTER, WAN_ADDR, S

from tvgw import cli, db, ingest, ledger, plain, status, uplink, verify
from tvgw.tshark import Syn

DAY = 86400
F = H0 + 13 * 3600 + 53 * 60  # 2026-10-26 13:53 CDT: the outage's first silent run
LEASE_GONE = F + 220 * 60  # 3 h 40 min later the lease ran out
BACK = F + 523 * 60  # 22:36: the router answers again, 8 h 43 min after the first silent run
SILENT = "1 packets transmitted, 0 received, 100% packet loss, time 0ms\n"
NEIGH_ROUTER = ("ip", "-j", "neigh", "show", "dev", "wlan0", ROUTER)
ADDRESS = ("ip", "-j", "-4", "addr", "show", "dev", "wlan0")
ENDED = (
    "The TV had no internet from 13:53 to 22:36 (8 hours 43 minutes): your router did not answer the gateway."
)


def router(neigh=None, ping=ANSWERED, routes=DEFAULT_VIA_ROUTER, address=WAN_ADDR):
    """`run` for a router on wlan0's default route that answers `ping` with that summary and whose neighbour
    entry is in the states `neigh` (no entry when None); `routes` "[]" knows no router, and `address` "[]"
    is wlan0 with no address."""
    cmds = {
        ("ip", "-j", "route", "show", "default", "dev", "wlan0"): routes,
        PING_ROUTER: ping,
        NEIGH_ROUTER: json.dumps([{"dst": ROUTER, "state": neigh}]) if neigh else "",
        ADDRESS: address,
    }
    return lambda cmd: cmds.get(tuple(cmd), "")


def files(carrier="1", kept=None):
    """`read` for wlan0's carrier and, from a recorded run before, the first silent run's time (beside the
    status file of the test that reads it)."""

    def read(path):
        if kept is not None and path == verify.beside(verify.ROUTER_SILENT):
            return f"{kept:.0f}\n"
        return {"/sys/class/net/wlan0/carrier": f"{carrier}\n"}.get(path, "")

    return read


def result(found: verify.Router, t: float, *others: verify.Check) -> verify.Result:
    c = verify.Check("uplink_router", *verify.held("uplink_router", found.level, found.detail))
    return verify.Result([*others, c], t=t, router=found)


def recorded(s, t, run, *others: verify.Check, carrier="1") -> verify.Result:
    """One recorded run's look at the router and what main() does with it: its status line, then keep_after.
    router.silent and uplink.noaddr are the real files a recorded run before left."""

    def read(path):
        kept = (verify.beside(verify.ROUTER_SILENT), verify.beside(verify.NO_ADDRESS))
        return verify.read_file(path) if path in kept else files(carrier)(path)

    r = result(verify.router_look(s, run, read, t), t, *others)
    verify.write_status(r, verify.STATUS)
    verify.keep_after(s, r)
    return r


def spooled(s) -> list[list[str]]:
    """The change ledger's spool, line by line and field by field; none when nothing wrote one."""
    return [ln.split("\t") for ln in verify.read_file(ledger.spool_path(s)).splitlines()]


@pytest.fixture()
def gw(tmp_path):
    return dataclasses.replace(S, db_path=str(tmp_path / "tvgw.db"), state_dir=str(tmp_path), ledger="on")


# ---- the check ------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("run", "read", "state", "line"),
    [
        (router(["REACHABLE"]), files("0"), verify.NOT_ASKED, "OK   uplink_router: not asked: wlan0 has no link"),
        (router(routes="[]"), files(), verify.NOT_ASKED, "OK   uplink_router: not asked: no router is known on wlan0"),
        (router(["REACHABLE"]), files(), verify.ANSWERS, "OK   uplink_router: the home router answers"),
        (router(ping="1 packets transmitted, 1 packets received\n"), files(), verify.ANSWERS, None),  # busybox
        *(
            (router([up], SILENT), files(), verify.THERE, "OK   uplink_router: the home router is there but does not answer a ping")
            for up in sorted(verify.NEIGH_STATES)
        ),
        (router(["FAILED"], SILENT), files(), verify.SILENT, "WARN uplink_router: the home router did not answer"),
        (router(ping=""), files(kept=F), verify.SILENT, "FAIL uplink_router: the home router has not answered since 13:53"),
    ],
    ids=["no-link", "no-router", "answers", "busybox", "delay", "reachable", "stale", "silent-once", "silent-twice"],
)  # fmt: skip
def test_the_check_asks_the_router_once_and_says_what_it_found_without_its_address(run, read, state, line):
    found = verify.router_look(S, run, read, F + 600)
    c = result(found, F + 600).checks[0]
    assert found.state == state and (line is None or c.line() == line) and ROUTER not in c.line()
    assert (c.ok, c.held) == (found.level != verify.FAIL, False)  # promoted (decision 137)


def test_with_no_router_known_nothing_is_sent():
    sent = []
    assert verify.ask_router(lambda cmd: sent.append(cmd[0]) or "[]", "wlan0") == verify.RouterAnswer(None)
    assert sent == ["ip"]


@pytest.mark.parametrize(
    ("state", "kept", "before", "after", "line"),
    [
        (verify.SILENT, None, "ok", BACK, []),  # the first silent run keeps its own time
        (verify.SILENT, F, "warn", F, ["uplink", "dead", f"{F}", "silent"]),  # first reaches FAIL level
        (
            verify.SILENT,
            F,
            None,
            F,
            ["uplink", "dead", f"{F}", "silent"],
        ),  # level not known: the store keeps one
        (verify.SILENT, F, "held", F, []),
        (verify.SILENT, F, "ok", F, []),  # after runs that could not ask: noted already
        (verify.ANSWERS, F, "held", None, ["uplink", "back", "523", "silent"]),
        (verify.THERE, F, "ok", None, ["uplink", "back", "523", "silent"]),  # after runs that could not ask
        (verify.ANSWERS, F, "warn", None, []),  # one silent run alone was no outage
        (verify.ANSWERS, None, "ok", None, []),
        (verify.NOT_ASKED, F, "held", F, []),  # the lease ran out with the router silent: it goes on
        (verify.NOT_ASKED, F, None, F, []),
        (verify.NOT_ASKED, F, "warn", None, []),  # after one silent run alone it ends, with no line
        (verify.NOT_ASKED, None, "ok", None, []),
    ],
)
def test_what_a_recorded_run_leaves_of_a_silence(state, kept, before, after, line):
    assert verify.router_after(verify.Router(state, "", "", kept), before, BACK) == (after, line)


@pytest.mark.parametrize("record", [False, True], ids=["by-hand", "recorded"])
def test_only_a_recorded_run_keeps_the_silence_and_the_notes(monkeypatch, lg, gw, record):
    silent = verify.Router(verify.SILENT, verify.WARN, "the home router did not answer")
    monkeypatch.setattr(verify, "check", lambda *a, **k: result(silent, F))
    verify.main(dataclasses.replace(gw, ledger="off"), lg, record_to_store=record)
    kept = verify.beside(verify.ROUTER_SILENT)
    assert (verify.read_file(kept), os.path.exists(verify.beside(verify.NOTES))) == (
        (f"{F}\n", True) if record else ("", False)
    )


# ---- the replayed outage --------------------------------------------------------------------------------
def outage(s) -> list[verify.Result]:
    """Every recorded run of the reference's outage: every 10 minutes from 13:53, silent with the Wi-Fi up,
    no address and so no router known once the lease has run out, then the run that finds it answering."""
    runs = [
        recorded(s, t, router(["FAILED"], SILENT) if t < LEASE_GONE else router(routes="[]", address="[]"))
        for t in range(F, BACK - 300, 600)
    ]
    return [*runs, recorded(s, BACK, router(["REACHABLE"]))]


def test_the_outage_has_a_start_and_an_end_in_the_ledger(gw):
    outage(gw)
    lines = [ln[2:] for ln in spooled(gw)]
    assert [ln for ln in lines if ln[0] == "uplink"] == [
        ["uplink", "dead", f"{F}", "silent"],
        ["uplink", "dead", f"{LEASE_GONE}", "no_address"],  # the lease ran out: a second cause, from its run
        ["uplink", "back", "523", "silent"],
        ["uplink", "back", "303", "no_address"],
    ]
    assert [ln for ln in lines if ln[0] == "level"] == [
        ["level", "uplink_router", "warn", "fail"],
        ["level", "uplink_router", "fail", "ok"],  # the lease ran out: not asked
    ]
    rows = [ledger._spool_row(ln, gw, None) for ln in spooled(gw)]
    dead, bare, back, dressed = (r for r in rows if r.kind.startswith("uplink_"))
    assert (dead.t, dead.t_precision, dead.detail) == (F, 600, {"why": "silent"})  # the first silent run's
    assert (bare.t, bare.detail) == (LEASE_GONE, {"why": "no address"})
    assert (back.t, back.t_precision, back.detail) == (BACK, 600, {"minutes": 523, "why": "silent"})
    assert (dressed.t, dressed.detail) == (BACK, {"minutes": 303, "why": "no address"})
    assert not os.path.exists(verify.beside(verify.ROUTER_SILENT))
    assert not os.path.exists(verify.beside(verify.NO_ADDRESS))
    assert verify.read_file(verify.beside(verify.NOTES)) == ""


def test_status_says_since_when_the_tv_has_had_no_internet_and_what_to_do(gw, status_file):
    recorded(gw, F, router(["FAILED"], SILENT))
    out: list[str] = []
    assert (
        status.main(str(status_file), now=F + 60, out=out.append) == status.FINE_EXIT
    )  # silent once: a warning
    assert out[2] == status.FINE
    recorded(gw, F + 600, router(["FAILED"], SILENT), verify.Check("tv_route", True))
    out = []
    assert status.main(str(status_file), now=F + 660, out=out.append) == status.DOCTOR_EXIT
    assert out == [  # (decision 137) a router silent twice fails, and is the only check that does
        "tvgw: 1 check failed at 14:03: uplink_router.",
        "The checks run every 10 minutes; this one is under a minute old.",
        "The TV has had no internet since 13:53: your router is not answering the gateway.",
        status.OWN_CHECKS_PASS,
        "Restart your router. If the TV is still offline after that, restart the gateway.",
    ]  # fmt: skip
    assert verify.read_file(verify.beside(verify.NOTES)) == f"uplink_router {F}\n"
    recorded(gw, F + 1200, router(["FAILED"], SILENT), verify.Check("tv_route", False, "via nothing"))
    out = []
    status.main(str(status_file), now=F + 1260, out=out.append)
    assert (
        out[0] == "tvgw: 2 checks failed at 14:13: tv_route, uplink_router."
        and status.OWN_CHECKS_PASS not in out
    )
    assert out[2:] == [uplink.SINCE["silent"].format("13:53"), uplink.RESTART_ROUTER]


@pytest.mark.parametrize(
    ("notes", "age", "third"),
    [
        (f"uplink_router {F}\n", 60, "The TV has had no internet since 13:53"),
        (
            f"uplink_router {F - DAY}\n",
            60,
            "The TV has had no internet since 2026-10-25 13:53",
        ),  # a day before
        (f"disk_full {F}\n", 60, None),  # a key this version does not know
        (f"uplink_router {F}\n", status.STALE + 60, None),  # a stale file
        ("uplink_router soon\n", 60, None),
    ],
    ids=["today", "yesterday", "unknown-key", "stale", "damaged"],
)
def test_a_note_is_read_only_when_this_version_knows_it_and_it_is_fresh(status_file, notes, age, third):
    now = F + 7200
    status_file.write_text(f"ok {now - 120:.0f} 52 held uplink_router\n", encoding="utf-8")
    beside = status_file.parent / verify.NOTES
    beside.write_text(notes, encoding="utf-8")
    os.utime(beside, (now - age, now - age))
    out: list[str] = []
    assert status.main(str(status_file), now=now, out=out.append) == status.DOCTOR_EXIT
    assert out[2].startswith(third) if third else out[2] == status.DOCTOR


def test_the_notes_file_is_replaced_whole_for_everyone_to_read(status_dir):
    path = str(status_dir / verify.NOTES)
    verify.write_notes({"uplink_router": F, "later_key": 5.0}, path)
    verify.write_notes({"uplink_router": F}, path)
    assert verify.read_file(path) == f"uplink_router {F}\n"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o644
    verify.write_notes({}, path)
    assert verify.read_file(path) == ""
    assert not [n for n in os.listdir(status_dir) if n.startswith(".tvgw-")]  # no half-written file left


@pytest.fixture()
def store(gw):
    """The replayed outage's rows in a store, through the spool as the hourly ingest loads them."""
    outage(gw)
    synth = Synth(gw.db_path)
    ledger.write(synth.conn, [ledger._spool_row(ln, gw, None) for ln in spooled(gw)])
    synth.conn.commit()
    yield synth
    synth.close()


@pytest.mark.parametrize(
    ("until", "now", "said"),
    [
        (H0 + DAY, NOW + DAY, ENDED),
        (H0 + DAY, F + 5 * 3600, uplink.SINCE["silent"].format("13:53")),  # a brief made mid-outage
    ],
    ids=["ended", "not-ended"],
)
def test_the_brief_says_when_the_tv_had_no_internet_and_for_how_long(store, lg, until, now, said):
    o = {"since": H0, "until": until, "changes_in_effect": ledger.section(store.conn, lg, H0, until, now)}
    assert plain.uplink_dead(o) == ("act", said, uplink.RESTART_ROUTER)
    assert plain.action(o, lg) == ("act", f"{said} {uplink.RESTART_ROUTER}")


@pytest.mark.parametrize(
    ("back", "said"),
    [
        (H0 + DAY + 2 * 3600 + 15 * 60, "The TV had no internet from yesterday 23:10 to 02:15 (3 hours 5 minutes)"),
        (None, "The TV has had no internet since yesterday 23:10"),
    ],
)  # fmt: skip
def test_an_outage_that_began_the_day_before_says_yesterday(tmp_path, lg, back, said):
    synth = Synth(str(tmp_path / "s.db"))
    rows = [ledger.Change(H0 + 23 * 3600 + 600, "verify", "uplink_dead", t_precision=600)]
    rows += [ledger.Change(back, "verify", "uplink_back", detail={"minutes": 185})] if back else []
    ledger.write(synth.conn, rows)
    synth.sample(H0 + DAY + 3 * 3600)
    o = {"since": H0 + DAY, "until": H0 + 2 * DAY}
    o["changes_in_effect"] = ledger.section(synth.conn, lg, H0 + DAY, H0 + 2 * DAY, H0 + 2 * DAY)
    assert plain.uplink_dead(o)[1].startswith(said)


def test_the_uplink_report_names_the_silence_and_its_day_is_never_good(store):
    wifi_day(store)
    assert uplink.judge(store.conn, H0 - DAY, H0)["verdict"] == uplink.NO_SAMPLES  # the day before: nothing
    day = uplink.judge(store.conn, H0, H0 + DAY)
    assert day["findings"][0] == uplink.DEAD and day["verdict"] != uplink.GOOD
    assert day["silences"] == [[F, BACK, "silent"], [LEASE_GONE, BACK, "no address"]]
    assert plain._uplink_note({"uplink": day}) == [
        "  Uplink: The home router did not answer the gateway for 8 hours 43 minutes (13:53 to 22:36)."
        " The home router gave the gateway no address for 5 hours 3 minutes (17:33 to 22:36)."
    ]
    ledger.write(
        store.conn, [ledger.Change(F, "verify", "uplink_back")]
    )  # not a silence: the verdict comes back
    store.conn.execute("DELETE FROM changes WHERE kind = 'uplink_dead'")
    assert uplink.judge(store.conn, H0, H0 + DAY)["verdict"] == uplink.GOOD


@pytest.mark.parametrize(
    ("minutes", "said"),
    [(40, "40 minutes"), (60, "1 hour"), (61, "1 hour 1 minute"), (523, "8 hours 43 minutes")],
)
def test_a_length_is_in_hours_and_minutes_and_minutes_alone_under_an_hour(minutes, said):
    assert uplink.length(minutes) == said


def test_tvgw_uplink_says_the_silence_in_words(store, gw, monkeypatch, capsys, tmp_path):
    conf = tmp_path / "tvgw.conf"
    pin_paths(monkeypatch, db_path=str(gw.db_path))
    conf.write_text("WAN_IF=wlan0\n", encoding="utf-8")
    monkeypatch.setattr(cli.time, "time", lambda: NOW + 2 * DAY)
    assert cli.main(["--conf", str(conf), "uplink", "--days", "3"]) == 0
    assert capsys.readouterr().out.splitlines()[-1] == (
        "2026-10-26: The home router gave the gateway no address for 5 hours 3 minutes (17:33 to 22:36)."
    )


# the capture file of 08:00 on the fixture day (conftest's gateway), and the router's silences around it
EIGHT = H0 + 8 * 3600


@pytest.mark.parametrize(
    ("rows", "why"),
    [
        ([], "check the capture filter and tshark"),
        ([("uplink_dead", EIGHT - 1800)], "the home router was not answering then"),
        (
            [("uplink_dead", EIGHT - 1800), ("uplink_back", EIGHT - 600)],
            "check the capture filter and tshark",
        ),
        (
            [("uplink_dead", EIGHT - 7200), ("uplink_back", EIGHT + 1200)],
            "the home router was not answering then",
        ),
        ([("uplink_dead", EIGHT + 2400)], "the home router was not answering then"),  # inside the hour
        ([("uplink_dead", EIGHT + 3600)], "check the capture filter and tshark"),  # the next hour
    ],
    ids=["none", "silent-before", "ended-before", "ended-inside", "began-inside", "began-after"],
)
def test_the_ingest_warning_says_when_the_router_was_not_answering(gateway, rows, why):
    conn = db.connect(gateway.db_path)
    ledger.write(conn, [ledger.Change(t, "verify", kind) for kind, t in rows])
    syns = [Syn(EIGHT + i, gateway.tv_ip, 40000 + i, "203.0.113.10", 443) for i in range(ingest.SYN_CHECK)]
    warnings: list[str] = []
    ingest.ingest_pcaps(conn, gateway, lambda p: syns, warnings.append)
    assert [w for w in warnings if "no TLS hello" in w] == [
        f"tv-20261026-0800.pcap: {ingest.SYN_CHECK} connection attempts to :443 but no TLS hello: {why}"
    ]


# ---- one try to rejoin the Wi-Fi ------------------------------------------------------------------------
CONN = "00000000-0000-4000-8000-000000000001"  # a made-up connection UUID
STATE = ("nmcli", "-g", "GENERAL.STATE", "device", "show", "wlan0")
UUID = ("nmcli", "-g", "GENERAL.CON-UUID", "device", "show", "wlan0")
UP = ("nmcli", "-w", "45", "connection", "up", "uuid", CONN, "ifname", "wlan0")
T = F + 600  # the run that first finds the router silent twice


def try_rejoin(
    gw,
    *,
    setting="on",
    wifi=True,
    carrier="1",
    last=None,
    which="/usr/bin/nmcli",
    state="100 (connected)",
    uuid=CONN,
    up=(0, ""),
    t=T,
):
    """rejoin() on a gateway where every condition holds but the ones given; returns its outcome and the
    commands it ran, each with its time limit."""
    ran: list[tuple] = []
    answers = {STATE: (0, f"{state}\n"), UUID: (0, f"{uuid}\n"), UP: up}
    fs = {"/sys/class/net/wlan0/carrier": f"{carrier}\n"}
    fs |= {verify.beside(verify.REJOIN_LAST): f"{last:.0f}\n"} if last is not None else {}

    def run(cmd, timeout):
        ran.append((tuple(cmd), timeout))
        return answers.get(tuple(cmd), (None, ""))

    got = verify.rejoin(
        dataclasses.replace(gw, uplink_rejoin=setting), t, run, lambda p: fs.get(p, ""),
        lambda p: wifi and p == "/sys/class/net/wlan0/wireless", lambda name: which,
    )  # fmt: skip
    return got, ran


@pytest.mark.parametrize(
    "broken",
    [
        {"setting": "off"},
        {"wifi": False},  # a cable
        {"carrier": "0"},
        {"last": T - 3599},  # tried less than an hour ago
        {"which": None},  # no NetworkManager
        {"state": "10 (unmanaged)"},
        {"state": ""},
        {"uuid": ""},  # no connection to bring up
    ],
    ids=[
        "off",
        "cable",
        "no-carrier",
        "within-the-hour",
        "no-nmcli",
        "unmanaged",
        "no-device",
        "no-connection",
    ],
)
def test_each_condition_alone_keeps_the_try_from_running(gw, broken):
    got, ran = try_rejoin(gw, **broken)
    assert got is None and UP not in [cmd for cmd, _ in ran]
    assert spooled(gw) == [] and not os.path.exists(verify.beside(verify.REJOIN_LAST))


@pytest.mark.parametrize(
    ("up", "outcome"),
    [((0, ""), "ok"), ((4, ""), "failed"), ((None, ""), "failed")],
    ids=["ok", "failed", "hung"],
)
def test_a_try_is_one_line_and_its_time_is_kept_before_it_runs(gw, up, outcome):
    got, ran = try_rejoin(gw, up=up)
    assert got == outcome and (UP, verify.REJOIN_WAIT) in ran and verify.REJOIN_WAIT == 60
    assert [ln[1:] for ln in spooled(gw)] == [["verify", "uplink", "rejoin", outcome]]
    assert verify.read_file(verify.beside(verify.REJOIN_LAST)) == f"{T}\n"
    assert try_rejoin(gw, t=T + 3599, last=T)[0] is None  # one try an hour
    assert try_rejoin(gw, t=T + 3600, last=T)[0] is not None


def test_a_try_waits_for_a_second_silent_run_and_not_for_a_lost_address(monkeypatch, gw):
    """The router's silence asks for a try only at FAIL level, its second run; an address given up asks for
    it in the first run that finds it, after NetworkManager's own tries have failed."""
    tried = []
    monkeypatch.setattr(verify, "rejoin", lambda s, t: tried.append(t))
    recorded(gw, F, router(["FAILED"], SILENT))  # silent once: a warning
    recorded(gw, F + 600, router(["FAILED"], SILENT))
    recorded(gw, F + 1200, router(["REACHABLE"]))
    recorded(gw, F + 1800, router(routes="[]", address="[]"))
    recorded(gw, F + 2400, router(["REACHABLE"]))
    assert tried == [F + 600, F + 1800]


# ---- (decision 114, a second night) the Wi-Fi up, and no address ----------------------------------------
NIGHT = H0 + 2 * 3600  # 02:00 on the fixture day: the router stops honouring the lease


@pytest.mark.parametrize(
    ("carrier", "address", "bare"),
    [("1", "[]", True), ("1", WAN_ADDR, False), ("0", "[]", False)],
    ids=["carrier-no-address", "an-address", "no-carrier"],
)
def test_the_run_sees_carrier_with_no_address_where_the_check_cannot_ask(carrier, address, bare):
    found = verify.router_look(S, router(routes="[]", address=address), files(carrier), NIGHT)
    assert (found.no_address, found.state) == (bare, verify.NOT_ASKED)
    assert result(found, NIGHT).checks[0].line().startswith("OK   uplink_router: not asked")


@pytest.mark.parametrize(
    ("bare", "kept", "after", "line"),
    [
        (True, None, NIGHT + 720, ["uplink", "dead", f"{NIGHT + 720}", "no_address"]),  # its own run's time
        (True, NIGHT, NIGHT, []),
        (False, NIGHT, None, ["uplink", "back", "12", "no_address"]),  # an address, or no carrier
        (False, None, None, []),
    ],
)
def test_what_a_recorded_run_leaves_of_a_lost_address(bare, kept, after, line):
    found = verify.Router(verify.NOT_ASKED, verify.OK, "", no_address=bare, no_address_kept=kept)
    assert verify.no_address_after(found, NIGHT + 720) == (after, line)


@pytest.mark.parametrize("ends", ["an address", "no carrier"])
def test_a_lost_address_is_kept_noted_and_ended(gw, status_file, ends):
    lost = router(routes="[]", address="[]")
    for t in (NIGHT, NIGHT + 600):
        recorded(gw, t, lost)
    assert verify.read_file(verify.beside(verify.NO_ADDRESS)) == f"{NIGHT}\n"
    assert verify.read_file(verify.beside(verify.NOTES)) == f"uplink_no_address {NIGHT}\n"
    out: list[str] = []
    assert status.main(str(status_file), now=NIGHT + 660, out=out.append) == status.DOCTOR_EXIT
    assert out[2:] == [
        "The TV has had no internet since 02:00: your router has given the gateway no address.",
        "The gateway's own checks pass.",
        "Restart your router. If the TV is still offline after that, restart the gateway.",
    ]
    if ends == "an address":
        recorded(gw, NIGHT + 720, router(["REACHABLE"]))
    else:
        recorded(gw, NIGHT + 720, lost, carrier="0")
    assert [ln[2:] for ln in spooled(gw) if ln[3] in ("dead", "back")] == [
        ["uplink", "dead", f"{NIGHT}", "no_address"],
        ["uplink", "back", "12", "no_address"],
    ]
    assert not os.path.exists(verify.beside(verify.NO_ADDRESS))
    assert verify.read_file(verify.beside(verify.NOTES)) == ""


@pytest.mark.parametrize("failed", [False, True])
def test_with_both_notes_only_the_lost_address_is_said(status_file, failed):
    now = NIGHT + 7200
    line = f"fail {now - 120:.0f} tv_route" if failed else f"ok {now - 120:.0f} 52 held uplink_router"
    status_file.write_text(line + "\n", encoding="utf-8")
    beside = status_file.parent / verify.NOTES
    beside.write_text(f"uplink_router {NIGHT - 600}\nuplink_no_address {NIGHT}\n", encoding="utf-8")
    out: list[str] = []
    assert status.main(str(status_file), now=now, out=out.append) == status.DOCTOR_EXIT
    assert out[2:] == [
        uplink.SINCE["no address"].format("02:00"),
        *([] if failed else [status.OWN_CHECKS_PASS]),
        uplink.RESTART_ROUTER,
    ]


@pytest.mark.parametrize(
    ("note", "failed", "says"),
    [
        ("uplink_router", "uplink_router", True),
        ("uplink_no_address", "uplink_ipv4", True),
        ("uplink_no_address", "uplink_ipv4 uplink_router", True),
        ("uplink_router", "uplink_router disk", False),
        ("uplink_no_address", "uplink_ipv4 disk", False),
        ("uplink_router", "disk", False),
    ],
    ids=["silent", "no-address", "both-router-checks", "silent-and-disk", "no-address-and-disk", "disk-only"],
)
def test_the_gateways_own_checks_pass_when_only_the_routers_checks_failed(status_file, note, failed, says):
    """Promoting the two checks to FAIL made any silent router a failed run, and the sentence it was written
    for (the router's doing, not the gateway's) went missing."""
    now = NIGHT + 7200
    status_file.write_text(f"fail {now - 120:.0f} {failed}\n", encoding="utf-8")
    (status_file.parent / verify.NOTES).write_text(f"{note} {NIGHT}\n", encoding="utf-8")
    out: list[str] = []
    assert status.main(str(status_file), now=now, out=out.append) == status.DOCTOR_EXIT
    assert (status.OWN_CHECKS_PASS in out) is says and out[-1] == uplink.RESTART_ROUTER


@pytest.mark.parametrize(
    ("back", "item", "report"),
    [
        (
            NIGHT + 720,
            "The TV had no internet from 02:00 to 02:12 (12 minutes): your router gave the gateway no address.",
            "The home router gave the gateway no address for 12 minutes (02:00 to 02:12).",
        ),
        (
            None,
            "The TV has had no internet since 02:00: your router has given the gateway no address.",
            "The home router has given the gateway no address since 02:00.",
        ),
    ],
    ids=["ended", "not-ended"],
)
def test_the_brief_and_the_report_name_the_lost_address(tmp_path, lg, back, item, report):
    synth = Synth(str(tmp_path / "s.db"))
    lost = {"why": "no address"}
    rows = [ledger.Change(NIGHT, "verify", "uplink_dead", detail=lost, t_precision=600)]
    rows += [ledger.Change(back, "verify", "uplink_back", detail={**lost, "minutes": 12})] if back else []
    ledger.write(synth.conn, rows)
    synth.sample(NIGHT + 3600)
    o = {
        "since": H0,
        "until": H0 + DAY,
        "changes_in_effect": ledger.section(synth.conn, lg, H0, H0 + DAY, NOW),
    }
    assert plain.uplink_dead(o) == ("act", item, uplink.RESTART_ROUTER)
    day = uplink.judge(synth.conn, H0, H0 + DAY)
    assert day["findings"] == [uplink.DEAD] and uplink.silence_text(*day["silences"][0]) == report


def read_only(*args):
    raise OSError(30, "Read-only file system")


def test_a_try_that_cannot_keep_its_time_is_not_made(gw, monkeypatch, capsys):
    monkeypatch.setattr(verify.guard, "write_atomic", read_only)
    got, ran = try_rejoin(gw)
    assert got is None and UP not in [cmd for cmd, _ in ran]
    assert "could not keep the time of a try to rejoin the Wi-Fi" in capsys.readouterr().err


# ---- the ledger's rows ----------------------------------------------------------------------------------
LOST, QUIET = {"why": "no address"}, {"why": "silent"}  # the two causes, as a row's detail says them


@pytest.mark.parametrize(
    ("fields", "kind", "t", "subject", "detail", "precision"),
    [
        (["uplink", "dead", f"{F}", "silent"], "uplink_dead", F, "silent", QUIET, 600),
        (["uplink", "dead", f"{F}"], "uplink_dead", F, "silent", QUIET, 600),  # a line from before the word
        (["uplink", "dead", f"{F}", "no_address"], "uplink_dead", F, "no address", LOST, 600),
        (["uplink", "back", "523", "silent"], "uplink_back", BACK, "silent", {"minutes": 523, **QUIET}, 600),
        (["uplink", "back", "523"], "uplink_back", BACK, "silent", {"minutes": 523, **QUIET}, 600),
        (["uplink", "back", "3", "no_address"], "uplink_back", BACK, "no address", {"minutes": 3, **LOST}, 600),
        (["uplink", "rejoin", "failed"], "uplink_rejoin", BACK, "", {"outcome": "failed"}, 1),
        (["level", "disk", "ok", "held"], "check_level", BACK, "disk", {"from": "ok", "to": "held"}, 600),
    ],
)  # fmt: skip
def test_each_line_of_a_recorded_run_is_its_row(fields, kind, t, subject, detail, precision):
    row = ledger._spool_row([f"{BACK}", "verify", *fields], S, None)
    assert (row.source, row.kind, row.t, row.subject, row.detail, row.t_precision) == (
        "verify", kind, t, subject, detail, precision
    )  # fmt: skip
    assert ledger.CHECK_LEVELS == verify.LEVELS


@pytest.mark.parametrize(
    "fields",
    [["uplink", "dead"], ["uplink", "dead", "soon"], ["uplink", "gone", "1"], ["uplink", "rejoin", "maybe"],
     ["uplink", "dead", "1", "lost"], ["uplink", "back", "5", "no_address", "x"],
     ["level", "disk", "ok"], ["level", "disk", "ok", "red"], ["levels", "disk", "ok", "held"]],
)  # fmt: skip
def test_a_damaged_line_is_one_this_version_cannot_read(fields):
    assert ledger._spool_row(["1", "verify", *fields], S, None) is None


def test_the_new_kinds_and_where_the_brief_lists_them():
    assert {k: ledger.KINDS[k] for k in ("uplink_dead", "uplink_back", "uplink_rejoin", "check_level")} == {
        "uplink_dead": ("A", 0, "home router stopped answering"),
        "uplink_back": ("A", 0, "home router answers again"),
        "uplink_rejoin": ("A", 1, "gateway rejoined its Wi-Fi"),
        "check_level": ("B", 0, "check changed level"),
    }
    assert {"uplink_dead", "uplink_back", "uplink_rejoin"} <= set(ledger.GROUPS["Uplink"])


def test_a_change_of_level_stays_out_of_the_brief(store, lg):
    sec = ledger.section(store.conn, lg, H0, H0 + DAY, NOW + DAY)
    shown = {e["kind"] for g in sec["groups"].values() for e in [*g["events"], *g["counts"]]}
    assert "check_level" not in shown and {"uplink_dead", "uplink_back"} <= shown
    assert "check_level" not in ledger.pack_entry(sec)["changes"]
    assert store.conn.execute("SELECT COUNT(*) FROM changes WHERE kind = 'check_level'").fetchone() == (2,)


# ---- every change of a check's level --------------------------------------------------------------------
@pytest.mark.parametrize(
    ("check", "level"),
    [
        (verify.Check("disk", True, "fine"), "ok"),
        (verify.Check("disk", True, "low", warn=True), "warn"),
        (verify.Check("tv_probe", *verify.held("tv_probe", verify.FAIL, "failed")), "held"),
        (verify.Check("disk", False, "full"), "fail"),
    ],
)
def test_a_checks_level(check, level):
    assert verify.level_of(check) == level


def test_a_check_that_changed_level_is_one_line_and_the_file_keeps_names_and_levels_alone(gw):
    assert verify.keep_levels(gw, {"disk": "ok", "jobs": "warn"}, 100.0) is None  # a first run: no line
    assert verify.keep_levels(gw, {"disk": "held", "jobs": "warn", "uplink_router": "ok"}, 700.0) == {
        "disk": "ok",
        "jobs": "warn",
    }
    verify.keep_levels(gw, {"disk": "held", "jobs": "warn", "uplink_router": "ok"}, 1300.0)  # nothing changed
    assert spooled(gw) == [["700", "verify", "level", "disk", "ok", "held"]]
    path = os.path.join(gw.state_dir, verify.LEVELS_FILE)
    assert json.loads(verify.read_file(path)) == {
        "t": 1300.0,
        "levels": {"disk": "held", "jobs": "warn", "uplink_router": "ok"},
    }
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o640
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("{not json")
    assert verify.keep_levels(gw, {"disk": "ok"}, 1900.0) is None and len(spooled(gw)) == 1


def test_a_file_that_cannot_be_written_is_a_line_on_stderr_never_a_failed_run(gw, monkeypatch, capsys):
    monkeypatch.setattr(verify.guard, "write_atomic", read_only)
    assert verify.keep_levels(gw, {"disk": "ok"}, 1.0) is None
    verify.keep_after(gw, result(verify.Router(verify.SILENT, verify.WARN, ""), F))
    err = capsys.readouterr().err
    assert "tvgw verify: could not keep the checks' levels: " in err
    assert "tvgw verify: could not keep the home router's silence: " in err


WEEK_END = NOW + 7 * DAY  # the made-up week ends here, and --levels is run then


def week(tmp_path) -> Synth:
    """A made-up week of kept changes: `disk` warned for 3 hours in it, `clock_synced` changed only before it,
    `jobs` was first kept two days before its end, and nothing else changed."""
    synth = Synth(str(tmp_path / "w.db"))
    rows = [
        ("clock_synced", NOW - 2 * DAY, "warn", "ok"),
        ("disk", NOW - DAY, "fail", "ok"),
        ("disk", NOW + 3 * DAY, "ok", "warn"),
        ("disk", NOW + 3 * DAY + 3 * 3600, "warn", "ok"),
        ("jobs", WEEK_END - 2 * DAY, "ok", "held"),
    ]
    ledger.write(
        synth.conn,
        [ledger.Change(t, "verify", "check_level", n, {"from": a, "to": b}) for n, t, a, b in rows],
    )
    synth.conn.commit()
    return synth


def test_levels_says_how_long_each_check_spent_at_each_level_and_which_were_quiet(tmp_path, monkeypatch):
    monkeypatch.setattr(verify, "PROMOTED", frozenset({"clock_synced"}))  # quiet, and promoted: not listed
    synth = week(tmp_path)
    said = verify.levels_report(synth.conn, WEEK_END - 7 * DAY, WEEK_END)
    by_name = dict(line.split(": ", 1) for line in said[:-1])
    assert list(by_name) == list(verify.PLAIN)  # one line a check, in run order
    assert by_name["disk"] == "ok; warn for 3 hours"
    assert by_name["clock_synced"] == "ok; quiet the whole 7 days"
    assert by_name["jobs"] == "held; held for 2.0 days, kept since 2026-10-31"
    assert by_name["store_backup"] == "ok; quiet the whole 7 days"  # nothing kept, kept since before the week
    quiet = [
        n
        for n in verify.PLAIN
        if verify.FAIL_AFTER.get(n) == verify.FAIL and n not in ("disk", "jobs", "clock_synced")
    ]
    assert said[-1] == f"Quiet for 7 days and not yet promoted: {', '.join(quiet)}"
    assert "uplink_quality" not in said[-1]  # a warning for good is no promotion to wait for
    shorter = verify.levels_report(synth.conn, WEEK_END - 6 * 3600, WEEK_END)[-1]
    assert shorter.startswith("Quiet for 6 hours and not yet promoted: ") and "disk" in shorter
    assert "jobs" not in shorter  # held all of it


def test_levels_claims_nothing_before_the_first_kept_change(tmp_path, monkeypatch, capsys):
    synth = week(tmp_path)
    young = verify.levels_report(synth.conn, NOW - 3 * DAY, WEEK_END)  # every change is younger
    assert dict(line.split(": ", 1) for line in young[:-1])["store_backup"] == "ok; kept since 2026-10-24"
    assert young[-1] == "Quiet for 10 days and not yet promoted: none"
    conf = tmp_path / "tvgw.conf"
    pin_paths(monkeypatch, db_path=str(tmp_path / "empty.db"))
    conf.write_text("", encoding="utf-8")
    db.connect(str(tmp_path / "empty.db")).close()
    assert cli.main(["--conf", str(conf), "verify", "--levels"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert (
        out[0] == "ruleset: ok; no change kept yet"
        and out[-1] == "Quiet for 7 days and not yet promoted: none"
    )
