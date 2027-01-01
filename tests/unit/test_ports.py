"""(ports) `tvgw ports`: whether STRICT_PORTS and the clock port's narrowing have two clean weeks (design
decision 71).

A real store, written as `tvgw verify --record` and the hourly ingest leave it: counter snapshots every few
hours (the odd-port rule's count and the open clock port's, design decision 146), the odd-port rule's samples, the TV's flows (the
days it was online) and its answers (the names of an address). Each verdict is read back: not counted,
not two weeks yet, an entry that blocks it, too few days online, ready, and the probation report once on."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime

import pytest
from conftest import NOW, pin_paths

from tvgw import cli, db, ports, queries
from tvgw.config import Settings

DAY = 86400
STRICT_OFF = "STRICT_PORTS=no: count only"
STRICT_ON = "STRICT_PORTS: only web, NTP and DNS"
CLOSED = "clock port: closed, NTP to no server"


@pytest.fixture
def conn(tmp_path):
    c = db.connect(str(tmp_path / "tvgw.db"))
    yield c
    c.close()


def snapshots(conn, start: float, end: float, rule: str, every: float = 6 * 3600, value=lambda t: 0):
    t = start
    while t < end:
        conn.execute("INSERT INTO fw_counters(t, rule, packets, bytes) VALUES (?,?,?,0)", (t, rule, value(t)))
        conn.execute("INSERT OR REPLACE INTO verify(t, ok, failures) VALUES (?, 1, '[]')", (t,))
        t += every


def ntp_count(conn, start: float, end: float, sent_from=None, rule: str = queries.NTP_OPEN_RULE):
    """The snapshots of a count of the TV's NTP let through: the open clock port's counter, or the retired
    clock-server count's total (decision 146). It grows by 2 at each snapshot from `sent_from` on."""
    every = 6 * 3600
    sent = (
        (lambda t: 0)
        if sent_from is None
        else (lambda t: 0 if t < sent_from else 2 * (1 + int((t - sent_from) // every)))
    )
    snapshots(conn, start, end, rule, every, sent)


def online(conn, days: list[int]):
    """A flow on each of the given days before NOW (0 is today)."""
    conn.executemany(
        "INSERT INTO flows(t_start, t_end, proto, dst, dport) VALUES (?,?,?,?,443)",
        [(NOW - d * DAY - 3600, NOW - d * DAY - 3000, "tcp", "203.0.113.80") for d in days],
    )


def odd(conn, t: float, dst: str = "203.0.113.5", dport: int = 5222, proto: str = "TCP"):
    conn.execute("INSERT INTO oddport(t, proto, dst, dport, raw) VALUES (?,?,?,?,'')", (t, proto, dst, dport))


def answer(conn, t: float, name: str, addr: str):
    conn.execute(
        "INSERT INTO dns(t, qname, qtype, answers, blocked) VALUES (?, ?, 'A', ?, 0)", (t, name, f"A:{addr}")
    )


# ---- unusual ports ---------------------------------------------------------------------------------------


def test_with_no_count_there_is_nothing_to_judge(conn):
    r = ports.strict_readiness(conn, NOW, "no")
    assert r.state == ports.NOT_COUNTED and "Not counted yet" in r.line and r.how == []


def test_a_count_shorter_than_two_weeks_says_when_they_end(conn):
    snapshots(conn, NOW - 5 * DAY, NOW, STRICT_OFF)
    online(conn, range(5))
    r = ports.strict_readiness(conn, NOW, "no")
    assert r.state == ports.WAITING and r.due == pytest.approx(NOW + 9 * DAY)
    assert r.line == (
        "Not ready yet: the count started on 21 October, and its 14 days end on 4 November. No unusual port"
        " so far."
    )


def test_two_clean_weeks_with_the_tv_online_are_ready_on_probation(conn):
    snapshots(conn, NOW - 20 * DAY, NOW, STRICT_OFF)
    online(conn, range(0, 14, 1))
    r = ports.strict_readiness(conn, NOW, "no")
    assert r.state == ports.READY and r.counted == 0 and r.online_days == 14
    assert r.line == (
        "Ready to refuse on probation: no unusual port in the 14 days to 26 October (the TV was online on 14"
        " of them)."
    )
    assert r.how[0].startswith(
        "To switch: set STRICT_PORTS=yes in /etc/tvgw/tvgw.conf, then run sudo tvgw-apply."
    )
    assert "To undo it: set STRICT_PORTS=no" in r.how[1]


def test_a_tv_that_was_mostly_off_is_too_few_days_to_tell(conn):
    snapshots(conn, NOW - 20 * DAY, NOW, STRICT_OFF)
    online(conn, [1, 2, 3])
    r = ports.strict_readiness(conn, NOW, "no")
    assert r.state == ports.WAITING and "online on only 3 of the last 14 days" in r.line


def test_an_unusual_port_blocks_it_names_the_destination_and_says_when_the_clean_run_could_end(conn):
    snapshots(conn, NOW - 20 * DAY, NOW, STRICT_OFF, value=lambda t: 0 if t < NOW - 3 * DAY else 4)
    online(conn, range(14))
    odd(conn, NOW - 3 * DAY + 60)
    odd(conn, NOW - 3 * DAY + 120)
    odd(conn, NOW - 30 * DAY, dport=9999)  # before the window: not listed
    answer(conn, NOW - 3 * DAY, "chat.example.net", "203.0.113.5")
    r = ports.strict_readiness(conn, NOW, "no")
    assert r.state == ports.BLOCKED and r.counted == 4
    assert r.due == pytest.approx(NOW - 3 * DAY + 120 + 14 * DAY)
    assert r.line == (
        "Not ready: the TV made 4 connection attempts to unusual ports in the last 14 days, the last on 23"
        " October. 14 clean days would end on 6 November if no other comes."
    )
    assert r.rows == [
        {
            "proto": "tcp",
            "dport": 5222,
            "dst": "203.0.113.5",
            "samples": 2,
            "first": NOW - 3 * DAY + 60,
            "last": NOW - 3 * DAY + 120,
            "name": "chat.example.net",
        }
    ]


def test_the_counter_alone_blocks_it_when_the_log_lost_the_samples(conn):
    snapshots(conn, NOW - 20 * DAY, NOW, STRICT_OFF, value=lambda t: 0 if t < NOW - 2 * DAY else 1)
    online(conn, range(14))
    r = ports.strict_readiness(conn, NOW, "no")
    assert r.state == ports.BLOCKED and r.counted == 1 and r.rows == []


def test_once_on_it_is_the_probation_report(conn):
    snapshots(conn, NOW - 20 * DAY, NOW - 6 * DAY, STRICT_OFF)
    snapshots(conn, NOW - 6 * DAY, NOW, STRICT_ON, value=lambda t: 0 if t < NOW - DAY else 2)
    r = ports.strict_readiness(conn, NOW, "yes")
    assert r.state == ports.ON and r.refused == 2
    assert r.line == (
        "STRICT_PORTS=yes since 20 October, on probation: it refused 2 connection attempts to unusual ports"
        " in the last 14 days."
    )
    assert "sudo tvgw refused" in r.how[0] and "STRICT_PORTS=no" in r.how[1]


def test_six_hundred_addresses_are_named_in_chunks_and_never_crash_the_reading(conn):
    """The review's B: one scan of 2N LIKE terms passes SQLite's limit of 1,000 at 500 addresses and
    raised "Expression tree is too large", which no caller catches. Each address is named from the TV's
    answers NTP_NAMED_CHUNK at a time, an address as a whole token."""
    addrs = [f"10.{i // 250}.{i % 250}.1" for i in range(600)]
    answer(conn, NOW - 100, "a.example.com", addrs[0])
    answer(conn, NOW - 100, "z.example.com", addrs[-1])
    answer(conn, NOW - 100, "near.example.org", f"{addrs[1]}0")  # a longer address, not this one
    scans = []
    conn.set_trace_callback(lambda sql: scans.append(sql) if "FROM dns" in sql else None)
    named = queries._answered(conn, addrs, NOW - DAY, NOW)
    conn.set_trace_callback(None)
    assert len(scans) == 3 and named[addrs[0]] == {"a.example.com": NOW - 100}
    assert named[addrs[-1]] == {"z.example.com": NOW - 100} and named[addrs[1]] == {}


# ---- the clock port --------------------------------------------------------------------------------------


COUNTS = pytest.mark.parametrize(
    "rule", [queries.NTP_OPEN_RULE, queries.NTP_RULE], ids=["the open rule", "the retired count"]
)


@COUNTS
def test_the_clock_count_before_its_two_weeks_says_when_they_end(conn, rule):
    ntp_count(conn, NOW - 2 * DAY, NOW, rule=rule)
    online(conn, [0, 1])
    r = ports.clock_readiness(conn, NOW, None, "any")
    assert r.state == ports.WAITING and r.counted == 0
    assert r.line == (
        "Not ready yet: the NTP count started on 24 October, and its 14 days end on 7 November. So far the TV"
        " sent NTP to no server."
    )


def test_two_weeks_without_ntp_are_ready_to_close(conn, lg):
    ntp_count(conn, NOW - 16 * DAY, NOW)
    online(conn, range(10))
    r = ports.clock_readiness(conn, NOW, lg, "any")
    assert r.state == ports.READY
    assert r.line == (
        "Ready to close on probation: the TV sent NTP to no server in the 14 days to 26 October (it was online"
        " on 10 of them)."
    )
    assert r.how[0].startswith("To switch: set CLOCK_PORT=none in /etc/tvgw/tvgw.conf")


@COUNTS
def test_ntp_let_through_in_the_two_weeks_blocks_closing(conn, rule):
    """Sixteen snapshots in the last four days, each 2 more: 32 requests, and no server to name."""
    ntp_count(conn, NOW - 16 * DAY, NOW, sent_from=NOW - 4 * DAY, rule=rule)
    online(conn, range(10))
    r = ports.clock_readiness(conn, NOW, None, "any")
    assert (r.state, r.counted, r.rows) == (ports.BLOCKED, 32, [])
    assert r.line == (
        "Not ready: the TV sent 32 NTP requests in the last 14 days: closing the port would cut its clock off."
    )


def test_a_gateway_upgraded_today_reads_the_retired_counts_requests_and_the_open_rules_together(conn):
    """(decision 146) Weeks of the retired count's samples, then the open rule's since today's apply: the
    TV's NTP before the upgrade still holds the port open, and what it sent since adds to it. Before, the
    open rule's counter was read by nothing."""
    upgraded = NOW - DAY / 2
    ntp_count(conn, NOW - 16 * DAY, upgraded, sent_from=NOW - 2 * DAY, rule=queries.NTP_RULE)  # 12
    ntp_count(conn, upgraded, NOW, sent_from=NOW - 6 * 3600)  # 2 since the upgrade
    assert ports.ntp_seen_recorded(conn, NOW) == 14
    assert ports.clock_readiness(conn, NOW, None, "any").counting_since == NOW - 16 * DAY


def test_with_no_ntp_count_it_says_how_to_start_one(conn):
    r = ports.clock_readiness(conn, NOW, None, "any")
    assert r.state == ports.NOT_COUNTED and "sudo tvgw-apply loads it" in r.line


def test_once_closed_it_is_the_probation_report(conn):
    snapshots(conn, NOW - 3 * DAY, NOW, CLOSED, value=lambda t: 0 if t < NOW - DAY else 3)
    r = ports.clock_readiness(conn, NOW, None, "none")
    assert r.state == ports.ON and r.refused == 3
    assert r.line == "The clock port is closed, on probation: it refused 3 NTP requests in the last 14 days."


# ---- a wall on auto (design decision 160) ----------------------------------------------------------------

AUTO = Settings(strict_ports="auto", clock_port="auto")


def reading(
    wall: str, state: str, since_days: float = 20, online: int = 14, counted: int = 0
) -> ports.Readiness:
    """A wall's reading, as strict_readiness and clock_readiness give it while the wall is down."""
    return ports.Readiness(
        wall, state, "", ports.DOWN[wall], NOW - since_days * DAY, online_days=online, counted=counted
    )


CLOSED_CLOCK = ports.Decided("none", NOW, ports.CLEAN)


def decided(wall: str, days_ago: float, why: str) -> ports.Decided:
    value = ports.UP[wall] if why == ports.CLEAN else ports.DOWN[wall]
    return ports.Decided(value, NOW - days_ago * DAY, why)


@pytest.mark.parametrize("wall", ["strict", "clock"])
@pytest.mark.parametrize(
    ("state", "more", "was", "now"),
    [
        (ports.READY, {}, None, (0, ports.CLEAN)),
        (ports.READY, {}, (3, ports.CLEAN), (3, ports.CLEAN)),  # a night that was not quiet: the same date
        (ports.READY, {}, (20, ports.USES_IT), (0, ports.CLEAN)),  # 14 later days were clean
        (ports.BLOCKED, {"counted": 4}, None, (0, ports.USES_IT)),
        (ports.BLOCKED, {"counted": 4, "since_days": 14, "online": 7}, None, (0, ports.USES_IT)),
        (ports.BLOCKED, {"counted": 4}, (20, ports.USES_IT), (20, ports.USES_IT)),  # said once
        (ports.BLOCKED, {"counted": 4, "since_days": 13.9}, None, None),  # the count has not ended
        (ports.BLOCKED, {"counted": 4, "online": 6}, None, None),
        (ports.WAITING, {"online": 6}, None, None),
        (ports.WAITING, {"online": 6}, (20, ports.USES_IT), (20, ports.USES_IT)),
        (ports.WAITING, {"since_days": 1}, (20, ports.CLEAN), None),  # up in the file, and not built
        (ports.NOT_COUNTED, {}, None, None),
        (ports.READY, {}, (29.9, ports.TAKEN_DOWN), (29.9, ports.TAKEN_DOWN)),
        (ports.BLOCKED, {"counted": 4}, (29.9, ports.TAKEN_DOWN), (29.9, ports.TAKEN_DOWN)),
        (ports.READY, {}, (30, ports.TAKEN_DOWN), (0, ports.CLEAN)),
        *((ports.READY, {}, (29.9, why), (29.9, why)) for why in (ports.BY_HAND, ports.TEST_FAILED)),
        *((ports.READY, {}, (30, why), (0, ports.CLEAN)) for why in (ports.BY_HAND, ports.TEST_FAILED)),
        (ports.READY, {}, (1, ports.UNDONE), (0, ports.CLEAN)),  # tried again the next night
        (ports.WAITING, {"online": 6}, (1, ports.UNDONE), (1, ports.UNDONE)),
        (ports.ON, {}, (40, ports.CLEAN), (40, ports.CLEAN)),
        (ports.ON, {"counted": 4}, None, None),  # closed by hand before the setting said auto
    ],
)
def test_a_wall_on_auto_goes_up_after_two_clean_weeks_and_stays_open_for_a_tv_that_uses_it(
    wall, state, more, was, now
):
    before = {wall: decided(wall, *was)} if was else {}
    assert ports.decide([reading(wall, state, **more)], before, NOW) == (
        {wall: decided(wall, *now)} if now else {}
    )


@pytest.mark.parametrize("was", [None, (20, ports.USES_IT)])
def test_the_clock_wall_is_not_decided_up_while_the_apply_would_hold_the_port_open(was):
    """A forget took the samples and kept their number, so the reading is clean and tvgw-apply, which asks
    `tvgw ports --ntp-seen`, would leave the port open. The hold is the clock's alone."""
    before = {"clock": decided("clock", *was)} if was else {}
    readings = [reading("strict", ports.READY), reading("clock", ports.READY)]
    assert ports.decide(readings, before, NOW, clock_held=True) == {
        "strict": decided("strict", 0, ports.CLEAN),
        **before,
    }


@pytest.mark.parametrize(
    ("state", "was", "now"),
    [
        (ports.READY, None, None),
        (ports.READY, (20, ports.USES_IT), (20, ports.USES_IT)),
        (ports.BLOCKED, None, (0, ports.USES_IT)),
        (ports.ON, (40, ports.CLEAN), (40, ports.CLEAN)),
    ],
)
def test_no_wall_goes_up_on_a_tv_nothing_watches(state, was, now):
    """(decision 161) The watch is what takes a wall down again, and it reads which app is in front."""
    before = {"strict": decided("strict", *was)} if was else {}
    assert ports.decide([reading("strict", state)], before, NOW, watched=False) == (
        {"strict": decided("strict", *now)} if now else {}
    )


@pytest.mark.parametrize(
    ("days_ago", "power", "app", "tests", "waits"),
    [
        (13, "Active", "com.example.app", True, ""),
        (13, "Active", "com.example.app", False, ports.CANNOT_TEST),
        (15, "Active", "com.example.app", True, ports.UNWATCHED),
        (13, "unknown", "com.example.app", True, ports.UNWATCHED),
        (15, "Active", "com.example.app", False, ports.UNWATCHED),
        (13, "Active", None, True, ports.UNWATCHED),
        (13, "Active", "", True, ports.UNWATCHED),
    ],
)
def test_a_gateway_that_cannot_watch_or_cannot_test_says_why_it_closes_nothing(
    conn, days_ago, power, app, tests, waits
):
    """(0.10.1) A reading that says the TV is on and not which app is in front, a Samsung's, is no watch: a
    wall went up on it that nothing could take down."""
    conn.execute("INSERT INTO tvstate(t, power, app) VALUES (?, ?, ?)", (NOW - days_ago * DAY, power, app))
    s = replace(AUTO, tv_probe="on", apply_confirm="revert", revert_supported="yes" if tests else "no")
    assert ports.waits(conn, s, NOW) == waits


def test_what_was_decided_is_read_back_and_a_line_that_is_not_whole_decides_nothing(tmp_path):
    both = {"strict": decided("strict", 3, ports.CLEAN), "clock": decided("clock", 1, ports.USES_IT)}
    ports.write_decided(str(tmp_path), both)
    path = tmp_path / ports.DECIDED
    assert path.read_text() == (
        f"clock any {NOW - DAY:.0f} the TV uses it\nstrict yes {NOW - 3 * DAY:.0f} counted clean\n"
    )
    assert path.stat().st_mode & 0o777 == 0o644 and ports.read_decided(str(tmp_path)) == both
    path.write_text(
        "strict none 1 counted clean\nstrict yes soon counted clean\nstrict yes 1 a whim\nother yes 1 taken down\n"
        "clock none 5 counted clean\nclock any 6 taken down\n"
    )
    assert ports.read_decided(str(tmp_path)) == {"clock": ports.Decided("none", 5.0, ports.CLEAN)}
    path.unlink()
    assert ports.read_decided(str(tmp_path)) == {}


def test_one_walls_line_is_written_beside_the_others(tmp_path):
    here, tried = str(tmp_path), ports.Decided("no", NOW, ports.UNDONE, 2)
    for wall, d in (("clock", CLOSED_CLOCK), ("strict", tried)):
        ports.put_decided(here, wall, d)
    assert (tmp_path / ports.DECIDED).read_text().endswith(f"strict no {NOW:.0f} its apply was undone 2\n")
    assert ports.read_decided(here) == {"clock": CLOSED_CLOCK, "strict": tried}
    ports.put_decided(here, "strict", None)
    assert (
        ports.read_decided(here)
        == ports.closed_by_itself(replace(AUTO, state_dir=here))
        == {"clock": CLOSED_CLOCK}
    )
    assert ports.closed_by_itself(replace(AUTO, state_dir=here, clock_port="none")) == {}  # the owner's


STRICT_COUNTS = "The gateway counts by itself, and closes these ports after 14 clean days, on a night when the TV is quiet."


@pytest.mark.parametrize(
    ("wall", "state", "was", "line", "how"),
    [
        ("strict", ports.WAITING, None, "as read", [STRICT_COUNTS]),
        ("strict", ports.READY, None, "as read", [STRICT_COUNTS]),
        (
            "strict",
            ports.ON,
            (3, ports.CLEAN),
            "The gateway closed these ports on 23 October, after 14 days in which the TV never used them. It"
            " refused 2 connection attempts in the last 14 days.",
            ["where to look"],
        ),
        (
            "clock",
            ports.ON,
            (3, ports.CLEAN),
            "The gateway closed the clock port on 23 October, after 14 days in which the TV never used it. It"
            " refused 2 NTP requests in the last 14 days.",
            ["where to look"],
        ),
        ("strict", ports.ON, None, "as read", ["where to look"]),  # closed by hand before it was auto
        (
            "strict",
            ports.READY,
            (3, ports.TAKEN_DOWN),
            "The gateway opened these ports again on 23 October, and leaves them open until 22 November.",
            [],
        ),
        ("strict", ports.READY, (30, ports.TAKEN_DOWN), "as read", [STRICT_COUNTS]),
        (
            "clock",
            ports.READY,
            (3, ports.BY_HAND),
            "You opened the clock port again on 23 October, and the gateway leaves it open until 22 November.",
            [],
        ),
        (
            "strict",
            ports.READY,
            (3, ports.TEST_FAILED),
            "The gateway tried 3 nights to close these ports, and its own test failed each time, so it leaves"
            " them open until 22 November.",
            [],
        ),
        (
            "strict",
            ports.READY,
            (0, ports.UNTESTED),
            "as read",
            ["The gateway waits: its own test did not pass last night."],
        ),
        ("strict", ports.READY, (0, ports.UNDONE), "as read", [STRICT_COUNTS]),
        (
            "clock",
            ports.BLOCKED,
            (3, ports.USES_IT),
            "The TV sets its clock over the clock port, so the gateway leaves it open.",
            [
                "Decided on 23 October. The gateway looks again each night, and closes the clock port after 14"
                " clean days."
            ],
        ),
        (
            "strict",
            ports.BLOCKED,
            (3, ports.USES_IT),  # a forget since then took the number with it
            "The TV uses unusual ports, so the gateway leaves them open.",
            [
                "Decided on 23 October. The gateway looks again each night, and closes these ports after 14 clean"
                " days."
            ],
        ),
    ],
)
def test_a_wall_on_auto_says_its_state_and_never_which_setting_to_edit(conn, wall, state, was, line, how):
    r = replace(reading(wall, state), line="as read", refused=2, how=["where to look", "edit the settings"])
    ports.say_auto(conn, r, decided(wall, *was) if was else None, NOW)
    assert (r.line, r.how) == (line, how)


@pytest.mark.parametrize("waits", [ports.CANNOT_TEST, ports.UNWATCHED])
@pytest.mark.parametrize(
    ("state", "why", "said"),
    [
        (ports.READY, None, True),
        (ports.READY, ports.UNTESTED, True),
        (ports.BLOCKED, ports.USES_IT, True),
        (ports.ON, ports.CLEAN, False),
        (ports.READY, ports.TAKEN_DOWN, False),
    ],
)
def test_an_open_wall_says_what_the_gateway_waits_for(conn, state, why, said, waits):
    r = replace(reading("strict", state), how=["where to look"])
    ports.say_auto(conn, r, decided("strict", 0, why) if why else None, NOW, waits)
    assert (r.how == [waits]) is said and (waits in r.how) is said


@pytest.mark.parametrize(
    ("wall", "line"),
    [
        (
            "strict",
            "An app failed to start while the gateway was refusing an unusual port. The gateway opened those ports"
            " again, and leaves them open for 30 days.",
        ),
        (
            "clock",
            "An app failed to start while the gateway was refusing the clock port. The gateway opened it again,"
            " and leaves it open for 30 days.",
        ),
    ],
)
def test_the_brief_says_a_wall_was_taken_down_on_its_day_and_the_file_keeps_no_time_of_it(
    conn, tmp_path, wall, line
):
    """The second would say when the TV was in use, and a forget keeps the file."""
    here = replace(AUTO, state_dir=str(tmp_path))
    d, today = ports.taken_down(wall, NOW), ports.midnight(NOW)
    assert d == ports.Decided(ports.DOWN[wall], today, "taken down") and today < NOW
    ports.write_decided(here.state_dir, {wall: d})
    for a, b, told in (
        (today, today + DAY, [line]),
        (NOW - 60, NOW, [line]),  # a window that began later that day
        (today - DAY, today, []),
        (today + DAY, today + 2 * DAY, []),
    ):
        assert ports.brief_lines(conn, here, a, b) == told
    ports.write_decided(here.state_dir, {wall: ports.taken_down(wall, NOW, ports.BY_HAND)})
    assert ports.brief_lines(conn, here, today, NOW) == []  # the owner knows


def test_the_brief_says_the_end_of_a_count_on_the_day_it_was_decided_and_the_command_since(
    tmp_path, monkeypatch, capsys
):
    """Design decision 146: a count ends in a line somebody reads, not in a wait for a person."""
    path = tmp_path / "tvgw.db"
    c = db.connect(str(path))
    snapshots(c, NOW - 20 * DAY, NOW, STRICT_OFF, value=lambda t: 0 if t < NOW - 3 * DAY else 4)
    ntp_count(c, NOW - 20 * DAY, NOW)
    online(c, range(14))
    c.execute("INSERT INTO ingest_runs(t, seconds) VALUES (?, 1)", (NOW - 20 * DAY,))
    c.commit()
    line = "The TV uses unusual ports (4 attempts in 14 days), so the gateway leaves them open."
    ports.write_decided(str(tmp_path), {"strict": ports.Decided("no", NOW - DAY, ports.USES_IT)})
    here = replace(AUTO, state_dir=str(tmp_path))
    assert ports.brief_lines(c, here, NOW - DAY, NOW) == [line]
    assert ports.brief_lines(c, here, NOW - DAY + 1, NOW) == ports.brief_lines(c, here, 0, NOW - DAY) == []
    assert ports.brief_lines(c, replace(here, strict_ports="no"), NOW - DAY, NOW) == []  # no longer auto's
    c.close()
    applied = tmp_path / "settings.applied"
    applied.write_text(
        "STRICT_PORTS=auto\nSTRICT_PORTS_USED=no\nCLOCK_PORT=auto\nCLOCK_PORT_PROFILE=any\nCLOCK_PORT_USED=any\n"
    )
    monkeypatch.setattr(cli, "APPLIED", str(applied))
    pin_paths(monkeypatch, db_path=str(path), state_dir=str(tmp_path))
    conf = tmp_path / "tvgw.conf"
    conf.write_text("STRICT_PORTS=auto\nCLOCK_PORT=auto\n")
    assert cli.main(["--conf", str(conf), "ports"]) == 0
    out = capsys.readouterr().out
    assert out.startswith(f"Unusual ports (STRICT_PORTS=auto, open; counted since 6 October):\n  {line}\n")
    assert "Clock port (NTP open to any server, as CLOCK_PORT=auto says; counted since 6 October):" in out
    assert out.count(f"  {ports.UNWATCHED}\n") == 2  # no reading of this TV's state
    assert "To switch" not in out and "/etc/tvgw/tvgw.conf" not in out
    day = datetime.fromtimestamp(NOW - DAY).strftime("%Y-%m-%d")
    for style, said in (("--plain", f"\n  {line}\n"), ("--full", f"\n{line}\n")):
        assert cli.main(["--conf", str(conf), "brief", day, style]) == 0
        assert said in capsys.readouterr().out


# ---- what is in force, the command -----------------------------------------------------------------------


def test_what_is_in_force_comes_from_the_last_apply_else_the_settings():
    s = Settings()
    assert ports.in_force(s, {}) == ("no", "any", "the profile's [firewall] ntp")
    applied = {
        "STRICT_PORTS": "yes",
        "CLOCK_PORT": "profile",
        "CLOCK_PORT_PROFILE": "none",
        "CLOCK_PORT_USED": "none",
    }
    assert ports.in_force(s, applied) == ("yes", "none", "the profile's [firewall] ntp = none")
    unread = {"CLOCK_PORT": "profile", "CLOCK_PORT_PROFILE": "unread", "CLOCK_PORT_USED": "any"}
    assert ports.in_force(s, unread)[2] == "the profile's [firewall] ntp could not be read at the last apply"
    assert ports.in_force(s, {"CLOCK_PORT": "none", "CLOCK_PORT_USED": "any"})[1:] == (
        "any",
        "CLOCK_PORT=none",
    )
    assert ports.in_force(Settings(clock_port="none"), {}) == ("no", "none", "CLOCK_PORT=none")
    # (decision 160) auto refuses nothing until an apply recorded that it does
    assert ports.in_force(AUTO, {}) == ("no", "any", "CLOCK_PORT=auto")
    both = {
        "STRICT_PORTS": "auto",
        "STRICT_PORTS_USED": "yes",
        "CLOCK_PORT": "auto",
        "CLOCK_PORT_USED": "none",
    }
    assert ports.in_force(AUTO, both) == ("yes", "none", "CLOCK_PORT=auto")


def test_the_command_prints_both_walls_and_changes_nothing(tmp_path, monkeypatch, capsys, lg):
    path = tmp_path / "tvgw.db"
    c = db.connect(str(path))
    snapshots(c, NOW - 20 * DAY, NOW, STRICT_OFF)
    ntp_count(c, NOW - 2 * DAY, NOW)
    online(c, range(14))
    c.commit()
    c.close()
    applied = tmp_path / "settings.applied"
    applied.write_text("STRICT_PORTS=no\nCLOCK_PORT=profile\nCLOCK_PORT_PROFILE=any\nCLOCK_PORT_USED=any\n")
    monkeypatch.setattr(cli, "APPLIED", str(applied))
    before = path.read_bytes()
    conf = tmp_path / "tvgw.conf"
    conf.write_text("")
    assert cli.main(["--conf", str(conf), "--db", str(path), "ports"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0] == "Unusual ports (STRICT_PORTS=no; counted since 6 October):"
    assert out[1].startswith("  Ready to refuse on probation: no unusual port in the 14 days to 26 October")
    clock = out.index(
        "Clock port (NTP open to any server, as the profile's [firewall] ntp = any says; counted since 24 October):"
    )
    assert out[clock + 1].startswith("  Not ready yet: the NTP count started on 24 October")
    assert out[-1] == "tvgw ports read the gateway's own record; it changed nothing."
    assert path.read_bytes() == before
    assert cli.main(["--conf", str(conf), "--db", str(path), "ports", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert [w["wall"] for w in doc["walls"]] == ["strict", "clock"]
    assert [w["state"] for w in doc["walls"]] == ["ready", "waiting"]


@COUNTS
def test_ntp_seen_is_what_the_apply_reads_before_it_closes_the_clock_port(tmp_path, capsys, rule):
    """(review B2) The record the kernel's counter cannot keep across a reboot: the TV's NTP requests the
    store holds for the last 14 days, from the open rule's samples (decision 146) or the retired count's.
    No store at all is no record; one that cannot be opened is an error."""
    conf = tmp_path / "tvgw.conf"
    conf.write_text("")
    path = tmp_path / "tvgw.db"
    assert cli.main(["--conf", str(conf), "--db", str(path), "ports", "--ntp-seen"]) == 0
    assert capsys.readouterr().out == "ntp_requests=0\nntp_record=none\n" and not path.exists()
    c = db.connect(str(path))
    ntp_count(c, NOW - 3 * DAY, NOW, sent_from=NOW - DAY, rule=rule)
    c.commit()
    c.close()
    assert cli.main(["--conf", str(conf), "--db", str(path), "ports", "--ntp-seen"]) == 0
    assert capsys.readouterr().out == "ntp_requests=8\nntp_record=counted\n"
    path.write_bytes(b"not a store")
    with pytest.raises(SystemExit) as stop:
        cli.main(["--conf", str(conf), "--db", str(path), "ports", "--ntp-seen"])
    assert stop.value.code not in (0, None)
