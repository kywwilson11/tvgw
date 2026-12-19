"""(review) `tvgw review` (design decision 128): every section's numbers from rows the test wrote, the
period's edges, an empty store and a store without a table, the JSON being the printed data, the output
without `--names` holding none of the made-up names the store holds, and the store not being touched.

The store is made up: three local days, documentation addresses, `example` names and one app called
`app.one`. The numbers in `EXPECTED` are counted by hand from the rows `build` writes."""

import dataclasses
import json
import os
import sqlite3
from datetime import datetime

import pytest
from conftest import pin_paths

from tvgw import budget, cli, db, ledger, review

D1, D2, D3, D4 = "2026-11-10", "2026-11-11", "2026-11-12", "2026-11-13"
# everything a reader of the store could not be told without --names
SECRETS = (
    "tracker.example",
    "ads.example",
    "cdn.example",
    "flip.example",
    "edge.example",
    "needed.example",
    "app.one",
    "203.0.113.7",
    "203.0.113.9",
    "hello.example",
)
FAILED_CHECK = "FAIL tv_route: via tun0, expected wlan0"
# times of day the TV's port and the live reading's silences carry: viewing, so only with --names
TV_TIMES = ("18:47", "22:31", "07:13", "10:20 to", "11:00")
ACTION = "Action: The gateway's self-check failed at least once. Run sudo tvgw doctor."


def at(day: str, clock: str = "00:00:00") -> float:
    """A local time, computed under the test's time zone."""
    return datetime.strptime(f"{day} {clock}", "%Y-%m-%d %H:%M:%S").timestamp()


def build(path: str, reports: str) -> None:
    """Writes the made-up record. Rows just outside [D1, D4) are there to be left out."""
    conn = db.connect(path)
    x = conn.executemany
    x(
        "INSERT INTO verify(t, ok, failures) VALUES (?, ?, ?)",
        [
            (at(D1) - 1, 0, json.dumps(["FAIL early_check"])),  # a second before the period
            (at(D1), 1, "[]"),  # the period's first second
            (at(D1, "02:00:00"), 0, json.dumps([FAILED_CHECK])),
            (at(D1, "03:00:00"), 0, json.dumps([FAILED_CHECK, "WARN dns_path: slow"])),
            (at(D2, "01:00:00"), 1, "[]"),
            (at(D3, "01:00:00"), 1, "[]"),
            (at(D4), 0, json.dumps(["FAIL edge_check"])),  # the period's end second: not in it
        ],
    )
    x(
        "INSERT INTO ingest_runs(t, seconds, stats, warnings) VALUES (?, 1, ?, ?)",
        [
            (at(D1, "01:00:00"), json.dumps({"pcaps": 2}), "[]"),
            (at(D1, "02:00:00"), json.dumps({"pcaps": 1}), json.dumps(["a log was short"])),
            (at(D2, "05:00:00"), json.dumps({"pcaps": 0}), None),
        ],
    )
    changes = [
        (at(D1, "04:00:00"), "apply", "apply"),
        (at(D1, "04:10:00"), "apply", "apply"),
        (at(D1, "04:11:00"), "apply_confirm", "apply"),
        (at(D1, "05:00:00"), "reboot", "sampler"),
        (at(D1, "06:00:00"), "owner_rule_change", "owner"),
        (at(D2, "10:00:00"), "uplink_dead", "verify"),
        (at(D2, "10:30:00"), "uplink_back", "verify"),
        (at(D2, "22:00:00"), "vpn_down", "sampler"),
        (at(D3, "00:30:00"), "vpn_up", "sampler"),
        (at(D1, "18:47:13"), "tv_link_up", "sampler"),  # the TV's own port: when it was switched on and off
        (at(D2, "22:31:29"), "tv_link_down", "sampler"),
        (at(D3, "07:13:41"), "tv_flap", "sampler"),
    ]
    ledger.write(
        conn,
        [
            ledger.Change(
                t, source, kind, "tracker.example" if kind == "owner_rule_change" else "x", {"why": "silent"}
            )
            for t, kind, source in changes
        ]
        + [
            ledger.Change(at(D3, "12:00:00"), "sampler", "pia_down", "Reconnecting", t_end=at(D3, "12:10:00"))
        ],
    )
    samples = [  # (t, boot, signal, connections, drops, temperature, memory)
        (at(D1) - 600, "boot-a", -60, 100, 0, 50.0, 80),
        (at(D1, "00:10:00"), "boot-a", -65, 200, 0, 51.5, 78),
        (at(D1, "00:20:00"), "boot-a", -71, 300, 5, 55.0, 60),
        (at(D1, "00:30:00"), "boot-a", -62, 100, 12, 52.0, 75),
        (at(D2, "00:10:00"), "boot-b", -64, 150, 2, 49.0, 90),
        (at(D2, "00:20:00"), "boot-b", -70, 150, 2, 48.0, 85),
    ]
    x(
        "INSERT INTO gw_samples(t, boot_id, wlan_signal, ct_count, ct_max, ct_drop, soc_temp, mem_avail_pct)"
        " VALUES (?, ?, ?, ?, 1000, ?, ?, ?)",
        [(t, boot, sig, ct, drop, temp, mem) for t, boot, sig, ct, drop, temp, mem in samples],
    )
    counters = {  # rule: [(when, packets, bytes)]; a count that falls is a reload
        "QUIC: force TCP+TLS so SNI is visible": [
            (at(D1) - 600, 10, 1000),
            (at(D1, "12:00:00"), 15, 1500),
            (at(D2, "12:00:00"), 3, 300),
            (at(D3, "12:00:00"), 3, 300),
            (at(D4), 999, 999),
        ],
        "names: TLS connections name-bound": [
            (at(D1) - 600, 0, 0),
            (at(D1, "12:00:00"), 7, 0),
            (at(D2, "12:00:00"), 7, 0),
            (at(D3, "12:00:00"), 9, 0),
        ],
        "in-path: mint: shadowed": [(at(D1) - 600, 0, 0), (at(D1, "12:00:00"), 1, 0)],
        "guard: spoofed source": [(at(D1) - 600, 0, 0), (at(D3, "12:00:00"), 4, 240)],
        "LG adtech port": [(at(D1) - 600, 0, 0), (at(D3, "12:00:00"), 0, 0)],
    }
    x(
        "INSERT INTO fw_counters(t, rule, packets, bytes) VALUES (?, ?, ?, ?)",
        [(t, rule, p, b) for rule, rows in counters.items() for t, p, b in rows],
    )
    x(
        "INSERT INTO gate(t, proto, dst, dport, raw) VALUES (?, 'tcp', '203.0.113.7', 443, '')",
        [(at(D1, "09:00:00"),), (at(D1, "09:01:00"),)],
    )
    x(
        "INSERT INTO gate_inpath(t, proto, dst, dport, raw) VALUES (?, 'tcp', '203.0.113.7', 443, '')",
        [(at(D2, "09:00:00"),)],
    )
    x(
        "INSERT INTO attention(t, state, proto, dst, sport, dport) VALUES (?, ?, 'tcp', '203.0.113.7', 4000, 443)",
        [(at(D1, "10:00:00"), "idle"), (at(D1, "10:01:00"), "idle"), (at(D1, "10:02:00"), "input")],
    )
    conn.execute(
        "INSERT INTO tls(t, dst, dport, sport, sni) VALUES (?, '203.0.113.7', 443, 4000, 'hello.example')",
        (at(D1, "10:00:00"),),
    )
    lookups = [  # (day, name, how many, blocked, reason)
        (D1, "tracker.example", 305, 1, "FilteredBlackList"),
        (D1, "cdn.example", 4, 0, "NotFilteredNotFound"),
        (D1, "flip.example", 1, 1, "FilteredBlackList"),
        (D2, "flip.example", 1, 0, "NotFilteredNotFound"),
        (D2, "ads.example", 3, 1, "FilteredBlackList"),
        (D2, "cdn.example", 2, 0, "NotFilteredNotFound"),
        (D2, "edge.example", 300, 1, "FilteredBlackList"),
        (D3, "needed.example", 2, 1, "FilteredSafeBrowsing"),
    ]
    x(
        "INSERT INTO dns(t, qname, qtype, blocked, reason) VALUES (?, ?, 'A', ?, ?)",
        [
            (at(day, "11:00:00") + i, name, blocked, reason)
            for day, name, n, blocked, reason in lookups
            for i in range(n)
        ],
    )
    x(
        "INSERT INTO hosts(name, first_seen) VALUES (?, ?)",
        [
            ("a.example", at(D1)),
            ("b.example", at(D3, "23:59:59")),
            ("c.example", at(D4)),
            ("d.example", at(D1) - 1),
        ],
    )
    x(
        "INSERT INTO tv_events(t, kind, value) VALUES (?, ?, ?)",
        [
            (at(D1, hm), "alive", None)
            for hm in ("10:00:00", "10:10:00", "10:20:00", "11:00:00", "11:10:00", "11:35:00")
        ]
        + [
            (at(D1, "09:00:00"), "power", "Active"),
            (at(D1, "09:05:00"), "app", "app.one"),
            (at(D1, "12:00:00"), "power", "Screen Saver"),
            (at(D1, "13:00:00"), "conn", "down"),
            (at(D2, "08:00:00"), "power", "Active"),
            (at(D2, "20:00:00"), "app", "app.one"),
        ],
    )
    x(
        "INSERT INTO flows(t_start, t_end, proto, dst, dport, sport, bytes_up, pkts_up, bytes_down, pkts_down)"
        " VALUES (?, ?, 'tcp', '203.0.113.9', 443, 4001, 3000000, 3000, 2000, 2)",
        [(at(D2, "14:00:00"), at(D2, "14:01:00"))],
    )
    meta = {
        "upload_budget": {"state": budget.PENDING, "due": None, "why": "db_days"},
        "system_updates": {"t": at(D3), "waiting": 4, "security": 1},
        "update_runs": [
            {"t": at(D1) - 60, "result": "installed"},
            {"t": at(D2, "03:00:00"), "result": "installed"},
            {"t": at(D2, "03:10:00"), "result": "waited"},
        ],
    }
    x("INSERT INTO meta(key, value) VALUES (?, ?)", [(k, json.dumps(v)) for k, v in meta.items()])
    conn.commit()
    conn.close()
    daily = os.path.join(reports, "daily")
    os.makedirs(daily)
    plain = {
        D1: ["Title", "  Protection: held most of the day (2 of 3 checks failed).", f"  {ACTION}"],
        D2: [
            "Title",
            "  Protection: held all day (1 of 1 check passed).",
            "  Action: nothing needs your attention.",
        ],
    }
    for day, lines in plain.items():
        with open(os.path.join(daily, f"{day}.json"), "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "firewall": {"runs": 3 if day == D1 else 1, "failed": 2 if day == D1 else 0},
                    "plain": lines,
                },
                fh,
            )


@pytest.fixture()
def store(tmp_path):
    build(str(tmp_path / "tvgw.db"), str(tmp_path / "reports"))
    return tmp_path


@pytest.fixture()
def conn(store):
    c = db.connect(str(store / "tvgw.db"), readonly=True)
    yield c
    c.close()


def period(store, lg, **kw) -> review.Period:
    return review.Period(at(D1), at(D4), reports_dir=str(store / "reports"), profile=profile_with(lg), **kw)


def profile_with(lg):
    return dataclasses.replace(lg, must_allow={"needed.example": "the made-up must-allow name"})


def section(conn, p, name):
    return review.run(conn, p, [name])[0]


def render(conf, capsys, *args) -> str:
    assert cli.main(["--conf", str(conf), *args]) == 0
    return capsys.readouterr().out


@pytest.fixture()
def conf(store, monkeypatch):
    path = store / "tvgw.conf"
    pin_paths(monkeypatch, db_path=str(store / "tvgw.db"), reports_dir=str(store / "reports"))
    path.write_text("TV_IP=10.0.0.5\n")
    return path


SPAN = ("review", "--since", D1, "--until", D3)

# what each section holds for the store above, counted by hand
EXPECTED = {
    "days": [
        (D1, 3, 2, 2, 1, 2, 0, 6, 0, 0),  # its applies' rows were written before their load had a word
        (D2, 1, 0, 1, 0, 0, 0, 4, 1, 30),
        (D3, 1, 0, 0, 0, 0, 0, 3, 0, 0),
    ],
    "checks": [
        ("dns_path", "WARN", 1, "2026-11-10 03:00", "2026-11-10 03:00"),
        ("tv_route", "FAIL", 2, "2026-11-10 02:00", "2026-11-10 03:00"),
    ],
    "ingest": [(3, 1, 27 * 60.0, 3)],
    "ledger": [
        ("apply", 2, "yes"),
        ("apply_confirm", 1, "yes"),
        ("owner_rule_change", 1, "no"),
        ("pia_down", 1, "no"),
        ("reboot", 1, "no"),
        ("tv_flap", 1, "no"),
        ("tv_link_down", 1, "no"),
        ("tv_link_up", 1, "no"),
        ("uplink_back", 1, "no"),
        ("uplink_dead", 1, "no"),
        ("vpn_down", 1, "no"),
        ("vpn_up", 1, "no"),
    ],
    "walls": [
        ("names: TLS connections name-bound", "counting", 9, 0, 2),
        ("QUIC: force TCP+TLS so SNI is visible", "refusing", 8, 800, 2),
        ("guard: spoofed source", "refusing", 4, 240, 1),
        ("in-path: mint: shadowed", "counting", 1, 0, 1),
    ],
    "counts": [
        (D1, "address gate", "gate", 2),
        (D1, "attention", "idle", 2),
        (D1, "attention", "input", 1),
        (D1, "mint shadow", "shadowed", 1),
        (D1, "name binding", "TLS connections name-bound", 7),
        (D2, "address gate", "in-path", 1),
        (D3, "name binding", "TLS connections name-bound", 2),
    ],
    "budget": [(D2, 1)],
    "lookups": [(D1, 310, 306), (D2, 306, 303), (D3, 2, 2)],
    "said": [
        (D1, "held most of the day (2 of 3 checks failed).", 3, 2, 3, 2, "yes"),
        (D2, "held all day (1 of 1 check passed).", 1, 0, 1, 0, "no"),
    ],
    "tv": [
        (D1, 6, 1, 1, 2, 3.0, 1.0, 20.0),
        (D2, 0, 1, 0, 1, 12.0, 0.0, 8.0),
        (D3, 0, 0, 0, 0, 0.0, 0.0, 0.0),
    ],  # with names
    "host": [(D1, 0, -71, 30.0, 12, 55.0, 60, 0), (D2, 1, -70, 15.0, 2, 49.0, 85, 1)],
}


@pytest.mark.parametrize("name", review.NAMES)
def test_every_section_counts_the_rows_that_were_written(conn, store, lg, name):
    s = section(conn, period(store, lg, uplink="vpn", names=name == "tv"), name)
    rows = EXPECTED[name]
    if name == "days":  # the VPN column only exists under UPLINK=vpn: D2 120 minutes, D3 the rest of the 40
        rows = [(*r, v) for r, v in zip(rows, (0, 120, 40), strict=True)]
    assert s.rows == rows
    assert len(s.columns) == len(s.rows[0]) and not s.empty


def test_the_notes_say_what_the_tables_cannot(conn, store, lg):
    p = period(store, lg)
    notes = {name: section(conn, p, name).notes for name in review.NAMES}
    assert notes["ledger"][0] == "Rows whose kind is not routine: 10."
    assert notes["lookups"] == [
        "Refusals by reason: FilteredBlackList 609, FilteredSafeBrowsing 2.",
        "Names refused more than 300 times: 1.",
        "New names first seen in the period: 2.",
        "Names that were both refused and answered: 1.",
        "Must-allow names refused: 1 (2 lookups).",
    ]  # edge.example, refused 300 times, is not over 300
    assert notes["counts"] == [
        f"address gate: above zero on 2 of 3 days; in the record since {D1}.",
        f"attention: above zero on 1 of 3 days; in the record since {D1}.",
        # a firewall counter is in the record from its first snapshot, which came before the period
        "mint shadow: above zero on 1 of 3 days; in the record since 2026-11-09.",
        "name binding: above zero on 2 of 3 days; in the record since 2026-11-09.",
    ]
    assert notes["budget"] == [
        "Stored state: pending.",
        f"Ceiling {budget.BUDGET_FLOOR} bytes net per destination-hour, from floor.",
    ]
    assert notes["said"] == [f"Days an action line was raised: 1 of 2: {D1}."]
    assert notes["tv"] == ["The live reading was silent for more than 25 minutes 1 times."]
    assert notes["host"] == [
        "Updates waiting at the last check: 4, 1 of them for security.",
        "Update runs in the period: 2 (installed 1, waited 1).",
    ]
    assert notes["walls"][0] == "names: TLS connections name-bound, per day: 2026-11-10 7, 2026-11-12 2"


def test_the_uplink_and_the_tunnel_are_minutes_of_the_day_they_fell_on(conn, store, lg):
    p = period(store, lg, uplink="vpn")
    assert review.minutes_by_day(review.silent_uplink(conn, p), p.days) == {D1: 0, D2: 30, D3: 0}
    # D2 22:00 to D3 00:30 is 120 and 30 minutes; the not-connected row of D3 12:00 adds its 10
    assert review.minutes_by_day(review.vpn_outages(conn, p), p.days) == {D1: 0, D2: 120, D3: 40}
    assert "minutes without the VPN" not in section(conn, period(store, lg), "days").columns


@pytest.mark.parametrize(
    ("kind", "detail", "counted"),
    [
        ("apply", {"routing": "unchanged", "load": "unchanged"}, 1),
        ("apply", {"routing": "changed", "load": "unchanged"}, 0),
        ("apply", {"routing": "unchanged", "load": "in place"}, 0),
        ("apply", {"routing": "unchanged"}, 0),
        ("apply_confirm", {"routing": "unchanged", "load": "unchanged"}, 0),
    ],
    ids=["unchanged", "routing changed", "loaded in place", "an older row", "not an apply"],
)
def test_an_apply_changed_nothing_only_when_its_row_says_its_routing_and_its_load_were_unchanged(
    tmp_path, kind, detail, counted
):
    """(ledger) Decision 136: the day's applies that changed nothing, beside its applies. A row written
    before the load had a word is never counted there."""
    conn = db.connect(str(tmp_path / "tvgw.db"))
    ledger.write(conn, [ledger.Change(at(D1, "04:00:00"), "apply", kind, "x", detail)])
    s = review.days(conn, review.Period(at(D1), at(D2)))
    applies = s.columns.index("applies")
    assert s.columns[applies + 1] == "changed nothing"
    assert s.rows[0][applies : applies + 2] == (int(kind == "apply"), counted)


@pytest.mark.parametrize(
    ("intervals", "joined"),
    [
        ([(0, 10), (5, 20)], [(0, 20)]),
        ([(0, 10), (10, 20)], [(0, 20)]),
        ([(0, 10), (11, 20)], [(0, 10), (11, 20)]),
        ([(5, 6), (0, 10)], [(0, 10)]),
    ],
)
def test_overlapping_stretches_are_counted_once(intervals, joined):
    assert review.merged(intervals) == joined


def test_the_period_includes_its_first_second_and_leaves_out_its_end(conn, store, lg):
    p = period(store, lg)
    assert section(conn, p, "days").rows[0][1:3] == (
        3,
        2,
    )  # D1 holds the row at 00:00:00, not the one a second before
    late = dataclasses.replace(p, start=at(D4), end=at(D4) + 1)
    assert section(conn, late, "days").rows[0][1:3] == (1, 1)  # the row at the end second of the other period
    assert [r[0] for r in section(conn, p, "checks").rows] == ["dns_path", "tv_route"]


def test_the_firewalls_first_change_reaches_back_to_the_snapshot_before_the_period(conn, store, lg):
    """The delta of a day's first snapshot is its difference from the one before the period, so a
    period that starts at noon of D1 still counts the move since the midnight snapshot."""
    p = dataclasses.replace(period(store, lg), start=at(D1, "12:00:00"))
    deltas = {(r, d): n for r, d, n, _ in review.counter_deltas(conn, p, "QUIC%")}
    quic = "QUIC: force TCP+TLS so SNI is visible"
    assert deltas == {(quic, D1): 5, (quic, D2): 3, (quic, D3): 0}


NEWEST = (D3, "12:00:00", 1)  # the newest row's second, and the second after it that the period ends at
MIDNIGHT_AFTER_D2 = (D3, "00:00:00", 0)


@pytest.mark.parametrize(
    ("days_back", "since", "until", "first", "end"),
    [
        (None, None, None, "2026-10-14", NEWEST),  # 30 local days, the last the newest row's
        (2, None, None, D2, NEWEST),
        (None, D2, None, D2, NEWEST),
        (None, None, D2, "2026-10-13", MIDNIGHT_AFTER_D2),  # until names the last day counted
        (None, D1, D2, D1, MIDNIGHT_AFTER_D2),
    ],
)
def test_the_period_comes_from_the_options(tmp_path, days_back, since, until, first, end):
    conn = db.connect(str(tmp_path / "tvgw.db"))
    conn.execute("INSERT INTO dns(t, qname, blocked) VALUES (?, 'x.example', 0)", (at(D3, "12:00:00"),))
    day, clock, plus = end
    assert review.period_for(conn, 0, days_back, since, until) == (at(first), at(day, clock) + plus)


def test_a_store_with_no_row_ends_its_period_now(tmp_path):
    conn = db.connect(str(tmp_path / "tvgw.db"))
    assert review.period_for(conn, at(D3), 1, None, None) == (at(D3), at(D3) + 1)


def test_a_day_with_no_row_is_still_a_day_of_the_period():
    p = review.Period(at(D1), at(D3, "00:00:01"))
    assert p.days == [D1, D2, D3]
    assert review.Period(at(D1), at(D2)).days == [D1]


@pytest.mark.parametrize(
    ("dropped", "changed"),
    [
        ("tv_events", {"tv"}),
        ("attention", {"counts"}),
        ("hosts", {"lookups"}),
        ("gate", {"counts"}),
        ("fw_counters", {"walls", "counts"}),
        ("gw_samples", {"host", "days"}),
    ],
)
def test_a_store_without_one_optional_table_still_prints_the_rest(store, lg, dropped, changed):
    full = db.connect(str(store / "tvgw.db"), readonly=True)
    p = period(store, lg)
    before = {s.name: s.as_dict() for s in review.run(full, p)}
    full.close()
    cut = sqlite3.connect(store / "tvgw.db")
    cut.execute(f"DROP TABLE {dropped}")
    cut.commit()
    cut.close()
    after = review.run(db.connect(str(store / "tvgw.db"), readonly=True), p)
    assert {s.name for s in after if s.as_dict() != before[s.name]} == changed
    assert len(after) == len(review.NAMES)


def test_an_empty_store_prints_every_section_as_nothing_recorded(tmp_path, capsys, monkeypatch):
    db.connect(str(tmp_path / "empty.db")).close()
    conf = tmp_path / "tvgw.conf"
    pin_paths(monkeypatch, db_path=str(tmp_path / "empty.db"))
    conf.write_text("TV_IP=10.0.0.5\n")
    out = render(conf, capsys, "review")
    assert out.count(review.NOTHING) == len(review.NAMES)
    assert out.splitlines()[0] == review.SAFE
    assert all(f"{name}: " in out for name in review.NAMES)


def test_json_is_the_data_the_text_prints(conf, store, lg, capsys):
    text = render(conf, capsys, *SPAN)
    data = json.loads(render(conf, capsys, *SPAN, "--json"))
    assert [s["name"] for s in data["sections"]] == list(review.NAMES) and data["says"] == review.SAFE
    assert data["since"] == D1 and data["until"] == D3
    for s in data["sections"]:
        assert f"{s['name']}: {s['title']}" in text
        for row in s["rows"]:
            assert all(("-" if c is None else str(c)) in text for c in row)
        assert all(note in text for note in s["notes"])
    assert text.splitlines()[:2] == [review.SAFE, f"Period: {D1} to {D3}, local days."]


def test_the_parser_names_the_sections_the_module_has():
    assert cli.REVIEW_SECTIONS == review.NAMES


def test_sections_can_be_picked_by_name(conf, capsys):
    data = json.loads(render(conf, capsys, *SPAN, "--section", "checks", "--section", "days", "--json"))
    assert [s["name"] for s in data["sections"]] == ["days", "checks"]  # the usual order, not the asked one


def test_without_names_nothing_the_store_names_is_printed(conf, capsys):
    for extra in ((), ("--json",)):
        out = render(conf, capsys, *SPAN, *extra)
        assert [s for s in SECRETS + TV_TIMES if s in out] == []
    assert "FilteredBlackList" in out  # the filter's own words stay


# what --names adds to a section's notes: (section, a line of them)
NAMED = [
    ("lookups", "The 5 most refused names:"),
    ("lookups", "   305  tracker.example"),
    ("lookups", "   300  edge.example"),  # among the most refused, though not over 300
    ("lookups", "Names refused more than 300 times:\n     305  tracker.example"),
    ("lookups", "Names that were both refused and answered:\n  flip.example"),
    ("lookups", "Must-allow names refused: 1 (2 lookups): needed.example."),
    ("ledger", f"{D1} 06:00  owner_rule_change (owner)  tracker.example"),
    ("counts", "       3  hello.example  203.0.113.7:443"),
    ("said", f"  {D1}  {ACTION}"),
    ("tv", f"{D1} 10:20 to {D1} 11:00  40 min"),
]


@pytest.mark.parametrize(("name", "line"), NAMED)
def test_with_names_a_section_adds_what_the_evaluation_needed(conn, store, lg, name, line):
    assert line in "\n".join(section(conn, period(store, lg, names=True), name).notes)
    assert line not in "\n".join(section(conn, period(store, lg), name).notes)


def test_the_output_says_on_its_first_line_which_kind_it_is(conf, capsys):
    named = render(conf, capsys, *SPAN, "--names")
    assert [t for t in TV_TIMES if t not in named] == []
    assert named.splitlines()[0] == review.PRIVATE
    assert render(conf, capsys, *SPAN).splitlines()[0] == review.SAFE


def test_with_names_the_tv_adds_hours_by_state(conn, store, lg):
    s = section(conn, period(store, lg, names=True), "tv")
    assert s.columns[5:] == ("Active (h)", "Screen Saver (h)", "no reading (h)")
    assert [r[5:] for r in s.rows] == [(3.0, 1.0, 20.0), (12.0, 0.0, 8.0), (0.0, 0.0, 0.0)]


def test_without_names_the_tv_is_one_row_for_the_period_and_a_count_of_gaps(conn, store, lg):
    """A reading that beats while the TV is on is its hours per day: a row per day, or the minutes it was
    silent, would tell when the TV was on."""
    s = section(conn, period(store, lg), "tv")
    assert (s.columns, s.rows) == (("kind", "rows"), [("alive", 6), ("app", 2), ("conn", 1), ("power", 3)])
    assert s.notes == ["The live reading was silent for more than 25 minutes 1 times."]


def test_without_names_the_tv_port_rows_are_counted_and_not_listed(conn, store, lg):
    private = section(conn, period(store, lg, names=True), "ledger")
    public = section(conn, period(store, lg), "ledger")
    assert public.rows == private.rows and ("tv_link_up", 1, "no") in public.rows
    assert (
        public.notes.count("Rows of the TV's own port are counted above and listed only with --names.") == 1
    )
    assert not any(k in "\n".join(public.notes) for k in ("tv_link", "tv_flap", "18:47"))
    assert all(f"{k}" in "\n".join(private.notes) for k in ("tv_link_up", "tv_link_down", "tv_flap"))


def test_the_command_writes_nothing(conf, store, capsys):
    path = store / "tvgw.db"
    before = (path.read_bytes(), os.stat(path).st_mtime_ns)
    render(conf, capsys, *SPAN, "--names")
    assert (path.read_bytes(), os.stat(path).st_mtime_ns) == before
    assert sorted(os.listdir(store)) == ["reports", "tvgw.conf", "tvgw.db"]  # no journal, no copy


@pytest.mark.parametrize(
    ("args", "words"),
    [
        (("--days", "0"), "--days takes"),
        (("--since", D3, "--until", D1), "--since must be"),
    ],
)
def test_a_period_that_cannot_be_is_a_usage_error(conf, capsys, args, words):
    assert cli.main(["--conf", str(conf), "review", *args]) == 2
    assert words in capsys.readouterr().err


@pytest.mark.parametrize(
    "args", [("--since", "yesterday"), ("--section", "nope"), ("--days", "3", "--since", D1)]
)
def test_options_that_do_not_parse_are_refused(conf, args):
    with pytest.raises(SystemExit) as stopped:
        cli.main(["--conf", str(conf), "review", *args])
    assert stopped.value.code == 2
