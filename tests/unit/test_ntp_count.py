"""(ports) The count of the TV's NTP in the brief (design decision 146).

tvgw-apply counts the TV's NTP on the clock port's own rule: the rule that lets UDP 123 through (any) and
the rule that refuses it (none) each carry a counter, stored by `tvgw verify --record` with the others
(tests/unit/test_clock_port.py holds the script). The retired clock-server count's rows stay in the store
until retention removes them, and its total is read beside the open rule's. The brief says how many
requests the port let through, or refused, and neither is part of what the firewall held. Everything here
runs on rows written by hand."""

import io

import pytest
from conftest import NOW

from tvgw import analyst, cli, db, queries

T0 = 1792990800.0  # 2026-10-26 00:00 CDT, the start of the fixtures' day (conftest.NOW is 10:00)
DAY = ("2026-10-26", T0, T0 + 86400)


@pytest.fixture()
def conn(gateway, lg):
    from conftest import fake_extract, fake_oddport

    from tvgw import ingest

    ingest.run(
        gateway, lg, extract=fake_extract, oddport_lines=fake_oddport, gate_lines=lambda since: [], lock=False
    )
    c = db.connect(gateway.db_path)
    yield c
    c.close()


def counted(conn, rows: list[tuple[float, str, int]]) -> None:
    conn.executemany("INSERT INTO fw_counters(t, rule, packets, bytes) VALUES (?,?,?,0)", rows)
    conn.commit()


def test_with_no_ntp_the_brief_prints_what_it_printed_before(conn, lg):
    """The count adds a line only when the port let the TV's NTP through: a day whose snapshots saw none
    reads as before, line for line."""
    counted(conn, [(T0 + 600, queries.NTP_OPEN_RULE, 0), (T0 + 1200, queries.NTP_OPEN_RULE, 0)])
    o = queries.brief(conn, DAY[0], lg, now=NOW + 3600)
    assert o["ntp"] == {"requests": 0}
    with_key, without = io.StringIO(), io.StringIO()
    cli.render_brief(o, with_key)
    cli.render_brief({k: v for k, v in o.items() if k != "ntp"}, without)
    assert with_key.getvalue() == without.getvalue()
    assert "Clock port open" not in with_key.getvalue()


@pytest.mark.parametrize(
    "rule", [queries.NTP_OPEN_RULE, queries.NTP_RULE], ids=["the open rule", "the retired count"]
)
def test_the_count_reaches_the_brief_and_stays_out_of_the_firewall_evidence(conn, lg, gateway, rule):
    """The filter accepts NTP by design, so the count is no part of Firewall held, the firewall's activity
    or the analyst's pack: it has its line and its key. Before, the line named the servers by address; the
    retired count's rows of each server stay out too while retention keeps them."""
    counted(
        conn,
        [
            (T0 + 600, rule, 0),
            (T0 + 1200, rule, 4),
            (T0 + 1200, f"{queries.NTP_SERIES}203.0.113.5", 4),
            (T0 + 600, "DoT/DoQ", 0),
            (T0 + 1200, "DoT/DoQ", 4),
        ],
    )
    o = queries.brief(conn, DAY[0], lg, now=NOW + 3600)
    assert o["ntp"] == {"requests": 4}
    assert o["firewall"]["activity"] == [{"rule": "DoT/DoQ", "packets": 4}]
    buf = io.StringIO()
    cli.render_brief(o, buf)
    text = buf.getvalue()
    assert cli.CLOCK_LET_THROUGH.format(n="4 times") in text
    assert "Firewall held from 00:10: DoT/DoQ 4;" in text and "NTP from the TV" not in text
    assert "ntp: " not in text and "203.0.113.5" not in text
    p = analyst.pack(conn, DAY[1], DAY[2], DAY[0], lg, gateway)
    assert p["firewall"]["activity"] == [{"rule": "DoT/DoQ", "packets": 4}]
    assert "ntp: " not in str(p) and rule not in str(p)


@pytest.mark.parametrize(("requests", "line"), [(0, None), (1, "1 time"), (12, "12 times")])
def test_the_line_says_how_often_the_port_let_the_tvs_ntp_through(requests, line):
    said = cli.ntp_line({"requests": requests})
    assert said == (None if line is None else f"Clock port open: it let the TV's NTP through {line}")
    assert cli.ntp_line(None) is None and cli.ntp_line({}) is None


def test_a_clock_port_that_refused_the_tvs_ntp_is_said_in_both_briefs_and_not_as_success(conn, lg):
    """(ports, review B3) With the clock port closed, the TV's NTP shows only as the closing rule's count,
    which Firewall held lists beside the walls that held: the brief also says what it may cost, and the
    plain brief carries one Clock line; never an action. A day without a refusal reads as before."""
    from tvgw import plain

    closed = "clock port: closed, NTP to no server"
    counted(conn, [(T0 + 600, closed, 0), (T0 + 1200, closed, 3)])
    o = queries.brief(conn, DAY[0], lg, now=NOW + 3600)
    assert queries.clock_port_refusals(o) == 3 and o["ntp"] == {"requests": 0}
    buf = io.StringIO()
    cli.render_brief(o, buf)
    text = buf.getvalue()
    assert "clock port 3" in text  # Firewall held, as every counted rule
    assert cli.CLOCK_REFUSED.format(n="3 times") in text and "Clock port open" not in text
    lines = plain.plain_brief(o)
    (clock,) = [line for line in lines if line.startswith("  Clock:")]
    assert "refused the TV's requests for the time 3 times" in clock and "CLOCK_PORT=any" in clock
    assert lines.index(clock) < lines.index(plain.FOOTER)
    assert not any("CLOCK_PORT" in line for line in lines if line.startswith("  Action:"))
    quiet = {
        **o,
        "firewall": {
            **o["firewall"],
            "activity": [a for a in o["firewall"]["activity"] if a["rule"] != closed],
        },
    }
    assert queries.clock_port_refusals(quiet) == 0
    assert not [line for line in plain.plain_brief(quiet) if line.startswith("  Clock:")]
    buf = io.StringIO()
    cli.render_brief(quiet, buf)
    assert "Clock port closed" not in buf.getvalue()
