"""(reliability) The store's version is never lowered: a writer refuses a store a newer tvgw wrote, having
written nothing to it, and says so in one line; an up-to-date store's open writes nothing (design decision
73)."""

import hashlib
import os
import sqlite3

import pytest
from conftest import pin_paths

from tvgw import cli, db


def fingerprint(path) -> tuple[str, int, list[str]]:
    """The file's bytes, its mtime and what lies beside it: a refused open must change none of them."""
    with open(path, "rb") as fh:
        data = hashlib.sha256(fh.read()).hexdigest()
    return data, os.stat(path).st_mtime_ns, sorted(os.listdir(os.path.dirname(path)))


def stamped(path, value: str) -> None:
    """A store as a tvgw that records `value` left it: built by this one, then relabelled by hand."""
    db.connect(str(path)).close()
    raw = sqlite3.connect(path)
    raw.execute("UPDATE meta SET value = ? WHERE key = 'schema'", (value,))
    raw.execute("CREATE TABLE from_the_future(x)")  # what a newer tvgw added, which must stay untouched
    raw.commit()
    raw.close()


def test_a_writer_refuses_a_newer_store_and_writes_nothing_to_it(tmp_path):
    path = tmp_path / "tvgw.db"
    newer = str(db.SCHEMA_VERSION + 1)
    stamped(path, newer)
    before = fingerprint(path)
    with pytest.raises(db.StoreTooNew) as e:
        db.connect(str(path))
    assert fingerprint(path) == before  # no byte, no journal left beside it, no new mtime
    assert e.value.found == newer
    said = str(e.value)
    assert f"schema {newer}" in said and f"schema {db.SCHEMA_VERSION} at most" in said
    assert "does not write to it" in said and "tvgw restore --check" in said
    assert isinstance(e.value, sqlite3.Error)  # every caller that survives a store it cannot open survives it
    conn = db.connect(str(path), readonly=True)  # a reader still opens it: reading changes nothing
    assert db.get_meta(conn, "schema") == newer
    conn.close()


@pytest.mark.parametrize("value", ["seventeen", "", "12.5", "-1", "1e3"])
def test_a_version_that_is_not_a_whole_number_is_refused_too(tmp_path, value):
    """It cannot be shown to be lower, so it is not written over."""
    path = tmp_path / "tvgw.db"
    stamped(path, value)
    before = fingerprint(path)
    with pytest.raises(db.StoreTooNew):
        db.connect(str(path))
    assert fingerprint(path) == before


@pytest.mark.parametrize("found", range(1, db.SCHEMA_VERSION + 4))
def test_the_recorded_version_never_goes_down(tmp_path, found):
    """Every version a store can carry, opened by this code: the version after is never below the one
    before, and a lower one is raised to this code's."""
    path = tmp_path / "tvgw.db"
    stamped(path, str(found))
    try:
        db.connect(str(path)).close()
    except db.StoreTooNew:
        assert found > db.SCHEMA_VERSION
    else:
        assert found <= db.SCHEMA_VERSION
    raw = sqlite3.connect(path)
    after = int(raw.execute("SELECT value FROM meta WHERE key = 'schema'").fetchone()[0])
    raw.close()
    assert after >= found
    assert after == max(found, db.SCHEMA_VERSION) if found <= db.SCHEMA_VERSION else after == found


def test_an_up_to_date_store_is_opened_without_a_write(tmp_path):
    """The version row used to be replaced at every writer's open: a journal written and three fsyncs on the
    card, every ten minutes and every hour, for nothing."""
    path = tmp_path / "tvgw.db"
    db.connect(str(path)).close()
    os.utime(path, ns=(1, 1))  # an mtime no write can keep
    before = fingerprint(path)
    conn = db.connect(str(path))
    assert conn.in_transaction is False  # and holds no write lock for the next writer to wait on
    conn.close()
    assert fingerprint(path) == before


def test_a_new_store_and_an_old_one_get_this_codes_version(tmp_path):
    new = tmp_path / "new.db"
    conn = db.connect(str(new))
    assert db.get_meta(conn, "schema") == str(db.SCHEMA_VERSION)
    conn.close()
    old = tmp_path / "old.db"
    raw = sqlite3.connect(old)
    raw.execute("CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT)")  # a store from before the version row
    raw.commit()
    raw.close()
    conn = db.connect(str(old))
    assert db.get_meta(conn, "schema") == str(db.SCHEMA_VERSION)
    conn.close()


def test_the_command_says_why_in_one_line_and_exits_1(tmp_path, capsys, monkeypatch):
    path = tmp_path / "tvgw.db"
    stamped(path, str(db.SCHEMA_VERSION + 4))
    conf = tmp_path / "tvgw.conf"
    pin_paths(monkeypatch, state_dir=str(tmp_path), db_path=str(path))
    conf.write_text("", encoding="utf-8")
    before = fingerprint(path)[:2]
    assert cli.main(["--conf", str(conf), "ingest"]) == 1
    err = capsys.readouterr().err
    assert err.startswith(f"tvgw: the store {path} was written by a newer tvgw") and err.count("\n") == 1
    assert "Traceback" not in err
    assert fingerprint(path)[:2] == before


def index_names(conn: sqlite3.Connection) -> set[str]:
    return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'index'")}


def test_a_new_store_never_has_the_firewall_counters_index_by_series(tmp_path):
    conn = db.connect(str(tmp_path / "new.db"))
    assert "fw_counters_rule_t" not in index_names(conn) and "fw_counters_t" in index_names(conn)


def test_schema_18_drops_the_firewall_counters_index_by_series_and_keeps_every_row(tmp_path):
    """Schema 17 kept an index that took a page of its own for each of the 83 series on every 10-minute run;
    the layout step is the drop alone, so the rows, the time index and the version after it are whole."""
    path = str(tmp_path / "v17.db")
    old = db.connect(path)
    rows = [(float(t), f"series {s}", t * s, t * s * 40) for t in range(1, 6) for s in range(3)]
    old.executemany("INSERT INTO fw_counters VALUES (?,?,?,?)", rows)
    old.execute("CREATE INDEX fw_counters_rule_t ON fw_counters(rule, t)")  # what schema 17 had
    old.execute("UPDATE meta SET value = '17' WHERE key = 'schema'")
    old.commit()
    old.close()
    conn = db.connect(path)
    assert "fw_counters_rule_t" not in index_names(conn) and "fw_counters_t" in index_names(conn)
    assert sorted(conn.execute("SELECT t, rule, packets, bytes FROM fw_counters")) == sorted(rows)
    assert db.get_meta(conn, "schema") == str(db.SCHEMA_VERSION)


# the five tables layout 19 drops, as SCHEMA declared them up to 18 (design decision 147)
REMOVED_TABLES_18 = """
CREATE TABLE attention(id INTEGER PRIMARY KEY, t REAL NOT NULL, state TEXT NOT NULL, proto TEXT,
  dst TEXT, sport INTEGER, dport INTEGER);
CREATE INDEX attention_t ON attention(t);
CREATE TABLE decisions(id INTEGER PRIMARY KEY, t REAL NOT NULL, stage TEXT NOT NULL,
  outcome TEXT NOT NULL, rule TEXT, name TEXT, source TEXT, trial_id INTEGER, reason TEXT, margins TEXT,
  model TEXT, effort TEXT, usage TEXT);
CREATE INDEX decisions_t ON decisions(t);
CREATE INDEX decisions_name ON decisions(name, t);
CREATE TRIGGER decisions_append_only BEFORE UPDATE ON decisions
  BEGIN SELECT RAISE(ABORT, 'decisions is append-only'); END;
CREATE TABLE auto_queue(rule TEXT PRIMARY KEY, name TEXT NOT NULL, queued_t REAL NOT NULL,
  source TEXT, proposer TEXT, risk TEXT, since REAL NOT NULL);
CREATE TABLE judge_shadow(t REAL NOT NULL, rule TEXT NOT NULL, added_t REAL NOT NULL,
  hour REAL NOT NULL, hour_class TEXT, v1 TEXT, v1_reason TEXT, v2 TEXT NOT NULL, v2_reason TEXT,
  clean_hours INTEGER, k INTEGER, final INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(rule, added_t, hour));
CREATE INDEX judge_shadow_t ON judge_shadow(t);
CREATE TABLE threat_hits(day TEXT NOT NULL, name TEXT NOT NULL, list TEXT NOT NULL,
  entry TEXT NOT NULL, source TEXT, copy TEXT, band TEXT, lookups INTEGER NOT NULL,
  answered INTEGER NOT NULL, first REAL NOT NULL, last REAL NOT NULL, doubt TEXT,
  PRIMARY KEY(day, name, list));
CREATE INDEX threat_hits_last ON threat_hits(last);
INSERT INTO attention(t, state) VALUES (1, 'idle');
INSERT INTO decisions(t, stage, outcome) VALUES (1, 'gate', 'ok');
INSERT INTO auto_queue(rule, name, queued_t, since) VALUES ('||a.example^', 'a.example', 1, 1);
INSERT INTO judge_shadow(t, rule, added_t, hour, v2) VALUES (1, '||a.example^', 1, 0, 'nodata');
INSERT INTO threat_hits(day, name, list, entry, lookups, answered, first, last)
  VALUES ('2026-11-09', 'a.example', 'tif', 'a.example', 1, 0, 1, 1);
"""


def removed_traces(conn: sqlite3.Connection) -> set[str]:
    """Every table, index and trigger in the store that belongs to one of the dropped tables."""
    marks = ",".join("?" * len(db.DROPPED_TABLES))
    query = f"SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' AND tbl_name IN ({marks})"
    return {r[0] for r in conn.execute(query, db.DROPPED_TABLES)}


def kept_rows(conn: sqlite3.Connection) -> dict[str, list]:
    return {
        table: conn.execute(f"SELECT * FROM {table} ORDER BY 1, 2").fetchall()
        for table in ("auto_rules", "judgments", "fw_counters")
    }


def test_a_new_store_has_no_trace_of_the_removed_tables(tmp_path):
    conn = db.connect(str(tmp_path / "new.db"))
    assert removed_traces(conn) == set() and not set(db.TABLES) & set(db.DROPPED_TABLES)


def test_schema_19_drops_the_removed_features_tables_and_their_counters_and_nothing_else(
    tmp_path, monkeypatch
):
    path = str(tmp_path / "v18.db")
    old = db.connect(path)
    old.executescript(REMOVED_TABLES_18)
    old.execute("INSERT INTO auto_rules(rule, name, added_t) VALUES ('||a.example^', 'a.example', 1)")
    old.execute("INSERT INTO judgments(name, kind, t) VALUES ('a.example', 'block', 1)")
    for rule in ("attention: outside the essentials", "TV to LAN", "note attention: not a prefix"):
        old.execute("INSERT INTO fw_counters VALUES (1, ?, 2, 80)", (rule,))
    old.execute("UPDATE meta SET value = '18' WHERE key = 'schema'")
    old.commit()
    assert len(removed_traces(old)) == 11  # five tables, their five indexes, one trigger
    expected = kept_rows(old)
    expected["fw_counters"] = [row for row in expected["fw_counters"] if not row[1].startswith("attention:")]
    old.close()

    conn = db.connect(path)
    assert removed_traces(conn) == set()
    assert kept_rows(conn) == expected and len(expected["fw_counters"]) == 2
    assert db.get_meta(conn, "schema") == str(db.SCHEMA_VERSION)
    # the rows go at the move to 19 only: a later open does not scan the counters for them again
    conn.execute("INSERT INTO fw_counters VALUES (2, 'attention: left alone', 1, 1)")
    conn.commit()
    conn.close()
    before = fingerprint(path)[:2]
    db.connect(path).close()
    assert fingerprint(path)[:2] == before

    monkeypatch.setattr(db, "SCHEMA_VERSION", 18)  # an older tvgw finds the dropped tables' store too new
    with pytest.raises(db.StoreTooNew):
        db.connect(path)
    assert fingerprint(path)[:2] == before


def test_a_writers_open_drops_the_retired_counts_row_and_keeps_every_other(tmp_path):
    """(decision 146) The counting framework is gone, and its runs stood in meta on every gateway."""
    path = str(tmp_path / "counted.db")
    old = db.connect(path)
    for key in ("counting", "counting_kept", "last_run"):
        db.set_meta(old, key, "{}")
    old.commit()
    expected = [row for row in old.execute("SELECT * FROM meta ORDER BY key") if row[0] != "counting"]
    old.close()
    for _open in ("first", "second"):
        conn = db.connect(path)
        assert conn.execute("SELECT * FROM meta ORDER BY key").fetchall() == expected
        assert conn.total_changes == (1 if _open == "first" else 0)
        conn.close()


def test_schema_20_drops_the_holds_table_its_counters_and_its_place_in_the_journal_and_nothing_else(tmp_path):
    """(decision 148) A store of layout 19, as main had it for a day, with what the hold of DNS answers wrote."""
    path = str(tmp_path / "v19.db")
    old = db.connect(path)
    old.executescript("""
CREATE TABLE gate_inpath(id INTEGER PRIMARY KEY, t REAL NOT NULL, proto TEXT, dst TEXT,
  dport INTEGER, raw TEXT);
CREATE INDEX gate_inpath_t ON gate_inpath(t);
INSERT INTO gate_inpath(t, proto, dst, dport) VALUES (1, 'tcp', '203.0.113.7', 443);
INSERT INTO gate(t, proto, dst, dport) VALUES (1, 'tcp', '203.0.113.7', 443);
INSERT INTO ingest_state(source, last_t) VALUES ('gate', 1), ('gate_inpath', 1);
""")
    for rule in ("in-path: answers released late", "TV to an address DNS never returned", "attention: later"):
        old.execute("INSERT INTO fw_counters VALUES (1, ?, 2, 80)", (rule,))
    old.execute("UPDATE meta SET value = '19' WHERE key = 'schema'")
    old.commit()
    old.close()

    conn = db.connect(path)
    assert "gate_inpath" in db.DROPPED_TABLES and removed_traces(conn) == set()
    assert db.get_meta(conn, "schema") == str(db.SCHEMA_VERSION)
    assert [r[0] for r in conn.execute("SELECT rule FROM fw_counters ORDER BY rule")] == [
        "TV to an address DNS never returned",
        "attention: later",  # layout 19's step is not taken again
    ]
    assert conn.execute("SELECT source FROM ingest_state").fetchall() == [("gate",)]
    assert conn.execute("SELECT t, dst FROM gate").fetchall() == [(1.0, "203.0.113.7")]
    conn.execute("INSERT INTO fw_counters VALUES (2, 'in-path: left alone', 1, 1)")
    conn.commit()
    conn.close()
    before = fingerprint(path)[:2]
    db.connect(path).close()  # the rows go at the move to 20 only
    assert fingerprint(path)[:2] == before
