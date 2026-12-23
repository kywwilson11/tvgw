"""The Python steps of the upgrade check (packaging/upgrade_check.py, docs/project/packaging.md#the-upgrade-check).

The container run needs the published releases and a built package, so CI and the release run it; here the
comparison that decides is held to cases of its own: a row lost, a row changed, a table dropped that no
layout names, a column added, and a setting the doctor does not name; and the script's loop over the
releases it starts from, run with the one upgrade stubbed out."""

import importlib.util
import json
import re
import sqlite3
import subprocess
import sys

import pytest
from conftest import ROOT

from tvgw import config, db, doctor


def load():
    spec = importlib.util.spec_from_file_location("upgrade_check", ROOT / "packaging" / "upgrade_check.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["upgrade_check"] = mod
    spec.loader.exec_module(mod)
    return mod


uc = load()


SCRIPT = (ROOT / "packaging" / "upgrade-check.sh").read_text(encoding="utf-8")


def the_releases_it_runs(arch, stops="", table=None):
    """upgrade-check.sh's own choice of releases and its loop over them, with one upgrade stubbed: it says
    what it was given, and fails for the release `stops`."""
    (listed,) = re.findall(r"^FROM='\n.*?'$", SCRIPT, re.M | re.S)
    (chosen,) = re.findall(r"^PUBLISHED=.*\n.*$", SCRIPT, re.M)
    loop = SCRIPT[SCRIPT.index("# ---- every published release") :]
    stub = 'upgrade_from() { OLD=$1; echo "$1 $2"; [ "$1" != "$STOPS" ]; }'
    die = 'die() { echo "$*" >&2; exit 1; }'
    program = "\n".join(["set -eu", table or listed, f"ARCH={arch} STOPS={stops}", die, stub, chosen, loop])
    out = subprocess.run(["sh", "-c", program], capture_output=True, text=True, encoding="utf-8")
    return out, [line.split() for line in out.stdout.splitlines()]


@pytest.mark.parametrize(
    ("arch", "hashes"), [("arm64", ["8a686d84", "5d7bc508"]), ("amd64", ["dda6e9df", "7bc88b91"])]
)
def test_the_check_upgrades_from_every_listed_release_of_its_architecture_oldest_first(arch, hashes):
    """It upgraded from the last release listed alone, so the path from any older one went untested."""
    out, ran = the_releases_it_runs(arch)
    versions = [version for version, _ in ran]
    assert (out.returncode, out.stderr) == (0, "")
    assert versions[:2] == ["0.8.0", "0.9.0"]
    assert versions == sorted(versions, key=lambda v: [int(n) for n in v.split(".")])
    assert [digest[:8] for _, digest in ran][:2] == hashes


@pytest.mark.parametrize(("stops", "ran"), [("1.0.0", ["1.0.0"]), ("2.0.0", ["1.0.0", "2.0.0"])])
def test_the_first_release_whose_upgrade_fails_stops_the_check_and_is_named(stops, ran):
    listed = "FROM='\n1.0.0 arm64 a\n2.0.0 arm64 b\n3.0.0 arm64 c\n'"
    out, done = the_releases_it_runs("arm64", stops, listed)
    assert out.returncode != 0 and [version for version, _ in done] == ran
    assert f"FAIL: the upgrade from {stops} stopped the check" in out.stderr


def test_an_architecture_with_no_published_release_is_refused():
    out, ran = the_releases_it_runs("riscv64")
    assert (out.returncode, ran) == (1, [])
    assert "no published release to upgrade from for riscv64" in out.stderr


def table(columns, rows):
    return {"columns": columns, "rows": rows}


BEFORE = {
    "dns": table(["t", "qname"], [[1, "a.example"], [2, "b.example"]]),
    "old_feature": table(["x"], [[7]]),
    "meta": table(["key", "value"], [["schema", "20"], ["last_run", "5"]]),
}


@pytest.mark.parametrize(
    ("after", "found", "kept", "dropped", "said"),
    [
        # the same rows, the layout's version moved, a column added, and a table gone that no step names
        (
            {
                "dns": table(["t", "qname", "extra"], [[2, "b.example", None], [1, "a.example", None]]),
                "meta": table(["key", "value"], [["last_run", "5"], ["schema", "18"]]),
            },
            ["old_feature was dropped, and no layout step says so"],
            2,
            1,
            ["dropped: old_feature (1 rows)", "the new layout added the column extra"],
        ),
        # a row lost
        (
            {
                "dns": table(["t", "qname"], [[1, "a.example"]]),
                "meta": BEFORE["meta"],
                "old_feature": BEFORE["old_feature"],
            },
            ["dns held 2"],
            2,
            0,
            [],
        ),
        # a row changed
        (
            {
                "dns": table(["t", "qname"], [[1, "a.example"], [2, "B.example"]]),
                "meta": BEFORE["meta"],
                "old_feature": BEFORE["old_feature"],
            },
            ["dns held 2"],
            2,
            0,
            [],
        ),
        # a column dropped: the rows are compared on the columns both layouts have
        (
            {"dns": table(["t"], [[1], [2]]), "meta": BEFORE["meta"], "old_feature": BEFORE["old_feature"]},
            [],
            3,
            0,
            ["the new layout dropped the column qname"],
        ),
        # a row of meta other than the layout's version lost
        (
            {
                "dns": BEFORE["dns"],
                "meta": table(["key", "value"], [["schema", "18"]]),
                "old_feature": BEFORE["old_feature"],
            },
            ["meta held 1"],
            2,
            0,
            [],
        ),
    ],
    ids=["kept", "row lost", "row changed", "column dropped", "meta row lost"],
)
def test_the_comparison_names_a_table_whose_rows_changed_and_every_table_dropped(
    capsys, after, found, kept, dropped, said
):
    problems: list[str] = []
    assert uc.compare(BEFORE, after, problems) == (kept, dropped)
    assert all(any(f in p for p in problems) for f in found) and len(problems) == len(found)
    out = capsys.readouterr().out
    assert all(s in out for s in said)


SIX = ("threat_hits", "auto_queue", "decisions", "judge_shadow", "attention", "gate_inpath")


def counters(*rules):
    return table(["t", "rule"], [[1, rule] for rule in rules])


@pytest.mark.parametrize(
    ("layout", "was", "gone", "left", "found"),
    [
        ("18", {}, SIX, ["held"], []),
        ("18", {}, SIX[1:], ["held"], ["threat_hits was to be dropped"]),
        (
            "18",
            {"attention": table(["x"], [])},
            SIX,
            ["held"],
            ["attention was to be dropped with its rows"],
        ),
        ("18", {}, SIX, ["held", "attention: x"], ["fw_counters held"]),
        ("18", {}, SIX, ["held", "in-path: x"], ["fw_counters held"]),
        ("18", {}, SIX, [], ["fw_counters held"]),  # another rule's row went with them
        (
            "18",
            {"fw_counters": counters("held")},
            SIX,
            ["held"],
            ["held no attention: row", "held no in-path: row"],
        ),
        (
            "20",
            {},
            (),
            ["held", "attention: x", "in-path: x"],
            [],
        ),  # a release of this layout has nothing left to lose
    ],
)
def test_below_layout_20_exactly_the_six_tables_and_the_removed_counts_rows_may_go(
    layout, was, gone, left, found
):
    before = {name: table(["x"], [[1]]) for name in SIX}
    before |= {
        "fw_counters": counters("held", "attention: x", "in-path: x"),
        "meta": table(["key", "value"], [["schema", layout]]),
    }
    before |= was
    after = {name: old for name, old in before.items() if name not in gone} | {"fw_counters": counters(*left)}
    problems: list[str] = []
    assert uc.compare(before, after, problems)[1] == len(gone)
    assert len(problems) == len(found) and all(f in p for f, p in zip(found, problems, strict=True))


def test_every_table_still_empty_gets_one_row_of_typed_placeholders_and_a_table_that_refuses_is_named(capsys):
    conn = sqlite3.connect(":memory:")
    conn.executescript(
        "CREATE TABLE full(a INTEGER PRIMARY KEY, b TEXT);"
        "INSERT INTO full VALUES (5, 'kept');"
        "CREATE TABLE empty(id INTEGER PRIMARY KEY, t REAL, name TEXT, raw BLOB, n INTEGER NOT NULL);"
        "CREATE TABLE picky(n INTEGER CHECK (n > 100));"
        "CREATE TABLE child(id INTEGER PRIMARY KEY, parent INTEGER REFERENCES full(a));"
    )
    uc.fill_empty_tables(conn)
    assert conn.execute("SELECT * FROM full").fetchall() == [(5, "kept")]
    assert conn.execute("SELECT * FROM empty").fetchall() == [(1, 1.5, "x2", b"x", 1)]
    assert conn.execute("SELECT COUNT(*) FROM picky").fetchone() == (0,)
    assert uc.row_counts(conn) == {"child": 0, "empty": 1, "full": 1, "picky": 0}
    out = capsys.readouterr().out
    assert "picky left empty" in out and "child left empty" in out


@pytest.fixture()
def upgraded(tmp_path, monkeypatch):
    """A store the current code made and dumped (the old store), a settings file that sets a retired switch
    on, and the work folder the check reads: the check's own open then finds nothing to change."""
    store = tmp_path / "tvgw.db"
    db.connect(str(store)).close()
    conn = sqlite3.connect(store)
    conn.execute("INSERT INTO dns(t, qname, qtype, blocked) VALUES (1.5, 'a.example', 'A', 0)")
    conn.commit()
    conn.close()
    (tmp_path / "before.json").write_text(json.dumps(uc.dump_store(str(store))), encoding="utf-8")
    (tmp_path / "tvgw.conf").write_text('THREAT_LISTS="count"\nTV_IF="eth1"\n', encoding="utf-8")
    (tmp_path / "chosen.json").write_text(json.dumps({"THREAT_LISTS": "count", "TV_IF": "eth1"}))
    monkeypatch.setattr(uc, "STORE", str(store))
    return tmp_path


def test_the_check_passes_an_upgrade_that_kept_every_row_and_counts_what_it_kept(upgraded, capsys):
    assert uc.check(upgraded) == 0
    kept, dropped = (upgraded / "counts").read_text(encoding="utf-8").split()
    assert int(kept) > 20 and dropped == "0"
    assert "FAIL" not in capsys.readouterr().err


def test_the_check_fails_when_a_row_is_gone_after_the_upgrade(upgraded, capsys):
    conn = sqlite3.connect(uc.STORE)
    conn.execute("DELETE FROM dns")
    conn.commit()
    conn.close()
    assert uc.check(upgraded) == 1
    assert "FAIL: dns held 1 rows before the upgrade" in capsys.readouterr().err


def test_the_check_fails_when_the_doctor_does_not_name_a_setting_the_owner_chose(
    upgraded, capsys, monkeypatch
):
    monkeypatch.delitem(doctor.RETIRED, "THREAT_LISTS")
    assert uc.check(upgraded) == 1
    assert (
        "FAIL: THREAT_LISTS=count is no longer read, and tvgw doctor does not say so"
        in capsys.readouterr().err
    )


def test_the_check_fails_when_opening_the_store_a_second_time_changes_it(upgraded, capsys, monkeypatch):
    opened = db.connect
    calls = []

    def second_open_rewrites(path, *args, **kwargs):
        conn = opened(path, *args, **kwargs)
        calls.append(path)
        if len(calls) == 2:
            conn.execute("UPDATE dns SET qname = 'changed.example'")
            conn.commit()
        return conn

    monkeypatch.setattr(db, "connect", second_open_rewrites)
    assert uc.check(upgraded) == 1
    assert "FAIL: opening the store a second time changed it: dns" in capsys.readouterr().err


def test_the_old_settings_file_holds_every_switch_on_even_those_its_tvgw_no_longer_reads(tmp_path):
    """From 0.9.0 the file held no retired key, though an owner who came from 0.8.0 still has them in it."""
    uc.make_conf(tmp_path)
    held = config.parse_conf((tmp_path / "tvgw.conf").read_text(encoding="utf-8"))
    chosen = json.loads((tmp_path / "chosen.json").read_text(encoding="utf-8"))
    assert uc.ON_VALUES.items() <= held.items() and uc.ON_VALUES.items() <= chosen.items()
    assert config.CONF_KEYS.keys() <= held.keys()
    assert chosen.keys() == uc.ON_VALUES.keys() | uc.LOAD_VALUES.keys()


@pytest.mark.parametrize(
    ("conf", "chosen", "silent", "said"),
    [
        # a value removed from a key that is still read
        ('CLOCK_PORT="resolved"', {"CLOCK_PORT": "resolved"}, True, "CLOCK_PORT=resolved is no longer read"),
        ('CLOCK_PORT="profile"', {"CLOCK_PORT": "profile"}, True, None),
        # a path is named wherever the file sets it, at its default too
        ('STATE_DIR="/var/lib/tvgw"', {}, False, None),
        (
            'NETWATCH="off-by-hand"',
            {},
            False,
            "tvgw doctor names NETWATCH, which the old settings file leaves",
        ),
    ],
    ids=["removed value unnamed", "value still taken", "path at its default", "named though not chosen"],
)
def test_the_doctor_must_name_exactly_what_the_old_file_still_carries_unread(
    upgraded, capsys, monkeypatch, conf, chosen, silent, said
):
    (upgraded / "tvgw.conf").write_text(f"{conf}\n", encoding="utf-8")
    (upgraded / "chosen.json").write_text(json.dumps(chosen), encoding="utf-8")
    if silent:
        monkeypatch.setattr(doctor, "retired_notes", lambda text: [])
    assert uc.check(upgraded) == bool(said)
    err = capsys.readouterr().err
    assert said in err if said else "FAIL" not in err
