#!/usr/bin/env python3
"""The Python steps of packaging/upgrade-check.sh (docs/project/packaging.md#the-upgrade-check).

The shell script installs the published release, then the package under test, each into a virtualenv of its
own. What an owner of the old release has, and what the new one must keep, is made and compared here, with
the tvgw of whichever virtualenv runs the step:

  conf  DIR              (old tvgw) DIR/tvgw.conf holding every key the old config.CONF_KEYS has and the
                         removed features' switches it no longer reads, as a file kept from an earlier
                         release holds them, and DIR/chosen.json, the keys an owner chose (not at the old
                         default, or a removed feature's switch)
  store DIR FIXTURE      (old tvgw) /var/lib/tvgw/tvgw.db made by the old ingest from FIXTURE's two logs, then
                         one placeholder row in each table still empty, and a row of fw_counters
                         for each removed count; prints each table and its rows
  dump  DB OUT           (no tvgw) every table of DB, in order, into OUT
  check DIR              (new tvgw) the new tvgw against what DIR holds: DIR/tvgw.conf, DIR/chosen.json and
                         DIR/before.json (dump of the old store); prints what it found, and `kept dropped`
                         in DIR/counts

Only the standard library is imported at the top: `dump` runs where no tvgw is installed, and the store's
tables are learned from the store itself. The one list here is what a layout drops (DROPPED): a table gone
that it does not name fails the check, and so does one it names that is still there, or that held no row.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import re
import sqlite3
import sys
from pathlib import Path

STORE = "/var/lib/tvgw/tvgw.db"
# the settings a gateway needs to load at all: documentation values, nothing of any real site. TV_NET must
# be a private network, which no RFC 5737 range is, so the TV's side keeps the template's own addresses
LOAD_VALUES = {"TV_MAC": "02:00:00:00:00:01", "TV_IF": "eth1", "WAN_IF": "eth0"}
# the switches of features 0.9.0 removed, set on as their owner could have had them (ANALYST_APPLY is read
# again since design decision 157, with the same two values)
ON_VALUES = {
    "THREAT_LISTS": "count",
    "ANALYST_APPLY": "auto",
    "TRIAL": "record",
    "UPLOAD_CEILING": "4M",
    "ATTENTION_WALL": "count",
    "DNSGATE_FILL": "inpath",
    "CLOCK_PORT": "resolved",  # a value removed from a key that is still read
}
# the table whose one row the upgrade itself rewrites: the layout's version (checked on its own)
VERSION_ROW = ("meta", "schema")
# what layouts 19 and 20 drop (design decisions 147 and 148): these tables, and the rows of the kept
# fw_counters whose rule begins with one of ROWS. Named here apart from db.DROPPED_TABLES, so that a table
# added there by mistake fails. No release had layout 19, and one of layout 20 or later has nothing to lose
DROP_LAYOUT = 20
DROPPED = ("threat_hits", "auto_queue", "decisions", "judge_shadow", "attention", "gate_inpath")
ROWS = ("attention:", "in-path:")
PLACEHOLDERS = {"INT": 1, "REAL": 1.5, "FLOA": 1.5, "DOUB": 1.5, "NUME": 1.5, "BLOB": b"x"}


def make_conf(out: Path) -> None:
    from tvgw import config

    defaults = config.Settings()
    values, chosen = {}, {}
    for key, field_name in config.CONF_KEYS.items():
        default = str(getattr(defaults, field_name))
        values[key] = LOAD_VALUES.get(key) or default
        if values[key] != default:
            chosen[key] = values[key]
    # every switch is set on and always a choice (ATTENTION_WALL=count was the old default and still one),
    # those this release stopped reading too: a file kept from an earlier release still holds them
    values |= ON_VALUES
    chosen |= ON_VALUES
    conf = out / "tvgw.conf"
    conf.write_text("".join(f'{key}="{value}"\n' for key, value in values.items()), encoding="utf-8")
    (out / "chosen.json").write_text(json.dumps(chosen), encoding="utf-8")
    config.load(conf)  # the old tvgw must accept it
    print(
        f"upgrade-check: the old settings file holds {len(values)} keys, {len(chosen)} not at their default"
    )


def make_store(out: Path, fixture: Path) -> None:
    from tvgw import cli, config, db, ingest

    # the fixture's flow log is not named *.log, which the repository's .gitignore leaves out
    (out / "flows.log").write_bytes((fixture / "flows.txt").read_bytes())
    (out / "querylog.json").write_bytes((fixture / "querylog.json").read_bytes())
    # db_days is raised so that the fixture's day is not pruned as the years pass; the logs are the fixture's
    s = config.load(
        out / "tvgw.conf",
        flows_log=str(out / "flows.log"),
        adguard_querylog=str(out / "querylog.json"),
        db_days=36500,
    )
    quiet = lambda since: []  # noqa: E731 - the journal is not there to read in a container
    # every journal this release reads: each reader is a parameter of ingest.run named for its journal
    journals = [name for name in inspect.signature(ingest.run).parameters if name.endswith("_lines")]
    ingest.run(s, cli._load_profile(s.profile, s), **dict.fromkeys(journals, quiet))
    conn = db.connect(s.db_path)
    fill_empty_tables(conn)
    for rows in ROWS:
        conn.execute("INSERT INTO fw_counters(t, rule, packets, bytes) VALUES (1.5, ?, 1, 1)", (f"{rows} x",))
    conn.commit()
    for table, n in row_counts(conn).items():
        print(f"upgrade-check: old store: {table} {n}")
    print(f"upgrade-check: old store at layout {db.stored_version(conn)}")


def row_counts(conn: sqlite3.Connection) -> dict[str, int]:
    return {t: conn.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0] for t in tables(conn)}


def tables(conn: sqlite3.Connection) -> list[str]:
    rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
    return sorted(name for (name,) in rows)


def placeholder(declared: str, pk: bool, index: int):
    """A typed value for a column: its declared type's affinity decides, a key column gets 1."""
    if pk:
        return 1
    for prefix, value in PLACEHOLDERS.items():
        if prefix in declared.upper():
            return value
    return f"x{index}"


def fill_empty_tables(conn: sqlite3.Connection) -> None:
    """One row in each table that is still empty, from the table's own columns. A table whose constraints
    refuse the row, or whose row leaves a foreign key dangling, is named and left empty."""
    for table in tables(conn):
        if conn.execute(f'SELECT 1 FROM "{table}"').fetchone():
            continue
        columns = conn.execute(f'PRAGMA table_info("{table}")').fetchall()
        values = [placeholder(c[2], bool(c[5]), i) for i, c in enumerate(columns)]
        names = ",".join(f'"{c[1]}"' for c in columns)
        try:
            conn.execute(f'INSERT INTO "{table}"({names}) VALUES ({",".join("?" * len(values))})', values)
            dangling = conn.execute("PRAGMA foreign_key_check").fetchall()
        except sqlite3.Error as e:
            dangling = [str(e)]
        if dangling:
            conn.rollback()
            print(f"upgrade-check: old store: {table} left empty: its constraints refuse a placeholder row")
        else:
            conn.commit()  # so that a later table's rollback keeps this one


def dump_store(path: str) -> dict:
    """Every table: its columns and its rows, ordered by every column; a blob is written as hex."""
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    out = {}
    for table in tables(conn):
        columns = [c[1] for c in conn.execute(f'PRAGMA table_info("{table}")')]
        order = ",".join(str(i + 1) for i in range(len(columns)))
        rows = conn.execute(f'SELECT * FROM "{table}" ORDER BY {order}').fetchall()
        out[table] = {"columns": columns, "rows": [[plain(v) for v in row] for row in rows]}
    conn.close()
    return out


def plain(value):
    return {"blob": value.hex()} if isinstance(value, bytes) else value


def digest(columns: list[str], dumped: dict, keep: list[str]) -> str:
    """The hash of a table's rows on the columns `keep`, in an order that does not depend on the table."""
    pick = [columns.index(c) for c in keep]
    lines = sorted(json.dumps([row[i] for i in pick], sort_keys=True) for row in dumped["rows"])
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


def without_version(table: str, dumped: dict) -> dict:
    """meta's schema row, which the upgrade rewrites on purpose, is left out of the comparison."""
    if table != VERSION_ROW[0]:
        return dumped
    column = dumped["columns"].index("key")
    rows = [r for r in dumped["rows"] if r[column] != VERSION_ROW[1]]
    return {"columns": dumped["columns"], "rows": rows}


def without_removed_rows(dumped: dict, found: list[str]) -> dict:
    """fw_counters as the upgrade should leave it: without the rows whose rule begins with one of ROWS. The
    old store must hold one of each, or nothing shows they were deleted."""
    column = dumped["columns"].index("rule")
    rows = [r for r in dumped["rows"] if not r[column].startswith(ROWS)]
    for prefix in ROWS:
        gone = sum(r[column].startswith(prefix) for r in dumped["rows"])
        if not gone:
            found.append(f"fw_counters held no {prefix} row before the upgrade")
        print(f"upgrade-check: fw_counters: {gone} {prefix} rows to be deleted")
    return {"columns": dumped["columns"], "rows": rows}


def compare(before: dict, after: dict, found: list[str]) -> tuple[int, int]:
    """Say what the upgrade did to each table of `before`; returns (kept, dropped). From a layout below
    DROP_LAYOUT exactly the tables of DROPPED may go, each with rows, and fw_counters loses its ROWS."""
    kept = dropped = 0
    layout = int(dict(before["meta"]["rows"])["schema"])
    due = DROPPED if layout < DROP_LAYOUT else ()
    for table in due:
        if table in after or not before.get(table, {}).get("rows"):
            found.append(f"{table} was to be dropped with its rows by the upgrade from layout {layout}")
    for table, old in before.items():
        if table not in after:
            dropped += 1
            print(f"upgrade-check: dropped: {table} ({len(old['rows'])} rows)")
            if table not in due:
                found.append(f"{table} was dropped, and no layout step says so")
            continue
        if table == "fw_counters" and due:
            old = without_removed_rows(old, found)
        old, new = without_version(table, old), without_version(table, after[table])
        both = [c for c in old["columns"] if c in new["columns"]]
        for c in old["columns"]:
            if c not in new["columns"]:
                print(f"upgrade-check: {table}: the new layout dropped the column {c}")
        for c in new["columns"]:
            if c not in old["columns"]:
                print(f"upgrade-check: {table}: the new layout added the column {c}")
        if digest(old["columns"], old, both) == digest(new["columns"], new, both):
            kept += 1
            print(f"upgrade-check: kept: {table} ({len(old['rows'])} rows)")
        else:
            found.append(
                f"{table} held {len(old['rows'])} rows before the upgrade and its rows differ after it"
            )
    return kept, dropped


def check(work: Path) -> int:
    from tvgw import config, db, doctor

    found: list[str] = []
    conf = work / "tvgw.conf"
    try:
        config.load(conf)
    except ValueError as e:
        found.append(f"the new tvgw refuses the old settings file: {e}")
    # the doctor's own sentences, each of which begins with the key it names: exactly the keys an owner chose
    # that this tvgw no longer reads, or whose chosen value it no longer takes, and the three paths, which the
    # doctor names wherever the file sets them (design decision 145)
    text = conf.read_text(encoding="utf-8")
    notes = doctor.retired_notes(text)
    chosen = json.loads((work / "chosen.json").read_text(encoding="utf-8"))
    named = {re.split("[ =]", note)[0] for note in notes}
    gone = {
        key
        for key, value in chosen.items()
        if key not in config.CONF_KEYS or value in config.RETIRED_VALUES.get(key, {})
    }
    for key in sorted(gone - named):
        found.append(f"{key}={chosen[key]} is no longer read, and tvgw doctor does not say so")
    for key in sorted(named - gone - (doctor.FIXED_PATHS.keys() & config.parse_conf(text).keys())):
        found.append(f"tvgw doctor names {key}, which the old settings file leaves at its default")
    print(f"upgrade-check: tvgw doctor names {len(notes)} settings it no longer reads")

    before = json.loads((work / "before.json").read_text(encoding="utf-8"))
    conn = db.connect(STORE)  # the new tvgw's own open, which upgrades the layout
    version = db.stored_version(conn)
    if version != str(db.SCHEMA_VERSION):
        found.append(f"the store's layout is {version} after the upgrade, not {db.SCHEMA_VERSION}")
    if (result := conn.execute("PRAGMA integrity_check").fetchall()) != [("ok",)]:
        found.append(f"PRAGMA integrity_check says {result}")
    if result := conn.execute("PRAGMA foreign_key_check").fetchall():
        found.append(f"PRAGMA foreign_key_check names {len(result)} rows: {result[:3]}")
    conn.close()
    after = dump_store(STORE)
    kept, dropped = compare(before, after, found)

    db.connect(STORE).close()  # a second open
    again = dump_store(STORE)
    if again != after:
        found.append(
            "opening the store a second time changed it: "
            + ", ".join(t for t in after if after[t] != again.get(t))
        )
    conn = db.connect(STORE)
    if db.stored_version(conn) != version:
        found.append(f"opening the store a second time moved its layout from {version}")
    conn.close()
    (work / "counts").write_text(f"{kept} {dropped}\n", encoding="utf-8")
    for line in found:
        print(f"upgrade-check: FAIL: {line}", file=sys.stderr)
    return 1 if found else 0


def main(argv: list[str]) -> int:
    match argv:
        case ["conf", out]:
            make_conf(Path(out))
        case ["store", out, fixture]:
            make_store(Path(out), Path(fixture))
        case ["dump", db_path, out]:
            Path(out).write_text(json.dumps(dump_store(db_path)), encoding="utf-8")
        case ["check", work]:
            return check(Path(work))
        case _:
            print(__doc__, file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
