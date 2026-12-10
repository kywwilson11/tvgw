"""(writes) `tvgw writes` (design decision 131): who writes to the system disk. The parsers on text a
kernel and systemd print, the report on a made-up /sys tree, the line that says how much the per-service
numbers explain, and the one line every tvgw unit file carries so there are numbers at all. Disk and unit
names are examples."""

import json
import time

import pytest
from conftest import UNITS

from tvgw import cli, db, writes

SYSTEM, OTHER = "179:0", "8:0"
NOW = time.mktime((2026, 12, 9, 12, 0, 0, 0, 0, -1))


def io_stat(*devices: tuple[str, int]) -> str:
    return "".join(f"{d} rbytes=10 wbytes={w} rios=1 wios=2 dbytes=0 dios=0\n" for d, w in devices)


def journal_line(unit="a.service", written="5000000", **extra) -> str:
    rec = {"UNIT": unit, "IO_METRIC_WRITE_BYTES": written, **extra}
    return json.dumps({k: v for k, v in rec.items() if v is not None})


@pytest.mark.parametrize(
    ("text", "want"),
    [
        (io_stat((OTHER, 999), (SYSTEM, 123)), 123),
        (io_stat((OTHER, 999)), None),  # a second disk's numbers are never counted
        (io_stat((SYSTEM, 5), (OTHER, 999), (SYSTEM, 7)), 5),
        ("179:0 rbytes=1\n", None),
        ("179:00 wbytes=9\n", None),  # a device number is matched whole, not by its start
        ("", None),
    ],
)
def test_io_stat_gives_the_system_disks_written_bytes_and_no_other(text, want):
    assert writes.parse_io_stat(text, SYSTEM) == want


@pytest.mark.parametrize(
    ("text", "want"),
    [("1 2 3 4 5 6 2048 8 9\n", 2048 * 512), ("1 2 3", None), ("1 2 3 4 5 6 x 8", None), ("", None)],
)
def test_block_stat_counts_the_seventh_field_in_sectors(text, want):
    assert writes.parse_block_stat(text) == want


def test_a_unit_with_three_runs_is_summed_and_a_record_without_the_field_is_not_a_run():
    text = "\n".join(
        [
            journal_line(written="1000000"),
            journal_line(written="2000000"),
            journal_line(written="3000000"),
            journal_line(written=None),  # accounting was off: no number to add
            journal_line("b.service", "7"),
            journal_line("a b.service"),  # not a unit name: the field is any process's to set
            "not json",
        ]
    )
    assert writes.parse_journal(text) == {"a.service": [6_000_000, 3], "b.service": [7, 1]}


def test_top_keeps_the_largest_and_sums_the_rest():
    rows = {f"u{i}.service": [i, 1] for i in range(1, 21)}
    kept, rest = writes.top(rows)
    assert [k for k, _ in kept] == [f"u{i}.service" for i in range(20, 5, -1)]
    assert rest == [sum(range(1, 6)), 5]
    assert writes.top({"a.service": [1]})[1] is None


@pytest.mark.parametrize(
    ("source", "name", "ok"),
    [
        ("/dev/mmcblk0p2\n", "mmcblk0", True),
        ("/dev/sda1\n", "sda", True),
        ("overlay\n", "overlay", False),  # no entry under /sys/block
        ("/dev/../etc\n", "etc", False),
        ("", "", False),
    ],
)
def test_the_system_disk_is_the_whole_disk_under_the_root(tmp_path, source, name, ok):
    (tmp_path / "block" / "mmcblk0").mkdir(parents=True)
    (tmp_path / "block" / "mmcblk0" / "dev").write_text("179:0\n")
    (tmp_path / "block" / "sda").mkdir()
    (tmp_path / "block" / "sda" / "dev").write_text("8:0\n")
    got = writes.system_disk(lambda argv: source, str(tmp_path))
    assert (got is not None) == (ok and name in {"mmcblk0", "sda"})
    if got:
        assert got[0] == name


def fake_sys(root, services=None, slices=None):
    (root / "block" / "mmcblk0").mkdir(parents=True)
    (root / "block" / "mmcblk0" / "dev").write_text(SYSTEM + "\n")
    (root / "block" / "mmcblk0" / "stat").write_text("1 2 3 4 5 6 4000000 8 9\n")  # 2048.0 MB
    cg = root / "fs" / "cgroup"
    for rel, written in (slices or {}).items():
        (cg / rel).mkdir(parents=True)
        (cg / rel / "io.stat").write_text(io_stat((OTHER, 777), (SYSTEM, written)))
    for name, written in (services or {}).items():
        (cg / "system.slice" / name).mkdir(parents=True)
        (cg / "system.slice" / name / "io.stat").write_text(io_stat((SYSTEM, written)))


class Settings:
    def __init__(self, db_path):
        self.db_path = db_path


def run_for(journal):
    return lambda argv: "/dev/mmcblk0p2\n" if argv[0] == "findmnt" else journal


def test_the_report_names_the_services_the_slices_the_jobs_and_what_the_services_explain(tmp_path):
    fake_sys(
        tmp_path,
        services={"tvgw-web.service": 400_000_000, "x.service": 100_000_000, "not-a-unit.scope": 9},
        slices={"system.slice": 600_000_000, "user.slice": 5_000_000},
    )
    rep = writes.report(Settings(str(tmp_path / "none.db")), 7, NOW, run_for(journal_line()), str(tmp_path))
    st = rep["since_start"]
    assert (rep["disk"], rep["device"], st["total"]) == ("mmcblk0", SYSTEM, 2_048_000_000)
    assert [r["name"] for r in st["services"]] == ["tvgw-web.service", "x.service"]
    assert [r["bytes"] for r in st["slices"]] == [600_000_000, 5_000_000]
    assert st["explained_percent"] == 24  # 500 MB of 2048 MB
    assert rep["finished"]["units"] == [{"unit": "a.service", "bytes": 5_000_000, "runs": 1}]
    text = "\n".join(writes.lines(rep))
    assert "tvgw-web.service  400.0 MB" in text
    assert "a.service  5.0 MB in 1 run\n" in text + "\n"
    assert text.splitlines()[-1] == (
        "The per-service numbers explain 24% of what the disk took since this start;"
        " the rest was written by jobs that have ended, or before accounting was on."
    )
    assert "777" not in text and OTHER not in text


def test_without_accounting_it_says_so_and_prints_what_it_has(tmp_path):
    fake_sys(tmp_path)
    rep = writes.report(
        Settings(str(tmp_path / "none.db")),
        2,
        NOW,
        lambda argv: run_for(None)(argv) if argv[0] == "findmnt" else None,
        str(tmp_path),
    )
    out = writes.lines(rep)
    assert "  no per-service numbers yet" in out
    assert "Since this start: 2048.0 MB written to the disk." in out
    assert "Finished jobs: the journal cannot be read." in out
    assert not any("explain" in line for line in out)
    assert len(rep["per_day"]) == 0 and "  no samples yet" in out


def test_no_disk_under_the_root_prints_one_line(tmp_path):
    rep = writes.report(Settings("x"), 7, NOW, lambda argv: "overlay\n", str(tmp_path))
    assert rep == {"disk": None}
    assert len(writes.lines(rep)) == 1


def test_per_day_counts_the_rises_of_the_system_disks_samples_only(tmp_path):
    conn = db.connect(str(tmp_path / "s.db"))
    rows = [
        (NOW - 3600 * 3, "b1", "mmcblk0", 1000),
        (NOW - 3600 * 2, "b1", "mmcblk0", 3000),
        (NOW - 3600, "b1", "sda", 99_999_999),
        (NOW - 60, "b1", "mmcblk0", 5000),
    ]
    for t, boot, dev, sectors in rows:
        conn.execute(
            "INSERT INTO gw_samples(t, boot_id, disk_dev, disk_sectors_written) VALUES(?,?,?,?)",
            (t, boot, dev, sectors),
        )
    conn.commit()
    daily = writes.per_day(conn, "mmcblk0", 2, NOW)
    assert [d["day"] for d in daily] == sorted(d["day"] for d in daily) and len(daily) == 2
    assert daily[-1]["bytes"] == (3000 - 1000 + 5000 - 3000) * 512  # sda's row is not the disk's
    conn.close()


def test_json_is_the_dict_the_text_is_made_from(tmp_path, monkeypatch, capsys):
    fake_sys(tmp_path, services={"a.service": 1_000_000})
    monkeypatch.setattr(writes.time, "time", lambda: NOW)
    s, run = Settings(str(tmp_path / "none.db")), run_for(journal_line())
    assert writes.main(s, 7, True, run=run, sys_root=str(tmp_path)) == 0
    rep = json.loads(capsys.readouterr().out)
    assert writes.main(s, 7, False, run=run, sys_root=str(tmp_path)) == 0
    assert capsys.readouterr().out.splitlines() == writes.lines(rep)


def test_the_command_refuses_without_root(monkeypatch, capsys):
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    assert cli.cmd_writes(cli.build_parser().parse_args(["writes"]), None, None) == 2
    assert "sudo tvgw writes" in capsys.readouterr().out


def test_the_command_refuses_a_day_count_below_one(monkeypatch, capsys):
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    assert cli.cmd_writes(cli.build_parser().parse_args(["writes", "--days", "0"]), None, None) == 2
    assert "--days must be at least 1" in capsys.readouterr().err


@pytest.mark.parametrize("unit", sorted(p.name for p in UNITS.glob("*.service")))
def test_every_tvgw_service_asks_for_io_accounting_in_its_service_section(unit):
    """Without it the kernel keeps no io.stat for the unit, and nothing says who wrote the disk."""
    text = (UNITS / unit).read_text(encoding="utf-8")
    assert text.count("IOAccounting=yes\n") == 1
    assert text.split("[Service]\n", 1)[1].startswith("IOAccounting=yes\n")
