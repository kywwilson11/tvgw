"""(writes) `tvgw writes` (design decisions 131 and 134): who writes to the system disk. Each process's own
count on a made-up /proc, the sentence a job says as it ends and the two scripts that say it too, the
journal's lines of those sentences, the report on a made-up /sys tree and its words. Disk and unit names
are examples."""

import json
import os
import re
import subprocess
import time
from pathlib import Path

import pytest
from conftest import ROOT, UNITS

from tvgw import cli, db, ownwrote, writes

SYSTEM, OTHER = "179:0", "8:0"
NOW = time.mktime((2026, 12, 9, 12, 0, 0, 0, 0, -1))


@pytest.mark.parametrize(
    ("text", "want"),
    [("1 2 3 4 5 6 2048 8 9\n", 2048 * 512), ("1 2 3", None), ("1 2 3 4 5 6 x 8", None), ("", None)],
)
def test_block_stat_counts_the_seventh_field_in_sectors(text, want):
    assert writes.parse_block_stat(text) == want


def test_top_keeps_the_largest_and_sums_the_rest():
    rows = {f"u{i}.service": [i, 1] for i in range(1, 21)}
    kept, rest = writes.top(rows)
    assert [k for k, _ in kept] == [f"u{i}.service" for i in range(20, 5, -1)]
    assert rest == [sum(range(1, 6)), 5]
    assert writes.top({"a.service": [1]})[1] is None


def io_file(written: int, cancelled: int = 0) -> str:
    return f"rchar: 1\nwchar: 2\nwrite_bytes: {written}\ncancelled_write_bytes: {cancelled}\n"


def add_process(proc, pid, written=None, cgroup="0::/", cancelled=0):
    """A made-up `/proc/<pid>`; `written=None` leaves `io` out (an account that may not read it)."""
    (proc / str(pid)).mkdir(parents=True)
    if written is not None:
        (proc / str(pid) / "io").write_text(io_file(written, cancelled))
    if cgroup is not None:
        (proc / str(pid) / "cgroup").write_text(cgroup + "\n")


def journal_line(unit="tvgw-a.service", message="tvgw: this run wrote 5000000 bytes to disk") -> str:
    return json.dumps({"_SYSTEMD_UNIT": unit, "MESSAGE": message})


def test_each_process_adds_to_its_unit_and_the_two_that_belong_to_no_unit_have_names(tmp_path):
    add_process(tmp_path, 1, 1000, "0::/init.scope")
    add_process(tmp_path, 2, 200, "0::/")  # a kernel thread
    add_process(tmp_path, 10, 30, "0::/system.slice/a.service")
    add_process(tmp_path, 11, 40, "0::/system.slice/a.service")
    add_process(tmp_path, 12, 5, "0::/system.slice/b.service/payload/leaf")
    add_process(tmp_path, 13, 60, "0::/user.slice/user-1000.slice/session-3.scope")
    add_process(tmp_path, 14, 7, "0::/system.slice/system-x.slice")  # a slice, not a service
    (tmp_path / "self").mkdir()  # not a process
    assert writes.process_writes(str(tmp_path)) == {
        "ended": 1000,
        "kernel": 200,
        "a.service": 70,
        "b.service": 5,
        "user.slice": 60,
        "system.slice": 7,
    }


@pytest.mark.parametrize(
    ("written", "cancelled", "want"), [(100, 30, 70), (100, 100, 0), (100, 900, 0), (0, 0, 0)]
)
def test_a_process_counts_what_it_wrote_less_what_it_cancelled_and_never_below_nothing(
    tmp_path, written, cancelled, want
):
    add_process(tmp_path, 5, written, "0::/system.slice/a.service", cancelled)
    assert writes.process_writes(str(tmp_path)) == {"a.service": want}


def test_a_process_that_cannot_be_read_is_left_out_and_the_rest_still_count(tmp_path):
    add_process(tmp_path, 5, 10, "0::/system.slice/a.service")
    add_process(tmp_path, 6, None, "0::/system.slice/a.service")  # no io file: not this account's to read
    add_process(tmp_path, 7, 10, None)  # went away between its two files
    add_process(tmp_path, 8, 10, "1:name=x:/legacy")  # no unified line
    assert writes.process_writes(str(tmp_path)) == {"a.service": 10}
    assert writes.process_writes(str(tmp_path / "missing")) == {}


@pytest.mark.parametrize(
    ("environ", "pid", "said"),
    [
        ({"SYSTEMD_EXEC_PID": "42"}, 42, True),
        ({}, 42, False),  # a person at a terminal
        ({"SYSTEMD_EXEC_PID": "41"}, 42, False),  # a command a unit's script started
        ({"SYSTEMD_EXEC_PID": "x42"}, 42, False),
    ],
)
def test_a_job_says_what_it_wrote_only_when_it_is_a_services_main_process(
    tmp_path, capsys, environ, pid, said
):
    add_process(tmp_path, 42, 5000, cancelled=1000)
    ownwrote.note_own(environ, pid, str(tmp_path))
    assert capsys.readouterr().err == ("tvgw: this run wrote 4000 bytes to disk\n" if said else "")


def test_a_job_that_cannot_read_its_own_count_says_nothing_and_does_not_raise(tmp_path, capsys):
    add_process(tmp_path, 42, None)
    ownwrote.note_own({"SYSTEMD_EXEC_PID": "42"}, 42, str(tmp_path))
    (tmp_path / "42" / "io").write_text("write_bytes: lots\n")
    ownwrote.note_own({"SYSTEMD_EXEC_PID": "42"}, 42, str(tmp_path))
    assert capsys.readouterr().err == ""


def own_run(*lines):
    return lambda argv: "\n".join(lines)


def test_a_unit_with_three_runs_is_summed_and_only_its_own_sentence_from_a_tvgw_service_counts():
    sentence = "tvgw: this run wrote {} bytes to disk".format
    jobs = writes.own_jobs(
        7,
        NOW,
        own_run(
            journal_line(message=sentence(1_000_000)),
            journal_line(message=sentence(2_000_000)),
            journal_line(message=sentence(3_000_000)),
            journal_line("tvgw-b.service", sentence(7)),
            journal_line("other.service", sentence(99)),  # not a tvgw unit
            journal_line("tvgw-a.service", "note: tvgw: this run wrote 99 bytes to disk"),  # only contains it
            journal_line("tvgw-a.service", sentence(99) + " twice"),
            journal_line("tvgw-a.scope", sentence(99)),
            json.dumps({"MESSAGE": sentence(99)}),  # no unit
            json.dumps({"_SYSTEMD_UNIT": "tvgw-a.service", "MESSAGE": [1, 2]}),  # binary
            "not json",
        ),
    )
    assert jobs == {"tvgw-a.service": [6_000_000, 3], "tvgw-b.service": [7, 1]}


def test_the_journal_is_asked_for_tvgw_units_and_the_sentence_anchored_since_the_window_opens():
    seen = []
    writes.own_jobs(7, NOW, lambda argv: seen.append(argv) or "")
    argv = seen[0]
    assert argv[:2] == ["journalctl", "-o"] and argv[argv.index("-u") + 1] == "tvgw*"
    assert f"--grep=^{writes.OWN_LINE.pattern}$" in argv and f"--since=@{int(NOW - 7 * 86400)}" in argv


def test_without_a_journal_there_is_no_answer_and_that_is_not_zero_jobs():
    assert writes.own_jobs(7, NOW, lambda argv: None) is None
    assert writes.own_jobs(7, NOW, lambda argv: "") == {}


@pytest.mark.parametrize("script", ["tvgw-analyze", "tvgw-doh-update"])
def test_the_scripts_say_the_same_sentence_from_their_exit_trap_and_count_the_same_way(script, tmp_path):
    text = (ROOT / "deploy" / "bin" / script).read_text(encoding="utf-8")
    assert "trap say_writes EXIT" in text or "say_writes' EXIT" in text
    assert '[ "${SYSTEMD_EXEC_PID:-}" = "$$" ] || return 0' in text
    program = re.search(r"awk '([^']*)' /proc/\$\$/io", text)[1]
    io = tmp_path / "io"
    io.write_text(io_file(9_000_000_000, 1_000_000_000))
    said = subprocess.run(["awk", program, str(io)], capture_output=True, text=True, check=True).stdout
    assert (
        writes.OWN_LINE.fullmatch(said.rstrip("\n"))
        and writes.OWN_LINE.fullmatch(said.rstrip("\n"))[1] == "8000000000"
    )
    io.write_text(io_file(5, 50))
    said = subprocess.run(["awk", program, str(io)], capture_output=True, text=True, check=True).stdout
    assert said == "tvgw: this run wrote 0 bytes to disk\n"


def run_main_with(monkeypatch, fn):
    """`cli.main` for a command that is `fn`, with `note_own` recorded."""
    said = []
    monkeypatch.setattr(ownwrote, "note_own", lambda environ, pid: said.append(pid))
    monkeypatch.setenv("SYSTEMD_EXEC_PID", str(os.getpid()))
    args = type("A", (), {"needs_conf": False, "fn": staticmethod(lambda a, s, p: fn())})()
    monkeypatch.setattr(cli, "build_parser", lambda: type("P", (), {"parse_args": lambda self, argv: args})())
    return said


def test_main_has_the_job_say_what_it_wrote_on_a_normal_return_and_on_exit(monkeypatch):
    said = run_main_with(monkeypatch, lambda: 3)
    assert cli.main([]) == 3 and len(said) == 1

    def leave():
        raise SystemExit("tvgw: no")

    said = run_main_with(monkeypatch, leave)
    with pytest.raises(SystemExit):
        cli.main([])
    assert len(said) == 1


@pytest.mark.parametrize("exec_pid", [None, "1", "x"])
def test_main_loads_nothing_for_a_person_at_a_terminal_or_a_command_a_script_started(monkeypatch, exec_pid):
    """CI's runner has `SYSTEMD_EXEC_PID` set to a pid that is not the process's own; `main` must not load
    the module then (test_later.py holds the starts to it)."""
    said = run_main_with(monkeypatch, lambda: 0)
    if exec_pid is None:
        monkeypatch.delenv("SYSTEMD_EXEC_PID")
    else:
        monkeypatch.setenv("SYSTEMD_EXEC_PID", exec_pid)
    assert cli.main([]) == 0 and said == []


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


def fake_sys(root):
    (root / "block" / "mmcblk0").mkdir(parents=True)
    (root / "block" / "mmcblk0" / "dev").write_text(SYSTEM + "\n")
    (root / "block" / "mmcblk0" / "stat").write_text("1 2 3 4 5 6 4000000 8 9\n")  # 2048.0 MB


class Settings:
    def __init__(self, db_path):
        self.db_path = db_path


def run_for(journal):
    return lambda argv: "/dev/mmcblk0p2\n" if argv[0] == "findmnt" else journal


def fake_machine(tmp_path):
    """A /sys with one disk and a /proc where process 1 wrote 1000 MB, a service 400 MB and 100 MB, the
    kernel 24 MB and an account's session 1 MB: 1525 MB of the disk's 2048 MB."""
    fake_sys(tmp_path / "sys")
    proc = tmp_path / "proc"
    proc.mkdir()
    add_process(proc, 1, 1_000_000_000, "0::/init.scope")
    add_process(proc, 2, 24_000_000, "0::/")
    add_process(proc, 3, 400_000_000, "0::/system.slice/tvgw-web.service")
    add_process(proc, 4, 100_000_000, "0::/system.slice/x.service/sub")
    add_process(proc, 5, 1_000_000, "0::/user.slice/user-1000.slice/session-1.scope")
    return Settings(str(tmp_path / "none.db")), str(tmp_path / "sys"), str(proc)


def test_the_report_names_who_wrote_it_the_jobs_and_how_much_of_the_disk_that_explains(tmp_path):
    s, sys_root, proc = fake_machine(tmp_path)
    rep = writes.report(s, 7, NOW, run_for(journal_line()), sys_root, proc)
    st = rep["since_start"]
    assert (rep["disk"], rep["device"], st["total"]) == ("mmcblk0", SYSTEM, 2_048_000_000)
    assert [(r["name"], r["bytes"]) for r in st["writers"]] == [
        ("ended", 1_000_000_000),
        ("tvgw-web.service", 400_000_000),
        ("x.service", 100_000_000),
        ("kernel", 24_000_000),
        ("user.slice", 1_000_000),
    ]
    assert st["writers_others"] is None and st["explained_percent"] == 74  # 1525 of 2048 MB
    assert rep["own_jobs"] == {
        "days": 7,
        "units": [{"unit": "tvgw-a.service", "bytes": 5_000_000, "runs": 1}],
        "others": None,
    }
    assert writes.lines(rep) == [
        f"System disk: mmcblk0 ({SYSTEM}).",
        "",
        "Since this start: 2048.0 MB written to the disk.",
        "  by who wrote it (each process's own count, which covers every disk it wrote to):",
        "    jobs and other processes that have ended  1000.0 MB",
        "    tvgw-web.service  400.0 MB",
        "    x.service  100.0 MB",
        "    the kernel's own threads  24.0 MB",
        "    user.slice  1.0 MB",
        "  These account for about 74% of what the disk took.",
        "",
        "tvgw's own jobs, last 7 days (each job says what it wrote as it ends):",
        "  tvgw-a.service  5.0 MB in 1 run",
        "",
        "Per day (the health samples' count of this disk):",
        "  no samples yet",
    ]


def test_more_than_fifteen_groups_leave_the_rest_in_one_others_row_and_the_jobs_likewise(tmp_path):
    s, sys_root, proc = fake_machine(tmp_path)
    for i in range(20):
        add_process(Path(proc), 100 + i, 1000 + i, f"0::/system.slice/u{i}.service")
    jobs = [journal_line(f"tvgw-{i}.service", f"tvgw: this run wrote {i} bytes to disk") for i in range(17)]
    rep = writes.report(s, 7, NOW, run_for("\n".join(jobs)), sys_root, proc)
    # 25 groups: the ten smallest are u0 to u9
    assert len(rep["since_start"]["writers"]) == 15 and rep["since_start"]["writers_others"] == 10_045
    assert len(rep["own_jobs"]["units"]) == 15 and rep["own_jobs"]["others"] == {"bytes": 1, "runs": 2}
    text = writes.lines(rep)
    assert any(row.startswith("    others  ") for row in text) and "  others  0.0 MB in 2 runs" in text


def test_without_the_processes_or_the_journal_it_says_so_and_prints_what_it_has(tmp_path):
    fake_sys(tmp_path)
    rep = writes.report(
        Settings(str(tmp_path / "none.db")),
        2,
        NOW,
        lambda argv: run_for(None)(argv) if argv[0] == "findmnt" else None,
        str(tmp_path),
        str(tmp_path / "no-proc"),
    )
    out = writes.lines(rep)
    assert "  no per-process numbers (this account may not read them)" in out
    assert "Since this start: 2048.0 MB written to the disk." in out
    assert "tvgw's own jobs: the journal cannot be read." in out
    assert not any("account for" in line for line in out)
    assert len(rep["per_day"]) == 0 and "  no samples yet" in out


def test_a_journal_with_no_sentence_yet_says_when_one_will_come(tmp_path):
    s, sys_root, proc = fake_machine(tmp_path)
    out = writes.lines(writes.report(s, 3, NOW, run_for(""), sys_root, proc))
    assert out[-5:-3] == [
        "tvgw's own jobs, last 3 days (each job says what it wrote as it ends):",
        "  none yet: a job says so from its first run after this version is installed",
    ]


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
    s, sys_root, proc = fake_machine(tmp_path)
    monkeypatch.setattr(writes.time, "time", lambda: NOW)
    run = run_for(journal_line())
    assert writes.main(s, 7, True, run=run, sys_root=sys_root, proc_root=proc) == 0
    rep = json.loads(capsys.readouterr().out)
    assert writes.main(s, 7, False, run=run, sys_root=sys_root, proc_root=proc) == 0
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
    """Nothing reads it since decision 134; the lines go when the units are next rewritten."""
    text = (UNITS / unit).read_text(encoding="utf-8")
    assert text.count("IOAccounting=yes\n") == 1
    assert text.split("[Service]\n", 1)[1].startswith("IOAccounting=yes\n")
