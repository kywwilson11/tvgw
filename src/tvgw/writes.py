"""(writes) `tvgw writes`: who writes to the system disk (design decisions 131 and 134).

A gateway on an SD card wears the card with every write. The health samples hold the disk's total
(`gw_samples.disk_sectors_written`) and nothing held who wrote it. This reads, and writes nothing:

- the system disk: the disk under `/`, as `findmnt` names it, and its `MAJ:MIN`. Only that device's
  total is read from `/sys`;
- since this start: the disk's own total (`/sys/block/<disk>/stat`), then each process's own count
  (`/proc/<pid>/io`), grouped by the unit it runs in. The count is the kernel's, charged when a page is
  dirtied, so it needs no cgroup controller (Raspberry Pi OS starts without the memory controller, and
  without it `io.stat` reads zero). When a process ends the kernel adds its count to the process that
  waited for it, so what every ended process wrote is in process 1's. A process's count covers every
  disk it wrote to: `/proc` cannot say which;
- tvgw's own jobs: each tvgw unit says what it wrote as it ends (`note_own`, and the same line from the
  two shell scripts), and the journal holds the line under the unit's name;
- per day: the rises of the health samples' sector counter, by local day.

A name printed is a unit's name as systemd has it. No file name, no path beyond the device, nothing from
any process's command line is read.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
from collections import defaultdict
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta

from tvgw import db, health

SYS = "/sys"
PROC = "/proc"
# the sentence every tvgw job says as it ends, `N` the bytes its process wrote; deploy/bin's scripts print
# the same words, and a test holds them together
OWN_SENTENCE = "tvgw: this run wrote {} bytes to disk"
OWN_LINE = re.compile(OWN_SENTENCE.format(r"(\d+)"))
TVGW_SERVICE = re.compile(r"tvgw[A-Za-z0-9:_.@\\-]*\.service")
# what the two process-wide groups are called in the report, and in words
ENDED, KERNEL = "ended", "kernel"
GROUP_WORDS = {ENDED: "jobs and other processes that have ended", KERNEL: "the kernel's own threads"}
TOP = 15  # rows of a list; the rest is one `others` row
MB = 1_000_000
DEVICE_NAME = re.compile(r"[A-Za-z0-9_-]+")
MAJMIN = re.compile(r"\d+:\d+")

Run = Callable[[list[str]], str | None]


def mb(n: float) -> str:
    return f"{n / MB:.1f} MB"


def run_text(argv: list[str]) -> str | None:
    """A command's output, None when it is missing, fails or takes over 30 seconds."""
    try:
        p = subprocess.run(
            argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return p.stdout if p.returncode == 0 else None


def read_file(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return None


# ---- parsers ---------------------------------------------------------------------------------------------
def parse_block_stat(text: str) -> int | None:
    """Bytes written, from `/sys/block/<disk>/stat`: its seventh field counts 512-byte sectors."""
    fields = text.split()
    return int(fields[6]) * health.SECTOR if len(fields) > 6 and fields[6].isdigit() else None


def top(rows: dict[str, list[int]], n: int = TOP) -> tuple[list[tuple[str, list[int]]], list[int] | None]:
    """The `n` largest rows by their first number, and the sum of the rest (None when nothing is left)."""
    ranked = sorted(rows.items(), key=lambda kv: (-kv[1][0], kv[0]))
    rest = ranked[n:]
    return ranked[:n], [sum(v[i] for _, v in rest) for i in range(len(rest[0][1]))] if rest else None


# ---- what the machine says --------------------------------------------------------------------------------
def system_disk(run: Run = run_text, sys_root: str = SYS) -> tuple[str, str] | None:
    """(whole-disk name, MAJ:MIN) of the disk under `/`; None when `findmnt` cannot say, or the source is no
    disk with an entry under /sys/block (an overlay, a network mount)."""
    source = (run(["findmnt", "-n", "-o", "SOURCE", "/"]) or "").strip().split("[")[0]
    name = health.base_disk(os.path.basename(source))
    if not DEVICE_NAME.fullmatch(name):
        return None
    majmin = (read_file(f"{sys_root}/block/{name}/dev") or "").strip()
    return (name, majmin) if MAJMIN.fullmatch(majmin) else None


def io_written(text: str) -> int | None:
    """What a process wrote, from its `/proc/<pid>/io`: `write_bytes` (charged when a page is dirtied) less
    `cancelled_write_bytes` (truncated before it reached the disk), never below 0. None when the file has
    no `write_bytes`."""
    fields = dict(line.partition(": ")[::2] for line in text.splitlines())
    written = fields.get("write_bytes", "").strip()
    cancelled = fields.get("cancelled_write_bytes", "0").strip()
    return max(0, int(written) - int(cancelled)) if written.isdigit() and cancelled.isdigit() else None


def group_of(cgroup_text: str, pid: str) -> str | None:
    """The name one process's bytes are added to, from its `cgroup` file's `0::<path>` line: process 1 is
    `ended` (the kernel hands it the count of every process that ended), the root cgroup is `kernel` (only
    kernel threads sit there), a service and everything below it is the service, anything else its slice.
    None when the file has no such line."""
    path = next((ln[3:] for ln in cgroup_text.splitlines() if ln.startswith("0::")), None)
    if pid == "1":
        return ENDED
    if path is None:
        return None
    parts = [p for p in path.split("/") if p]
    if not parts:
        return KERNEL
    return (
        parts[1]
        if parts[0] == "system.slice" and len(parts) > 1 and parts[1].endswith(".service")
        else parts[0]
    )


def process_writes(proc_root: str = PROC) -> dict[str, int]:
    """`{group: bytes}`: what every process wrote (`io_written`), added up by `group_of`. A process that
    ends while it is read, or whose files this account may not read, is left out."""
    out: dict[str, int] = defaultdict(int)
    try:
        pids = [n for n in os.listdir(proc_root) if n.isdigit()]
    except OSError:
        return {}
    for pid in pids:
        written = io_written(read_file(f"{proc_root}/{pid}/io") or "")
        group = group_of(read_file(f"{proc_root}/{pid}/cgroup") or "", pid)
        if written is not None and group is not None:
            out[group] += written
    return dict(out)


def note_own(environ: Mapping[str, str], pid: int, proc_root: str = PROC, out=None) -> None:
    """The sentence a tvgw job says as it ends, on standard error: how much this process wrote, which holds
    what its ended children wrote. Only for the main process of a service's command (systemd sets
    `SYSTEMD_EXEC_PID` to it), so a person at a terminal, and a tvgw command a unit's script starts, say
    nothing. It never raises and never changes the exit status."""
    if environ.get("SYSTEMD_EXEC_PID") != str(pid):
        return
    with contextlib.suppress(OSError, ValueError):
        written = io_written(read_file(f"{proc_root}/{pid}/io") or "")
        if written is not None:
            print(OWN_SENTENCE.format(written), file=out or sys.stderr)


def own_jobs(days: int, now: float, run: Run = run_text) -> dict[str, list[int]] | None:
    """`{unit: [bytes, runs]}` from the sentences tvgw's units said as they ended in the last `days` days;
    None when the journal cannot be read (a missing source is not a zero). A record counts only when
    journald's own `_SYSTEMD_UNIT`, which a process cannot set, is a tvgw service and the whole message is
    the sentence."""
    text = run(
        [
            "journalctl",
            "-o",
            "json",
            "-q",
            "--no-pager",
            "--output-fields=_SYSTEMD_UNIT,MESSAGE",
            "-u",
            "tvgw*",
            f"--grep=^{OWN_LINE.pattern}$",
            f"--since=@{int(now - days * 86400)}",
        ]
    )
    if text is None:
        return None
    out: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for line in text.splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        unit, message = rec.get("_SYSTEMD_UNIT"), rec.get("MESSAGE")
        found = OWN_LINE.fullmatch(message) if isinstance(message, str) else None
        if isinstance(unit, str) and TVGW_SERVICE.fullmatch(unit) and found:
            out[unit][0] += int(found[1])
            out[unit][1] += 1
    return dict(out)


def per_day(conn: sqlite3.Connection, disk: str, days: int, now: float) -> list[dict]:
    """Bytes the system disk took on each of the last `days` local days, from the health samples of that
    disk; the day's first rise counts from the day before's last sample. `bytes` is None for a day with no
    pair of samples. A store from before the health samples reads as no days."""
    today = datetime.fromtimestamp(now).replace(hour=0, minute=0, second=0, microsecond=0)
    first = today - timedelta(days=days - 1)
    try:
        samples = [r for r in health.rows(conn, first.timestamp() - 86400, now + 1) if r.disk_dev == disk]
    except sqlite3.Error:
        samples = []
    out = []
    for i in range(days):
        a, b = first + timedelta(days=i), first + timedelta(days=i + 1)
        before = [r for r in samples if r.t < a.timestamp()]
        window = [r for r in samples if a.timestamp() <= r.t < b.timestamp()]
        out.append(
            {"day": a.strftime("%Y-%m-%d"), "bytes": health.written(window, before[-1] if before else None)}
        )
    return out


def report(s, days: int, now: float, run: Run = run_text, sys_root: str = SYS, proc_root: str = PROC) -> dict:
    """Everything the command prints, as the dict `--json` prints. No disk found gives `disk: None`."""
    found = system_disk(run, sys_root)
    if found is None:
        return {"disk": None}
    disk, majmin = found
    total = parse_block_stat(read_file(f"{sys_root}/block/{disk}/stat") or "")
    groups = process_writes(proc_root)
    writers, rest = top({k: [v] for k, v in groups.items()})
    conn = None
    if os.path.exists(s.db_path):
        try:
            conn = db.connect(s.db_path, readonly=True)
        except sqlite3.Error:
            conn = None
    try:
        daily = per_day(conn, disk, days, now) if conn else []
    finally:
        if conn:
            conn.close()
    return {
        "disk": disk,
        "device": majmin,
        "since_start": {
            "total": total,
            "writers": [{"name": k, "bytes": v[0]} for k, v in writers] if groups else None,
            "writers_others": rest[0] if rest else None,
            "explained_percent": round(100 * sum(groups.values()) / total) if groups and total else None,
        },
        "own_jobs": _own_jobs(own_jobs(days, now, run), days),
        "per_day": daily,
    }


def _own_jobs(jobs: dict[str, list[int]] | None, days: int) -> dict | None:
    if jobs is None:
        return None
    rows, rest = top(jobs)
    return {
        "days": days,
        "units": [{"unit": k, "bytes": v[0], "runs": v[1]} for k, v in rows],
        "others": {"bytes": rest[0], "runs": rest[1]} if rest else None,
    }


# ---- what it prints ----------------------------------------------------------------------------------------
def lines(rep: dict) -> list[str]:
    """The report in words, from the same dict `--json` prints, so the two cannot differ."""
    if rep["disk"] is None:
        return ["tvgw writes: the disk under / is not one this can read."]
    st = rep["since_start"]
    out = [f"System disk: {rep['disk']} ({rep['device']}).", ""]
    out.append(
        f"Since this start: {mb(st['total'])} written to the disk."
        if st["total"] is not None
        else "Since this start: the disk's own total is not readable."
    )
    if st["writers"] is None:
        out.append("  no per-process numbers (this account may not read them)")
    else:
        out.append("  by who wrote it (each process's own count, which covers every disk it wrote to):")
        out += [f"    {GROUP_WORDS.get(r['name'], r['name'])}  {mb(r['bytes'])}" for r in st["writers"]]
        if st["writers_others"] is not None:
            out.append(f"    others  {mb(st['writers_others'])}")
        if st["explained_percent"] is not None:
            out.append(f"  These account for about {st['explained_percent']}% of what the disk took.")
    jobs = rep["own_jobs"]
    out += [
        "",
        f"tvgw's own jobs, last {jobs['days']} days (each job says what it wrote as it ends):"
        if jobs
        else "tvgw's own jobs: the journal cannot be read.",
    ]
    if jobs:
        out += [
            f"  {r['unit']}  {mb(r['bytes'])} in {r['runs']} run{'s' if r['runs'] != 1 else ''}"
            for r in jobs["units"]
        ]
        if jobs["others"]:
            out.append(f"  others  {mb(jobs['others']['bytes'])} in {jobs['others']['runs']} runs")
        if not jobs["units"]:
            out.append("  none yet: a job says so from its first run after this version is installed")
    out += ["", "Per day (the health samples' count of this disk):"]
    if not rep["per_day"]:
        out.append("  no samples yet")
    out += [
        f"  {d['day']}  {mb(d['bytes']) if d['bytes'] is not None else 'no samples'}" for d in rep["per_day"]
    ]
    return out


def main(
    s, days: int, as_json: bool, out=None, run: Run = run_text, sys_root: str = SYS, proc_root: str = PROC
) -> int:
    rep = report(s, days, time.time(), run, sys_root, proc_root)
    if as_json:
        print(json.dumps(rep, indent=1), file=out)
    else:
        print("\n".join(lines(rep)), file=out)
    return 0 if rep["disk"] else 1
