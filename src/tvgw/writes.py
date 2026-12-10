"""(writes) `tvgw writes`: who writes to the system disk (design decision 131).

A gateway on an SD card wears the card with every write. The health samples hold the disk's total
(`gw_samples.disk_sectors_written`) and nothing held who wrote it. This reads, and writes nothing:

- the system disk: the disk under `/`, as `findmnt` names it, and its `MAJ:MIN`. Only that device's
  numbers are ever read or printed, never another disk's;
- since this start: the disk's own total (`/sys/block/<disk>/stat`), then the bytes written to that
  device by each slice (`/sys/fs/cgroup/*/io.stat`) and by each running service
  (`/sys/fs/cgroup/system.slice/*/io.stat`). The kernel keeps an `io.stat` only for a cgroup whose
  parent has the `io` controller on, which every tvgw unit's `IOAccounting=yes` makes systemd do;
- finished jobs: systemd writes one journal record, message id `UNIT_RESOURCES`, when a unit ends, with
  `IO_METRIC_WRITE_BYTES` in it. The record sums every disk the unit wrote to: the journal cannot say
  which, so this part of the report is the one that may hold more than the system disk;
- per day: the rises of the health samples' sector counter, by local day.

A name printed is a unit's name as systemd has it. No file name, no path beyond the device, nothing from
any process's command line is read.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import time
from collections import defaultdict
from collections.abc import Callable
from datetime import datetime, timedelta

from tvgw import db, health

SYS = "/sys"
CGROUP = "fs/cgroup"  # under SYS
# systemd's message id for "Resources consumed by unit runtime" (sd-messages.h SD_MESSAGE_UNIT_RESOURCES,
# systemd.catalog); its record carries the unit in `UNIT=` and the bytes in `IO_METRIC_WRITE_BYTES=`
UNIT_RESOURCES = "ae8f7b866b0347b9af31fe1c80b127c0"
TOP = 15  # rows of a list; the rest is one `others` row
MB = 1_000_000
UNIT_NAME = re.compile(r"[A-Za-z0-9:_.@\\-]+\.[a-z]+")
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
def parse_io_stat(text: str, majmin: str) -> int | None:
    """The `wbytes` of one device in a cgroup's `io.stat` (`8:0 rbytes=1 wbytes=2 rios=3 ...`, one line a
    device). A line of another device is never read for its numbers; None when the file has no line for
    this one."""
    for line in text.splitlines():
        dev, _, rest = line.partition(" ")
        if dev == majmin:
            fields = dict(f.partition("=")[::2] for f in rest.split())
            return int(fields["wbytes"]) if fields.get("wbytes", "").isdigit() else None
    return None


def parse_block_stat(text: str) -> int | None:
    """Bytes written, from `/sys/block/<disk>/stat`: its seventh field counts 512-byte sectors."""
    fields = text.split()
    return int(fields[6]) * health.SECTOR if len(fields) > 6 and fields[6].isdigit() else None


def parse_journal(text: str) -> dict[str, list[int]]:
    """`{unit: [bytes written, runs]}` from `journalctl -o json` records of a unit's consumed resources.
    A record without `IO_METRIC_WRITE_BYTES` (the unit ran with accounting off) has no number to add and is
    not counted as a run; so is one whose unit is not a unit name, as the field is any process's to set."""
    out: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for line in text.splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        unit, nbytes = rec.get("UNIT"), rec.get("IO_METRIC_WRITE_BYTES")
        if not (isinstance(unit, str) and UNIT_NAME.fullmatch(unit) and str(nbytes).isdigit()):
            continue
        out[unit][0] += int(nbytes)
        out[unit][1] += 1
    return dict(out)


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


def cgroup_writes(base: str, majmin: str, only: str = "") -> dict[str, list[int]]:
    """`{name: [wbytes]}` of this device for every cgroup directly under `base` that has an `io.stat`
    with a line for it; `only` keeps the names that end so (`.service`)."""
    out: dict[str, list[int]] = {}
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return out
    for name in names:
        text = read_file(f"{base}/{name}/io.stat")
        n = None if text is None or not name.endswith(only) else parse_io_stat(text, majmin)
        if n is not None:
            out[name] = [n]
    return out


def finished_jobs(days: int, now: float, run: Run = run_text) -> dict[str, list[int]] | None:
    """The journal's resource records of units that ended in the last `days` days; None when the journal
    cannot be read (a missing source is not a zero). `_PID=1` keeps what systemd itself wrote."""
    text = run(
        [
            "journalctl",
            "-o",
            "json",
            "-q",
            "--no-pager",
            "--output-fields=UNIT,IO_METRIC_WRITE_BYTES",
            f"MESSAGE_ID={UNIT_RESOURCES}",
            "_PID=1",
            f"--since=@{int(now - days * 86400)}",
        ]
    )
    return None if text is None else parse_journal(text)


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


def report(s, days: int, now: float, run: Run = run_text, sys_root: str = SYS) -> dict:
    """Everything the command prints, as the dict `--json` prints. No disk found gives `disk: None`."""
    found = system_disk(run, sys_root)
    if found is None:
        return {"disk": None}
    disk, majmin = found
    total = parse_block_stat(read_file(f"{sys_root}/block/{disk}/stat") or "")
    cg = f"{sys_root}/{CGROUP}"
    slices = cgroup_writes(cg, majmin)
    services = cgroup_writes(f"{cg}/system.slice", majmin, ".service")
    explained = sum(v[0] for v in services.values())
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
            "slices": [{"name": k, "bytes": v[0]} for k, v in top(slices)[0]] if slices else None,
            "services": [{"name": k, "bytes": v[0]} for k, v in top(services)[0]] if services else None,
            "services_others": (top(services)[1] or [None])[0],
            "explained_percent": round(100 * explained / total) if services and total else None,
        },
        "finished": _finished(finished_jobs(days, now, run), days),
        "per_day": daily,
    }


def _finished(jobs: dict[str, list[int]] | None, days: int) -> dict | None:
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
    out = [f"System disk: {rep['disk']} ({rep['device']}). Only this disk's numbers are read."]
    out.append("")
    out.append(
        f"Since this start: {mb(st['total'])} written to the disk."
        if st["total"] is not None
        else "Since this start: the disk's own total is not readable."
    )
    if st["slices"] is not None:
        out += ["  by slice:"] + [f"    {r['name']}  {mb(r['bytes'])}" for r in st["slices"]]
    if st["services"] is None:
        out.append("  no per-service numbers yet")
    else:
        out += ["  by running service:"] + [f"    {r['name']}  {mb(r['bytes'])}" for r in st["services"]]
        if st["services_others"] is not None:
            out.append(f"    others  {mb(st['services_others'])}")
    fin = rep["finished"]
    out += [
        "",
        f"Finished jobs, last {fin['days']} days (systemd's record of each unit that ended):"
        if fin
        else "Finished jobs: the journal cannot be read.",
    ]
    if fin:
        out += [
            f"  {r['unit']}  {mb(r['bytes'])} in {r['runs']} run{'s' if r['runs'] != 1 else ''}"
            for r in fin["units"]
        ]
        if fin["others"]:
            out.append(f"  others  {mb(fin['others']['bytes'])} in {fin['others']['runs']} runs")
        if not fin["units"]:
            out.append("  none with numbers yet")
    out += ["", "Per day (the health samples' count of this disk):"]
    if not rep["per_day"]:
        out.append("  no samples yet")
    out += [
        f"  {d['day']}  {mb(d['bytes']) if d['bytes'] is not None else 'no samples'}" for d in rep["per_day"]
    ]
    if st["explained_percent"] is not None:
        out += [
            "",
            f"The per-service numbers explain {st['explained_percent']}% of what the disk took since this"
            " start; the rest was written by jobs that have ended, or before accounting was on.",
        ]
    return out


def main(s, days: int, as_json: bool, out=None, run: Run = run_text, sys_root: str = SYS) -> int:
    rep = report(s, days, time.time(), run, sys_root)
    if as_json:
        print(json.dumps(rep, indent=1), file=out)
    else:
        print("\n".join(lines(rep)), file=out)
    return 0 if rep["disk"] else 1
