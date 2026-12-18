"""(writes) The sentence a tvgw job says as it ends: how much its process wrote (design decision 134).

Standard library only, and apart from `writes` on purpose: `cli.main` says it as every service's job ends,
and `writes` reads the store and the health samples, so it would bring `db`, `health` and `sqlite3` into
every service's process for one sentence. `writes` imports what it shares from here, so each is defined once.
"""

from __future__ import annotations

import contextlib
import re
import sys
from collections.abc import Mapping

PROC = "/proc"

# the sentence every tvgw job says as it ends, `N` the bytes its process wrote; deploy/bin's scripts print
# the same words, and a test holds them together
OWN_SENTENCE = "tvgw: this run wrote {} bytes to disk"
OWN_LINE = re.compile(OWN_SENTENCE.format(r"(\d+)"))


def read_file(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return None


def io_written(text: str) -> int | None:
    """What a process wrote, from its `/proc/<pid>/io`: `write_bytes` (charged when a page is dirtied) less
    `cancelled_write_bytes` (truncated before it reached the disk), never below 0. None when the file has
    no `write_bytes`."""
    fields = dict(line.partition(": ")[::2] for line in text.splitlines())
    written = fields.get("write_bytes", "").strip()
    cancelled = fields.get("cancelled_write_bytes", "0").strip()
    return max(0, int(written) - int(cancelled)) if written.isdigit() and cancelled.isdigit() else None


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
