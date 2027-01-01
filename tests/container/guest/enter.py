"""Somebody at a terminal who presses Enter at every question (stdlib only).

Run inside the container as `python3 -I enter.py SECONDS COMMAND...`. COMMAND gets a terminal of its own, so
it asks as it asks a person. A question is a last line that ends in `: ` while nothing more comes. Each gets
an empty answer, whatever it asks, so a question added later needs no change here; a password is the one
thing Enter cannot give. What the terminal showed goes to stdout, and the exit status is COMMAND's, or 124
when it was not done after SECONDS."""

from __future__ import annotations

import os
import pty
import select
import sys
import time

QUIET = 0.5  # seconds without output after which a last line that ends in `: ` is a question
LOOK_AGAIN = ("Look again?", 30.0)  # the page: "Wait half a minute, then Enter"
PASSWORD = "a password for the page"  # at least webauth.MIN_PASSWORD characters


def main(argv: list[str]) -> int:
    deadline = time.monotonic() + float(argv[1])
    pid, terminal = pty.fork()
    if pid == 0:
        os.execvp(argv[2], argv[2:])
    line = b""  # what the terminal shows after the last newline or answer
    while time.monotonic() < deadline:
        if select.select([terminal], [], [], QUIET)[0]:
            try:
                data = os.read(terminal, 65536)
            except OSError:  # Linux's word for a terminal whose program has ended
                data = b""
            if not data:
                return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
            line = (line + data).rpartition(b"\n")[2]
        elif line.endswith(b": "):
            question = line.decode("utf-8", "replace")
            if LOOK_AGAIN[0] in question:
                time.sleep(LOOK_AGAIN[1])
            os.write(terminal, (PASSWORD if "password" in question else "").encode() + b"\n")
            line = b""
    return 124


if __name__ == "__main__":
    sys.exit(main(sys.argv))
