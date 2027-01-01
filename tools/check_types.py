#!/usr/bin/env python3
"""Do the modules that had no type errors still have none, and is every other one on the list?

mypy reads the whole package with the options of `[tool.mypy]` in pyproject.toml. The modules that had errors
when it was first enforced are on one list there, the override with `ignore_errors = true`. This runs mypy
once with that list switched off, so that one run answers both questions:

- a module that is not on the list has an error: the code is corrected, the list never grows;
- a module on the list has none left: it comes off, and is held to none from then on.

    python3 tools/check_types.py [--root DIR]
        mypy's own lines for every module that is not on the list, then one line per module to act on, and
        exit 1; otherwise one summary line and exit 0. Exit 2 when mypy itself did not finish.

Needs mypy and types-PyYAML, which the dev extra installs.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
import tomllib
from collections import Counter
from collections.abc import Collection, Iterable
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "src/tvgw"
TO_CORRECT = "and it is not on pyproject.toml's list, which only gets shorter: correct the code"
# LISTED is how many modules are on the list, held by a unit test, so that one added to it shows
TO_TAKE_OFF = (
    "no type errors left: take it off the list in pyproject.toml, "
    "and one off LISTED in tests/unit/test_typecheck_list.py"
)

LIST_SWITCH = re.compile(r"^ignore_errors = true$", re.M)
# `path:line: error: message  [code]`, and the `note:` lines that explain the error above them
LINE = re.compile(r"^(?P<path>[^:\n]+\.py):\d+: (?P<kind>error|note): ")


def listed(config: str) -> list[str]:
    """The modules whose errors pyproject.toml's text has mypy ignore, in its order."""
    overrides = tomllib.loads(config)["tool"]["mypy"].get("overrides", [])
    return [name for o in overrides if o.get("ignore_errors") for name in o["module"]]


def module(path: str) -> str:
    """`src/tvgw/tvapi/base.py` is tvgw.tvapi.base, and a package's `__init__.py` is the package."""
    parts = PurePosixPath(path).with_suffix("").parts[1:]
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def run_mypy(root: Path, config: str) -> tuple[int, str]:
    """mypy's exit status and its output over the package, with the list switched off."""
    with tempfile.TemporaryDirectory() as tmp:
        unlisted = Path(tmp) / "pyproject.toml"
        unlisted.write_text(LIST_SWITCH.sub("ignore_errors = false", config), encoding="utf-8")
        argv = [sys.executable, "-m", "mypy", "--config-file", str(unlisted), "--no-error-summary", PACKAGE]
        done = subprocess.run(
            argv, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", check=False
        )
    return done.returncode, done.stdout


def judge(output: str, names: Collection[str]) -> tuple[list[str], list[str], Counter[str]]:
    """From mypy's output and the list: mypy's lines for the modules not on it, what to do, a line per
    module, and how many errors each module has."""
    errors: Counter[str] = Counter()
    lines = []
    for line in output.splitlines():
        if m := LINE.match(line):
            name = module(m["path"])
            errors[name] += m["kind"] == "error"
            if name not in names:
                lines.append(line)
    todo = [
        f"{name}: {_errors(n)}, {TO_CORRECT}" for name, n in sorted(errors.items()) if n and name not in names
    ]
    todo += [f"{name}: {TO_TAKE_OFF}" for name in names if not errors[name]]
    return lines, todo, errors


def _errors(n: int) -> str:
    return f"{n} type error{'' if n == 1 else 's'}"


def _print(lines: Iterable[str]) -> None:
    for line in lines:
        print(line)
    sys.stdout.flush()  # before what goes to standard error, in that order in a CI log


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="check_types",
        description="Check the package's types, and that no module without type errors is still on the list.",
    )
    parser.add_argument("--root", type=Path, default=ROOT, help="the checkout to read (default: this one)")
    root = parser.parse_args(argv).root
    config = (root / "pyproject.toml").read_text(encoding="utf-8")
    names = listed(config)
    status, output = run_mypy(root, config)
    lines, todo, errors = judge(output, names)
    # 0 is no error and 1 is some. Any other status judged nothing, nor did a 1 that names no error: that is
    # Python without mypy
    if status != (1 if errors.total() else 0):
        _print(output.splitlines())
        print(
            "check_types: mypy did not finish, so no module was judged (`make dev` installs it)",
            file=sys.stderr,
        )
        return 2
    if todo:
        _print([*lines, *todo])
        print(f"check_types: {len(todo)} module{'' if len(todo) == 1 else 's'} to put right", file=sys.stderr)
        return 1
    held = sum(1 for _ in (root / PACKAGE).rglob("*.py")) - len(names)
    print(f"check_types: {held} modules with no type errors, {len(names)} on the list with {errors.total()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
