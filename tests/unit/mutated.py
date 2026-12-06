"""(mutation) Not a test file: whether a module's file is the copy `mutmut run` made of it. mutmut writes every
mutant of a module into its copy in `mutants/src` and runs the unit suite there, once clean before any
mutant: a test that reads a module's text reads all of its mutants too, and fails on the clean run, which
stops the job (design decision 113). Such a test skips on that copy, and nowhere else."""

from __future__ import annotations

import os

import pytest

# what mutmut writes into a module it instruments: each function it mutates keeps its original beside the
# mutants as `x_<name>__mutmut_orig`, a name no module of tvgw has
MARK = "__mutmut_orig"


def instrumented(text: str) -> bool:
    """Whether a module's text is mutmut's instrumented copy of it."""
    return MARK in text


def read_source(path: str) -> str:
    """The text of the module at `path`; the calling test skips when it is mutmut's instrumented copy."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    if instrumented(text):
        pytest.skip(f"{os.path.basename(path)} is mutmut's instrumented copy: its text holds every mutant")
    return text
