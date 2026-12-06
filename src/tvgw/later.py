"""A module named at the head of another and read at its first use.

Every start of `tvgw` reads `cli.py`, and with it every module `cli.py` imports at its head, whatever
the command: the in-path filler held the reports' modules for as long as it ran, and a command that
wanted one constant of the TV client's read an event loop and TLS to get it. `later.module("tvgw.queries")`
stands in the importing module's namespace for the module of that name. Nothing is read until an
attribute of it is asked for; from then on `queries.x` is the module's own `x`, read, set or deleted, so
a test's patch lands on the module itself. `lazy import` does this from Python 3.15 (PEP 810); the
package runs on 3.11.

It is for a module's head, where most who read the module never reach what is named. A module one
function needs is imported inside that function, as everywhere else in the package.
"""

from __future__ import annotations

import importlib
from types import ModuleType


class _Later:
    # no dict of its own: `__dict__` is then the module's like any other attribute, which is where pytest's
    # monkeypatch and mock.patch look for the value to put back
    __slots__ = ("_name", "_read")

    def __init__(self, name: str) -> None:
        object.__setattr__(self, "_name", name)
        object.__setattr__(self, "_read", None)

    def _module(self) -> ModuleType:
        if self._read is None:
            object.__setattr__(self, "_read", importlib.import_module(self._name))
        return self._read

    def __getattr__(self, attr: str):
        return getattr(self._module(), attr)

    def __setattr__(self, attr: str, value: object) -> None:
        setattr(self._module(), attr, value)

    def __delattr__(self, attr: str) -> None:
        delattr(self._module(), attr)

    def __repr__(self) -> str:
        return f"<module {self._name!r}, read at its first use>"


def module(name: str) -> _Later:
    """A stand-in for the module `name` (its full dotted name), which is imported at the first use."""
    return _Later(name)
