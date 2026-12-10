#!/usr/bin/env python3
"""Which unit test files to run for a change.

The whole unit suite is heavy, so a change is tested with a list of test files picked by hand, and a list
picked by hand misses some. This builds the list from the tree on the spot (no stored map, so none goes
stale):

    python3 -I tools/pick_tests.py [--base REF] [--files F ...] [--explain] [--stats FILE]
        Prints the test files to run, one per line, for the files changed since REF (default origin/main:
        `git diff REF...HEAD`, then the working tree's changes and its new files). `--files` names the
        changed files instead, and git is not asked. The word `ALL` alone means the change needs the whole
        suite, which is CI's. `--explain` prints under each test file the changed file and the rule that
        chose it, and last the changed files that chose no test.

What chooses a test file (a deleted file counts as changed):
    src/tvgw/X.py          every test that imports tvgw.X, and every test that imports a module of src/tvgw
                           that imports tvgw.X at module level (one hop, no second)
    tests/unit/test_*.py   itself, if it is still there
    tests/unit/conftest.py ALL
    other tests/unit/*.py  (a shared helper) every test that imports it
    anything else          every test whose text holds the file's path from the repository root or its name

`--stats FILE` is mutmut's `mutants/mutmut-stats.json` from a run of the weekly mutation job (the job
uploads it as an artifact). Its `tests_by_mangled_function_name` maps each mutated function, as
`tvgw.<module>.x_<name>` or `tvgw.<module>.x<sep>Class<sep>method`, to the pytest ids of the tests that
called it; the tests of any function of a changed module are added. A file that cannot be read is ignored,
with one line on stderr.

Standard library only, and nothing outside git's read commands: it runs under a system Python.
"""

from __future__ import annotations

import argparse
import ast
import json
import subprocess
import sys
from collections import defaultdict
from collections.abc import Iterable, Iterator
from pathlib import Path

ALL = "ALL"
SRC = "src/tvgw/"
UNIT = "tests/unit/"
MANGLED = ("x_", "xǁ")  # mutmut's prefix of a function's mangled name: plain, or in a class


def module_of(path: str) -> str:
    """`src/tvgw/tvapi/x.py` is `tvgw.tvapi.x`; a package's `__init__.py` is the package."""
    parts = path.removeprefix("src/").removesuffix(".py").split("/")
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def imported_names(source: str, package: str = "", module_level: bool = False) -> set[str]:
    """Every dotted name `source` may import: `import a.b` is a.b; `from a import b` is a and a.b (b may
    be a module); a relative import is resolved against `package`. With `module_level`, the imports a
    function body makes later are left out, since they do not run when the module is imported."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return set()  # a file that does not parse imports nothing; its own tests say so
    names: set[str] = set()
    stack: list[ast.AST] = [tree]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            up = package.split(".")[: len(package.split(".")) - (node.level - 1)] if node.level else []
            base = ".".join([*up, *([node.module] if node.module else [])])
            names.add(base)
            names.update(f"{base}.{alias.name}" for alias in node.names)
        if not (module_level and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))):
            stack.extend(ast.iter_child_nodes(node))
    return names


class Tree:
    """What the checkout's tests import and what its package modules import."""

    def __init__(self, root: Path):
        self.root = root
        self.tests = {
            f"{UNIT}{p.name}": p.read_text(encoding="utf-8", errors="replace")
            for p in sorted((root / UNIT).glob("test_*.py"))
        }
        self.test_imports = {name: imported_names(text) for name, text in self.tests.items()}
        self.src_imports: dict[str, set[str]] = {}
        for p in sorted((root / SRC).rglob("*.py")):
            module = module_of(p.relative_to(root).as_posix())
            package = module if p.name == "__init__.py" else module.rpartition(".")[0]
            text = p.read_text(encoding="utf-8", errors="replace")
            self.src_imports[module] = imported_names(text, package, module_level=True)

    def importers(self, name: str) -> Iterator[str]:
        return (test for test, names in self.test_imports.items() if name in names)


def stats_tests(path: str, known: Iterable[str]) -> dict[str, set[str]] | None:
    """The test files mutmut's stats file maps to each module's functions, or None, with one line on
    stderr, where the file cannot be read as that."""
    try:
        with open(path, encoding="utf-8") as f:
            by_function = json.load(f)["tests_by_mangled_function_name"]
        known = set(known)
        by_module: dict[str, set[str]] = defaultdict(set)
        for key, ids in by_function.items():
            parts = key.split(".")
            # the module is what precedes the mangled name, found from the right as mutmut does
            cut = next((i for i in range(len(parts) - 1, -1, -1) if parts[i].startswith(MANGLED)), None)
            if cut is not None:
                by_module[".".join(parts[:cut])].update(f for i in ids if (f := i.split("::")[0]) in known)
        return by_module
    except (OSError, ValueError, LookupError, TypeError, AttributeError) as err:
        print(f"pick_tests: ignoring the stats file {path}: {err}", file=sys.stderr)
        return None


def choose(path: str, tree: Tree, stats: dict[str, set[str]] | None) -> list[tuple[str, str]]:
    """(test file or ALL, why) for one changed file."""
    name = Path(path).name
    if path.startswith(UNIT) and path.endswith(".py") and "/" not in path[len(UNIT) :]:
        if name == "conftest.py":
            return [(ALL, "the shared fixtures reach every test")]
        if name.startswith("test_"):
            return [(path, "is the changed test file")] if path in tree.tests else []
        helper = name.removesuffix(".py")
        return [(t, f"imports the changed helper {helper}") for t in tree.importers(helper)]
    if path.startswith(SRC) and path.endswith(".py"):
        module = module_of(path)
        found = [(t, f"imports {module}") for t in tree.importers(module)]
        for other, imports in tree.src_imports.items():
            if module in imports and other != module:
                found += [(t, f"imports {other}, which imports {module}") for t in tree.importers(other)]
        found += [
            (t, f"{module}'s functions are called by it (stats)")
            for t in sorted((stats or {}).get(module, ()))
        ]
        return found
    return [
        (t, f"names {path if path in text else name}")
        for t, text in tree.tests.items()
        if path in text or name in text
    ]


def pick(paths: Iterable[str], tree: Tree, stats: dict[str, set[str]] | None = None):
    """(chosen, unnamed): the reasons by test file (ALL among them when the whole suite is needed), and
    the changed files that chose nothing."""
    chosen: dict[str, list[str]] = defaultdict(list)
    unnamed = []
    for path in sorted(set(paths)):
        found = choose(path, tree, stats)
        unnamed += [] if found else [path]
        for test, why in found:
            if f"{path}: {why}" not in chosen[test]:
                chosen[test].append(f"{path}: {why}")
    return chosen, unnamed


def changed_files(repo: Path, base: str) -> list[str]:
    """The files changed since `base`'s merge base, in the working tree, and new; renames as two paths."""
    names: set[str] = set()
    for args in (
        ("diff", "-z", "--name-only", "--no-renames", f"{base}...HEAD"),
        ("diff", "-z", "--name-only", "--no-renames", "HEAD"),
        ("ls-files", "-z", "--others", "--exclude-standard"),
    ):
        out = subprocess.run(
            ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True
        ).stdout
        names.update(filter(None, out.split("\0")))
    return sorted(names)


def main(argv: list[str] | None = None, repo: Path | None = None) -> int:
    ap = argparse.ArgumentParser(description="Print the unit test files to run for a change.")
    ap.add_argument(
        "--base", default="origin/main", help="the revision to compare with (default origin/main)"
    )
    ap.add_argument("--files", nargs="+", metavar="F", help="the changed files, instead of asking git")
    ap.add_argument("--explain", action="store_true", help="say what chose each test file")
    ap.add_argument("--stats", metavar="FILE", help="mutmut's mutmut-stats.json, to add the tests it maps")
    args = ap.parse_args(argv)
    repo = repo or Path(__file__).resolve().parent.parent
    try:
        paths = args.files or changed_files(repo, args.base)
    except (OSError, subprocess.CalledProcessError) as err:
        print(f"pick_tests: cannot read the changes since {args.base}: {err}", file=sys.stderr)
        return 2
    tree = Tree(repo)
    stats = stats_tests(args.stats, tree.tests) if args.stats else None
    chosen, unnamed = pick(paths, tree, stats)
    shown = [ALL] if ALL in chosen else sorted(chosen)
    for test in shown:
        print(test)
        if args.explain:
            print(*(f"  {why}" for why in chosen[test]), sep="\n")
    if args.explain and unnamed:
        print("no test names these:", *(f"  {p}" for p in unnamed), sep="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
