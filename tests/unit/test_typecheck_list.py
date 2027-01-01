"""The list of modules mypy does not hold to their types yet, in pyproject.toml, and tools/check_types.py,
which runs mypy over the package in `make gate` and fails when a module has to come off that list. First the
repository's own list, then how mypy's output is judged, then the command with mypy stood in for."""

import subprocess
from pathlib import Path

import pytest
from conftest import ROOT, load_tool

ct = load_tool("check_types")

# how many modules are on the list. It only goes down: when one comes off, so does one here
LISTED = 53


# ---- the repository ------------------------------------------------------------------------------


def test_the_list_names_each_module_once_and_each_is_in_the_package():
    """A module that was renamed or deleted takes its row with it."""
    names = ct.listed((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    package = {ct.module(p.relative_to(ROOT).as_posix()) for p in (ROOT / ct.PACKAGE).rglob("*.py")}
    assert not set(names) - package, "on the list in pyproject.toml and not in the package"
    assert names == sorted(set(names))


def test_the_list_only_gets_shorter():
    assert len(ct.listed((ROOT / "pyproject.toml").read_text(encoding="utf-8"))) == LISTED


def test_the_message_names_this_file():
    assert Path(__file__).relative_to(ROOT).as_posix() in ct.TO_TAKE_OFF


def test_the_gate_checks_the_types():
    make = (ROOT / "Makefile").read_text(encoding="utf-8")
    gate = make.split("\ngate:", 1)[1].split("\n\n", 1)[0].splitlines()
    assert "\t$(PY) tools/check_types.py" in gate


# ---- what mypy said ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "name"),
    [
        ("src/tvgw/setup.py", "tvgw.setup"),
        ("src/tvgw/tvapi/base.py", "tvgw.tvapi.base"),
        ("src/tvgw/tvapi/__init__.py", "tvgw.tvapi"),
    ],
)
def test_a_file_is_named_as_the_module_python_imports(path, name):
    assert ct.module(path) == name


CONFIG = """
[tool.mypy]
strict_equality = true
[[tool.mypy.overrides]]
module = ["other.*"]
ignore_missing_imports = true
[[tool.mypy.overrides]]
module = ["tvgw.a", "tvgw.b"]
ignore_errors = true
"""
A = 'src/tvgw/a.py:3: error: Name "x" is not defined  [name-defined]\n'
B = "src/tvgw/b.py:7: error: Missing return statement  [return]\n"
NOTE = "src/tvgw/c.py:4: note: See a page\n"
C = 'src/tvgw/c.py:4: error: "int" not callable  [operator]\n' + NOTE


@pytest.fixture
def check(tmp_path, monkeypatch, capsys):
    """The command on a package of a, b and c, with a and b on the list, and mypy saying what it is given."""
    package = tmp_path / ct.PACKAGE
    package.mkdir(parents=True)
    for name in "abc":
        (package / f"{name}.py").touch()
    (tmp_path / "pyproject.toml").write_text(CONFIG, encoding="utf-8")

    def run(said, status=1):
        def mypy(argv, **kw):
            assert argv[1:3] == ["-m", "mypy"] and argv[-1] == ct.PACKAGE and kw["cwd"] == tmp_path
            read = Path(argv[argv.index("--config-file") + 1]).read_text(encoding="utf-8")
            assert read == CONFIG.replace("ignore_errors = true", "ignore_errors = false")
            return subprocess.CompletedProcess(argv, status, said)

        monkeypatch.setattr(ct.subprocess, "run", mypy)
        return ct.main(["--root", str(tmp_path)]), *capsys.readouterr()

    return run


def test_errors_in_listed_modules_alone_pass_and_are_counted(check):
    assert check(A + B + B) == (0, "check_types: 1 modules with no type errors, 2 on the list with 3\n", "")


@pytest.mark.parametrize(
    ("said", "status", "out", "count"),
    [
        (A + B + C, 1, f"{C}tvgw.c: 1 type error, {ct.TO_CORRECT}\n", "1 module"),
        (A + B + C + C, 1, f"{C}{C}tvgw.c: 2 type errors, {ct.TO_CORRECT}\n", "1 module"),
        (A, 1, f"tvgw.b: {ct.TO_TAKE_OFF}\n", "1 module"),
        (A + B.replace("error", "note"), 1, f"tvgw.b: {ct.TO_TAKE_OFF}\n", "1 module"),
        (B + C, 1, f"{C}tvgw.c: 1 type error, {ct.TO_CORRECT}\ntvgw.a: {ct.TO_TAKE_OFF}\n", "2 modules"),
        ("", 0, f"tvgw.a: {ct.TO_TAKE_OFF}\ntvgw.b: {ct.TO_TAKE_OFF}\n", "2 modules"),
    ],
    ids=["new error", "new errors", "a clean one listed", "a note is no error", "both", "no errors at all"],
)
def test_a_new_error_is_shown_as_mypy_words_it_and_a_clean_module_must_leave_the_list(
    check, said, status, out, count
):
    assert check(said, status) == (1, out, f"check_types: {count} to put right\n")


@pytest.mark.parametrize(
    ("said", "status"),
    [("python: No module named mypy\n", 1), (A + B + "mypy: a crash\n", 2), ("", 2), (A + B, 0)],
    ids=["not installed", "stopped part way", "silent", "a status that disagrees"],
)
def test_a_mypy_that_did_not_finish_never_passes_for_a_clean_package(check, said, status):
    rc, out, err = check(said, status)
    assert (rc, out) == (2, said)
    assert err.startswith("check_types: mypy did not finish")


def test_a_note_alone_does_not_make_a_module_wrong(check):
    assert check(A + B + NOTE)[0] == 0
