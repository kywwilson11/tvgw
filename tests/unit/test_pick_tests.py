"""tools/pick_tests.py: the test files to run for a change are built from the tree's own imports. Each test
makes a small tree in a temporary folder; the last one runs the tool on a throwaway git repository."""

import importlib.util
import json
import subprocess

import pytest
from conftest import ROOT

spec = importlib.util.spec_from_file_location("pick_tests", ROOT / "tools" / "pick_tests.py")
pick_tests = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pick_tests)

TREE = {
    "src/tvgw/__init__.py": "",
    "src/tvgw/core.py": "def f(): ...\n",
    "src/tvgw/mid.py": "import tvgw.core\n",
    "src/tvgw/top.py": "from . import mid\n",
    "src/tvgw/lazy.py": "def f():\n    import tvgw.core\n",
    "src/tvgw/sub/__init__.py": "from .leaf import x\n",
    "src/tvgw/sub/leaf.py": "x = 1\n",
    "src/tvgw/data/rules.txt": "a rule\n",
    "tests/unit/conftest.py": "",
    "tests/unit/helper.py": "VALUE = 1\n",
    "tests/unit/test_import.py": "import tvgw.core\n",
    "tests/unit/test_from_package.py": "from tvgw import core\n",
    "tests/unit/test_from_module.py": "from tvgw.core import f\n",
    "tests/unit/test_hop.py": "import tvgw.mid\n",
    "tests/unit/test_second_hop.py": "import tvgw.top\n",
    "tests/unit/test_in_function.py": "def test_x():\n    from tvgw import mid\n",
    "tests/unit/test_lazy.py": "import tvgw.lazy\n",
    "tests/unit/test_sub.py": "import tvgw.sub\n",
    "tests/unit/test_leaf.py": "from tvgw.sub import leaf\n",
    "tests/unit/test_helper.py": "from conftest import ROOT\nimport helper\n",
    "tests/unit/test_text.py": "p = 'deploy/x/unit.service'\nq = 'rules.txt'\n",
    "tests/unit/test_broken.py": "def (\n",
}


@pytest.fixture
def tree(tmp_path):
    for rel, text in TREE.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    return tmp_path


def picked(tree, *files, stats=None, explain=False, capsys=None):
    pick_tests.main(
        ["--files", *files, *(["--stats", str(stats)] if stats else []), *(["--explain"] if explain else [])],
        repo=tree,
    )
    return capsys.readouterr()


@pytest.mark.parametrize(
    ("changed", "tests"),
    [
        # a test imports the module, any of the three ways
        ("src/tvgw/core.py", {"import", "from_package", "from_module", "hop", "in_function"}),
        # a package's __init__ is the package; a relative import counts; one hop, never two
        ("src/tvgw/sub/leaf.py", {"leaf", "sub"}),
        ("src/tvgw/mid.py", {"hop", "second_hop", "in_function"}),
        ("src/tvgw/sub/__init__.py", {"sub", "leaf"}),
        # an import inside a function does not run with the module, so it makes no hop
        ("src/tvgw/lazy.py", {"lazy"}),
        # a test file is itself; one that was deleted is not named
        ("tests/unit/test_hop.py", {"hop"}),
        ("tests/unit/test_gone.py", set()),
        # a helper is run by the tests that import it
        ("tests/unit/helper.py", {"helper"}),
        # a file outside the package is named by its path or its base name in a test's text
        ("deploy/x/unit.service", {"text"}),
        ("src/tvgw/data/rules.txt", {"text"}),
        ("notes/none.txt", set()),
        # a deleted module is read from the tests that still import it
        ("src/tvgw/gone.py", set()),
    ],
)
def test_the_changed_file_names_the_tests_that_depend_on_it(tree, capsys, changed, tests):
    out = picked(tree, changed, capsys=capsys).out.split()
    assert out == sorted(f"tests/unit/test_{t}.py" for t in tests)


def test_a_change_to_the_shared_fixtures_prints_all_alone(tree, capsys):
    assert picked(tree, "tests/unit/conftest.py", "src/tvgw/core.py", capsys=capsys).out == "ALL\n"


def test_a_module_deleted_from_the_package_still_names_the_tests_that_import_it(tree, capsys):
    (tree / "src/tvgw/core.py").unlink()
    out = picked(tree, "src/tvgw/core.py", capsys=capsys).out.split()
    assert out == [
        f"tests/unit/test_{t}.py" for t in ("from_module", "from_package", "hop", "import", "in_function")
    ]


def test_explain_gives_each_test_its_reasons_and_lists_the_files_that_chose_none_last(tree, capsys):
    out = picked(tree, "src/tvgw/mid.py", "notes/none.txt", explain=True, capsys=capsys).out
    assert out == (
        "tests/unit/test_hop.py\n  src/tvgw/mid.py: imports tvgw.mid\n"
        "tests/unit/test_in_function.py\n  src/tvgw/mid.py: imports tvgw.mid\n"
        "tests/unit/test_second_hop.py\n  src/tvgw/mid.py: imports tvgw.top, which imports tvgw.mid\n"
        "no test names these:\n  notes/none.txt\n"
    )


def stats_file(tree, **by_function):
    path = tree / "mutmut-stats.json"
    path.write_text(json.dumps({"tests_by_mangled_function_name": by_function}))
    return path


def test_the_stats_file_adds_the_tests_that_called_any_function_of_the_module(tree, capsys):
    stats = stats_file(
        tree,
        **{
            "tvgw.sub.leaf.x_a": ["tests/unit/test_text.py::test_a[1]"],
            "tvgw.sub.leaf.xǁKǁm": ["tests/unit/test_text.py::test_b", "tests/unit/test_gone.py::test_c"],
            "tvgw.core.x_f": ["tests/unit/test_broken.py::test_d"],
        },
    )
    got = picked(tree, "src/tvgw/sub/leaf.py", stats=stats, explain=True, capsys=capsys).out
    assert (
        "tests/unit/test_text.py\n  src/tvgw/sub/leaf.py: tvgw.sub.leaf's functions are called by it (stats)\n"
        in got
    )
    assert "test_broken" not in got
    assert "test_gone" not in got


@pytest.mark.parametrize(
    "text", ["{not json", "[]", '{"other": {}}', '{"tests_by_mangled_function_name": []}']
)
def test_a_stats_file_that_cannot_be_read_is_ignored_with_one_line_on_stderr(tree, capsys, text):
    (tree / "s.json").write_text(text)
    got = picked(tree, "src/tvgw/core.py", stats=tree / "s.json", capsys=capsys)
    assert got.out.split() == sorted(
        f"tests/unit/test_{t}.py" for t in ("import", "from_package", "from_module", "hop", "in_function")
    )
    assert got.err.count("\n") == 1 and "ignoring the stats file" in got.err


def test_a_missing_stats_file_is_ignored_too(tree, capsys):
    got = picked(tree, "src/tvgw/core.py", stats=tree / "absent.json", capsys=capsys)
    assert got.out and got.err.count("\n") == 1


def git(repo, *args):
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.test", *args],
        check=True,
        capture_output=True,
    )


def test_the_changes_are_those_since_the_base_the_working_tree_and_new_files(tree, capsys):
    git(tree, "init", "-q", "-b", "main")
    git(tree, "add", ".")
    git(tree, "commit", "-q", "-m", "base")
    git(tree, "checkout", "-q", "-b", "work")
    (tree / "src/tvgw/core.py").write_text("def f(): return 1\n")
    git(tree, "commit", "-q", "-am", "committed")
    (tree / "tests/unit/test_text.py").write_text("changed in the working tree\n")
    (tree / "tests/unit/test_new.py").write_text("untracked\n")
    got = picked_git(tree, capsys)
    assert got.out.split() == [
        "tests/unit/test_from_module.py",
        "tests/unit/test_from_package.py",
        "tests/unit/test_hop.py",
        "tests/unit/test_import.py",
        "tests/unit/test_in_function.py",
        "tests/unit/test_new.py",
        "tests/unit/test_text.py",
    ]


def picked_git(tree, capsys, base="main"):
    assert pick_tests.main(["--base", base], repo=tree) == 0
    return capsys.readouterr()


def test_a_base_that_does_not_exist_is_an_error_with_a_line_on_stderr(tree, capsys):
    git(tree, "init", "-q", "-b", "main")
    assert pick_tests.main(["--base", "nowhere"], repo=tree) == 2
    assert "cannot read the changes since nowhere" in capsys.readouterr().err
