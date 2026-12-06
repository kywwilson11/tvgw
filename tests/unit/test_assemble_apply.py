"""tools/assemble_apply.py (design decision 124): the firewall script's text lives in per-feature files and
the installed script is their assembly. Each test builds a made-up skeleton and feature files; the last
one holds the repository's own."""

import importlib.util
import re

import pytest
from conftest import ROOT

spec = importlib.util.spec_from_file_location("assemble_apply", ROOT / "tools" / "assemble_apply.py")
asm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(asm)

SKELETON = "#!/bin/bash\nset -e\n#@include a one\necho middle\n#@include b two\n#@include a three\necho end\n"
A = """# header: not copied
#@section one
# ---- (a) begin: first ----
echo a1
# ---- (a) end ----

#@section three
# ---- (a) begin: third ----
\tif x; then
\t\t# ---- (b) begin: nested ----
\t\techo nested
\t\t# ---- (b) end ----
\tfi
# ---- (a) end ----
"""
B = "#@section two\n# ---- (b) begin ----\necho b\n# ---- (b) end ----\n"
ASSEMBLED = (
    "#!/bin/bash\n" + asm.HEADER[0] + "\n#\nset -e\n"
    "# ---- (a) begin: first ----\necho a1\n# ---- (a) end ----\n"
    "echo middle\n"
    "# ---- (b) begin ----\necho b\n# ---- (b) end ----\n"
    "# ---- (a) begin: third ----\n\tif x; then\n\t\t# ---- (b) begin: nested ----\n\t\techo nested\n"
    "\t\t# ---- (b) end ----\n\tfi\n# ---- (a) end ----\necho end\n"
)


def test_assembly_puts_each_section_in_its_place_after_the_shebang_and_two_comment_lines():
    assert asm.assemble(SKELETON, {"a": A, "b": B}) == ASSEMBLED


@pytest.mark.parametrize(
    ("skeleton", "features", "words"),
    [
        (SKELETON + "#@include a nowhere\n", {"a": A, "b": B}, "a.sh has no section nowhere"),
        (SKELETON + "#@include c one\n", {"a": A, "b": B}, "c.sh has no section one"),
        (SKELETON + "#@include b two\n", {"a": A, "b": B}, "b two is included twice"),
        (SKELETON.replace("#@include a three\n", ""), {"a": A, "b": B}, "a.sh section three: never included"),
        (SKELETON + "#@includes a one\n", {"a": A, "b": B}, "is not a `#@include <feature> <slot>` line"),
        (SKELETON, {"a": A + "#@section\n", "b": B}, "is not a `#@section <slot>` line"),
        (SKELETON, {"a": A + "#@section one\n", "b": B}, "the section one is there twice"),
        (SKELETON, {"a": A.replace("# ---- (a) end ----\n\n", ""), "b": B}, "the begin of (a) has no end"),
        (SKELETON, {"a": A.replace("# ---- (b) end ----\n", ""), "b": B}, "the begin of (b) has no end"),
        (SKELETON, {"a": A, "b": B.replace("(b) begin", "(c) begin")}, "the begin of (c) has no end"),
        (SKELETON + "# ---- (a) end ----\n", {"a": A, "b": B}, "the end of (a) has no begin"),
        ("echo no shebang\n#@include b two\n", {"b": B}, "starts with the script's shebang"),
    ],
)
def test_files_that_do_not_fit_together_fail_naming_the_fault(skeleton, features, words):
    with pytest.raises(asm.AssembleError, match=re.escape(words)):
        asm.assemble(skeleton, features)


@pytest.fixture()
def checkout(tmp_path):
    folder = tmp_path / asm.APPLY_DIR
    folder.mkdir(parents=True)
    for name, text in {"skeleton": SKELETON, "a": A, "b": B}.items():
        (folder / f"{name}.sh").write_text(text)
    return tmp_path


def test_check_passes_on_the_assembled_file_and_fails_with_a_diff_on_a_changed_one(checkout, capsys):
    script = checkout / asm.SCRIPT
    assert asm.main(["--root", str(checkout)]) == 0
    assert script.read_text() == ASSEMBLED
    assert asm.main(["--check", "--root", str(checkout)]) == 0
    script.write_text(ASSEMBLED.replace("echo a1", "echo a2"))
    capsys.readouterr()
    assert asm.main(["--check", "--root", str(checkout)]) == 1
    out = capsys.readouterr().out
    assert "-echo a2" in out and "+echo a1" in out and "run `make apply`" in out
    assert script.read_text() != ASSEMBLED  # --check writes nothing


def test_a_broken_assembly_writes_nothing_and_exits_2(checkout, capsys):
    (checkout / asm.APPLY_DIR / "b.sh").write_text("#@section other\n")
    assert asm.main(["--root", str(checkout)]) == 2
    assert not (checkout / asm.SCRIPT).exists()
    assert "nothing was written" in capsys.readouterr().err


def test_the_installed_script_is_what_the_repository_s_files_assemble_to():
    assert asm.main(["--check"]) == 0
