"""tools/check_doc_words.py: the pages a person reads to install and use tvgw stay within their ceilings.
First the repository itself, then how a word is counted, then the command on a small tree."""

import pytest
from conftest import ROOT, load_tool

cdw = load_tool("check_doc_words")


# ---- the repository ------------------------------------------------------------------------------


def test_every_page_of_the_repository_is_within_its_ceiling():
    problems, _ = cdw.check(ROOT, cdw.CEILINGS)
    assert not problems, "\n".join(problems)


def test_every_install_and_use_page_has_a_ceiling_and_the_install_page_has_2000():
    """A new page with no row would grow unseen."""
    pages = {p.relative_to(ROOT).as_posix() for d in ("install", "use") for p in ROOT.glob(f"docs/{d}/*.md")}
    assert set(cdw.CEILINGS) == pages | {"README.md"}
    assert cdw.CEILINGS["docs/install/README.md"] == 2000


def test_the_gate_runs_it():
    make = (ROOT / "Makefile").read_text(encoding="utf-8")
    gate = make.split("\ngate:", 1)[1].split("\n\n", 1)[0].splitlines()
    assert "\t$(PY) tools/check_doc_words.py" in gate


# ---- a word --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "count"),
    [
        ("", 0),
        ("Plug the cable in.", 4),
        ("# Run setup\n\n- one\n- **two**\n\n12. three\n> four & five\n", 7),
        ("It takes 10 minutes - or 1.5 hours.", 7),
        ("Read [the daily brief](../a-page.md#part) now.", 5),
        ("Read [the brief][b] now.\n\n[b]: https://example.org/a-page\n", 4),
        ("Go to <http://127.0.0.1:3000> now.", 4),
        ("![a picture of it](x.png) here", 1),
        ('<picture>\n  <img alt="a long\n  sentence" src="x.png">\n</picture>\n*One line.*', 2),
        ("before <!-- a comment\n\nover lines --> after", 2),
        ("Run `sudo tvgw setup` as `<username>`.", 6),
        ("Write `<!--` and `-->` around it.", 4),
        ("fish &amp; chips", 2),
        ("| Setup asks | Answer |\n|---|:---:|\n| `Look again?` | Enter. |\n", 6),
        ("Run:\n\n```sh\nsudo tvgw setup   # a note\n```\n\nDone.", 7),
        ("1. Run:\n    ```text\n    Result: it holds.\n    ```\n2. Read it.", 6),
        ("~~~~\none\n~~~\ntwo <b>\n~~~~\nthree", 4),
        ("```\nnever closed", 2),
        ("``` `a b` ``` c", 3),
    ],
    ids=[
        "nothing",
        "prose",
        "marks",
        "a lone dash",
        "a link's target",
        "a link definition",
        "an address written out",
        "an image",
        "html and its attributes",
        "a comment over lines",
        "code spans",
        "a comment's marks in code",
        "an entity",
        "a table",
        "a code block",
        "a code block in a step",
        "a longer fence",
        "an open fence",
        "a code span of three backticks",
    ],
)
def test_a_word_is_what_the_reader_of_the_rendered_page_sees(text, count):
    assert cdw.words(text) == count


# ---- the command ---------------------------------------------------------------------------------


@pytest.fixture
def small(tmp_path, monkeypatch):
    """A tree of one page with three words, and its table."""
    (tmp_path / "page.md").write_text("# One\n\ntwo three\n", encoding="utf-8")

    def run(**ceilings):
        monkeypatch.setattr(cdw, "CEILINGS", {f"{name}.md": n for name, n in ceilings.items()})
        return cdw.main(["--root", str(tmp_path)])

    return run


def test_a_page_at_its_ceiling_passes(small, capsys):
    assert small(page=3) == 0
    assert capsys.readouterr().out == "check_doc_words: 1 pages with 3 words, each within its ceiling\n"


def test_a_page_over_its_ceiling_is_named_with_its_count_and_its_ceiling(small, capsys):
    assert small(page=2) == 1
    out = capsys.readouterr()
    assert out.out == "page.md: 3 words, over its ceiling of 2\n"
    assert out.err == "check_doc_words: 1 page to shorten or to move\n"


def test_a_page_of_the_table_that_is_not_there_is_named_and_the_rest_are_still_read(small, capsys):
    assert small(gone=9, page=2) == 1
    out = capsys.readouterr()
    assert out.out.splitlines() == [
        "gone.md: no such page; its row in tools/check_doc_words.py goes where it went",
        "page.md: 3 words, over its ceiling of 2",
    ]
    assert out.err == "check_doc_words: 2 pages to shorten or to move\n"
