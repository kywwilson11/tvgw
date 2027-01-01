#!/usr/bin/env python3
"""Is each page a person reads to install and use tvgw still as short as it was made?

A page grows a sentence at a time, and nobody sees it: in December 2026 a typical owner had to read 7,826
words to reach the first day. `CEILINGS` gives each of those pages the most words it may hold. A change
that must go over one raises it here, and its commit says why.

What counts is what a reader sees on the rendered page. A word is a run of characters between spaces that
holds a letter or a digit:

- prose, headings, list items and table cells count; the marks that shape them (`#`, `-`, `1.`, `|`) do not;
- a link counts by its label, never by its target; an address written out in angle brackets is one word;
- a code span and each line of a fenced code block count as they are written, once; the fence and its
  language do not;
- a table `tools/docgen.py` writes counts like any other, since it is read like any other;
- HTML comments, HTML tags and what their attributes hold, images and their alt text do not count.

    python3 tools/check_doc_words.py [--root DIR]
        One line per problem, `page: what is wrong`, and exit 1; otherwise one summary line and exit 0. A
        page of the table that is not there is a problem too: its row moves with it.

Standard library only, so it runs under `python3 -I` before anything is installed.
"""

from __future__ import annotations

import argparse
import html
import re
import sys
from collections.abc import Mapping
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# the install page's ceiling is the length one person reads in one go; every other one is the page's count
# when the table was made, rounded up to the next 100 (the front page: 50), so that none grows unseen
CEILINGS: Mapping[str, int] = {
    "README.md": 1250,
    "docs/install/README.md": 2000,
    "docs/install/advanced.md": 3100,
    "docs/install/choosing-a-gateway.md": 800,
    "docs/use/analyst.md": 1600,
    "docs/use/blocking.md": 3100,
    "docs/use/by-itself.md": 1200,
    "docs/use/casting.md": 500,
    "docs/use/daily-brief.md": 5400,
    "docs/use/home-side-wall.md": 1200,
    "docs/use/maintenance.md": 3200,
    "docs/use/privacy.md": 3200,
    "docs/use/receipt.md": 1900,
    "docs/use/troubleshooting.md": 8100,
}

# a fence opens with three or more backticks or tildes at any indent, as tools/check_docs_links.py reads it
FENCE = re.compile(r"^[ \t]*(`{3,}|~{3,})(.*)$")
CODE_SPAN = re.compile(r"(`+)(?!`)(.+?)(?<!`)\1(?!`)")
COMMENT = re.compile(r"<!--.*?-->", re.S)
AUTOLINK = re.compile(r"<([a-z][a-z0-9+.-]*:[^\s<>]+)>", re.I)
TAG = re.compile(r"</?[a-z][^>]*>", re.I)  # an attribute may run over several lines
IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
LINK = re.compile(r"\[([^\]]*)\](?:\([^)]*\)|\[[^\]]*\])")
REF_DEF = re.compile(r"^ {0,3}\[[^\]]+\]:[ \t]*\S.*$", re.M)
NUMBER_MARK = re.compile(r"^[ \t>]*\d+[.)][ \t]", re.M)  # `1.` of a numbered list
WORD = re.compile(r"\S*[^\W_]\S*")  # a mark alone, such as `-` or `|---|`, holds no letter and no digit


def _split(text: str) -> tuple[str, str]:
    """A page's prose, and the lines inside its fenced code blocks."""
    prose: list[str] = []
    code: list[str] = []
    fence = ""
    for line in text.splitlines():
        m = FENCE.match(line)
        if fence:
            if m and m.group(1).startswith(fence) and not m.group(2).strip():
                fence = ""
            else:
                code.append(line)
        elif m and not (m.group(1)[0] == "`" and "`" in m.group(2)):  # that one is a code span
            fence = m.group(1)
        else:
            prose.append(line)
    return "\n".join(prose), "\n".join(code)


def words(text: str) -> int:
    """How many words of a Markdown page a reader sees, as the module's docstring counts them."""
    prose, code = _split(text)
    spans: list[str] = []

    def hold(m: re.Match) -> str:  # out of the way, so that a `<placeholder>` in it is not read as a tag
        spans.append(m.group(2))
        return f"\0{len(spans) - 1}\0"

    prose = COMMENT.sub("", CODE_SPAN.sub(hold, prose))
    prose = TAG.sub("", AUTOLINK.sub(r"\1", prose))
    prose = NUMBER_MARK.sub("", REF_DEF.sub("", LINK.sub(r"\1", IMAGE.sub("", prose))))
    prose = prose.replace("|", " ")
    prose = re.sub(r"\0(\d+)\0", lambda m: spans[int(m.group(1))], html.unescape(prose))
    return len(WORD.findall(prose)) + len(WORD.findall(code))


def check(root: Path, ceilings: Mapping[str, int]) -> tuple[list[str], int]:
    """What is wrong, a line each in the table's order, and the words of all its pages together."""
    problems, total = [], 0
    for page, ceiling in ceilings.items():
        try:
            count = words((root / page).read_text(encoding="utf-8"))
        except FileNotFoundError:
            problems.append(f"{page}: no such page; its row in tools/check_doc_words.py goes where it went")
            continue
        total += count
        if count > ceiling:
            problems.append(f"{page}: {count:,} words, over its ceiling of {ceiling:,}")
    return problems, total


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="check_doc_words",
        description="Check that no page a person reads to install and use tvgw has outgrown its ceiling.",
    )
    parser.add_argument("--root", type=Path, default=ROOT, help="the checkout to read (default: this one)")
    args = parser.parse_args(argv)
    problems, total = check(args.root, CEILINGS)
    for problem in problems:
        print(problem)
    sys.stdout.flush()  # the problems, then the count, in that order in a CI log
    if problems:
        n = len(problems)
        print(f"check_doc_words: {n} page{'' if n == 1 else 's'} to shorten or to move", file=sys.stderr)
        return 1
    print(f"check_doc_words: {len(CEILINGS)} pages with {total:,} words, each within its ceiling")
    return 0


if __name__ == "__main__":
    sys.exit(main())
