#!/usr/bin/env python3
"""Write the firewall script from its per-feature files, or check that it is what they give.

The firewall script is one bash script with ten features woven through it. Its text lives in
`deploy/nftables/apply/`: `skeleton.sh`, the flow every apply takes, and one `<feature>.sh` per feature
holding that feature's blocks. The script itself stays in the repository at its path, as the assembled
file, so everything that installs, packages or lints it reads the same path as before.

    skeleton.sh      the script's own text, with one line `#@include <feature> <slot>` where a
                     feature's block goes
    <feature>.sh     lines before the first `#@section` are a header and are not copied; then one
                     `#@section <slot>` line per block, followed by that block's lines (from its
                     `# ---- (<feature>) begin` line to its `# ---- (<feature>) end ----` line, or the
                     outermost pair where blocks nest)

    python3 tools/assemble_apply.py [--check] [--root DIR]
        Writes deploy/nftables/tvgw-apply: the skeleton with each include line replaced by its section's
        lines, and two comment lines after the shebang saying where the text lives. With --check it
        writes nothing: it prints a short diff and exits 1 when the file is not what the assembly gives.
        Exit 2, with nothing written, when the files do not fit together: an include with no section, a
        section included twice or never, a `#@` line it does not know, a begin without its end.

Standard library only; it runs under `python3 -I`.
"""

from __future__ import annotations

import argparse
import difflib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APPLY_DIR = "deploy/nftables/apply"
SCRIPT = "deploy/nftables/tvgw-apply"
SKELETON = "skeleton.sh"

# the two lines the assembled file carries after its shebang
HEADER = (
    "# Assembled from deploy/nftables/apply/ by tools/assemble_apply.py: edit the files there, then run it.",
    "#",
)

INCLUDE = re.compile(r"#@include (\S+) (\S+)")
SECTION = re.compile(r"#@section (\S+)")
# the script's own block markers: a block is one begin line to its end line, indented when it is nested
BEGIN = re.compile(r"\s*# ---- \(([^)]+)\) begin")
END = re.compile(r"\s*# ---- \(([^)]+)\) end ----")


class AssembleError(Exception):
    """The files do not fit together; the message names the file and line."""


def check_blocks(name: str, lines: list[str], first_line: int = 1) -> None:
    """Every begin has its end, in order, in `lines`."""
    open_blocks: list[tuple[str, int]] = []
    for number, line in enumerate(lines, first_line):
        if m := BEGIN.match(line):
            open_blocks.append((m[1], number))
        elif m := END.match(line):
            if not open_blocks:
                raise AssembleError(f"{name}:{number}: the end of ({m[1]}) has no begin before it")
            if open_blocks[-1][0] != m[1]:
                feature, began = open_blocks[-1]
                raise AssembleError(
                    f"{name}:{began}: the begin of ({feature}) has no end before the end of ({m[1]})"
                )
            open_blocks.pop()
    if open_blocks:
        feature, number = open_blocks[-1]
        raise AssembleError(f"{name}:{number}: the begin of ({feature}) has no end")


def parse_feature(name: str, text: str) -> dict[str, list[str]]:
    """The sections of one feature file, by slot; the blank lines after a block are the file's spacing."""
    sections: dict[str, list[str]] = {}
    slot: str | None = None
    for number, line in enumerate(text.splitlines(), 1):
        if line.startswith("#@"):
            if not (m := SECTION.fullmatch(line)):
                raise AssembleError(f"{name}:{number}: {line!r} is not a `#@section <slot>` line")
            slot = m[1]
            if slot in sections:
                raise AssembleError(f"{name}:{number}: the section {slot} is there twice")
            sections[slot] = []
        elif slot is not None:
            sections[slot].append(line)
    for slot, lines in sections.items():
        while lines and not lines[-1].strip():
            lines.pop()
        check_blocks(f"{name} section {slot}", lines)
    return sections


def assemble(skeleton: str, features: dict[str, str]) -> str:
    """The script's text: the skeleton with every include replaced by its section."""
    parsed = {feature: parse_feature(f"{feature}.sh", text) for feature, text in features.items()}
    used: set[tuple[str, str]] = set()
    out: list[str] = []
    lines = skeleton.splitlines()
    check_blocks(SKELETON, lines)
    for number, line in enumerate(lines, 1):
        if not line.startswith("#@"):
            out.append(line)
        elif not (m := INCLUDE.fullmatch(line)):
            raise AssembleError(f"{SKELETON}:{number}: {line!r} is not a `#@include <feature> <slot>` line")
        else:
            feature, slot = m[1], m[2]
            if slot not in parsed.get(feature, {}):
                raise AssembleError(f"{SKELETON}:{number}: {feature}.sh has no section {slot}")
            if (feature, slot) in used:
                raise AssembleError(f"{SKELETON}:{number}: {feature} {slot} is included twice")
            used.add((feature, slot))
            out.extend(parsed[feature][slot])
    unused = [f"{f}.sh section {s}" for f, sections in parsed.items() for s in sections if (f, s) not in used]
    if unused:
        raise AssembleError(f"{', '.join(unused)}: never included by {SKELETON}")
    if not out or not out[0].startswith("#!"):
        raise AssembleError(f"{SKELETON}:1: the skeleton starts with the script's shebang line")
    return "\n".join([out[0], *HEADER, *out[1:]]) + "\n"


def build(root: Path) -> str:
    """The assembly of the files under `root`."""
    folder = root / APPLY_DIR
    features = {p.stem: p.read_text() for p in sorted(folder.glob("*.sh")) if p.name != SKELETON}
    return assemble((folder / SKELETON).read_text(), features)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="write nothing; exit 1 when the script differs")
    parser.add_argument("--root", type=Path, default=ROOT, help="the checkout (default: this one)")
    args = parser.parse_args(argv)
    target = args.root / SCRIPT
    try:
        want = build(args.root)
    except AssembleError as err:
        print(f"assemble_apply: {err}; nothing was written", file=sys.stderr)
        return 2
    have = target.read_text() if target.exists() else ""
    if have == want:
        print(f"assemble_apply: {SCRIPT} is what {APPLY_DIR}/ gives")
        return 0
    if args.check:
        diff = difflib.unified_diff(
            have.splitlines(), want.splitlines(), SCRIPT, "assembled", n=1, lineterm=""
        )
        print("\n".join(list(diff)[:40]))
        print(f"assemble_apply: {SCRIPT} differs from {APPLY_DIR}/; run `make apply`, then commit both")
        return 1
    target.write_text(want)
    print(f"assemble_apply: wrote {SCRIPT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
