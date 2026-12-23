"""(inplace) tvgw-apply changes a table that stands in place, so an apply removes no hook, and every
table ends as a fresh load leaves it, object for object (design decision 110).

The script runs on test_apply's harness with an nft that remembers: each table is the texts that changed
it since its last `delete table`, which `list tables` names and `-s list table` prints, so a listing
changes exactly when something changed the table. What a kernel makes of the calls is worked out here by
`Kernel`, a model of nf_tables' objects that applies a transaction whole or refuses it as the kernel does
(a base chain added again with another hook or priority, a set with other properties, a chain or a set
still in use deleted). Every apply's calls are replayed on it, in order, and compared with a fresh load."""

import copy
import functools
import hashlib
import itertools
import re
import shutil
import subprocess
from dataclasses import dataclass, field

import pytest
import test_apply
from test_apply import PROC, run_apply
from test_clock_port import tvgw_says
from test_fwcheck import COUNTING, SETTINGS, WALLS, vnet

# nft with a memory. A text names its tables in its `table` lines and its commands; it replaces a table's
# text when it deletes that table, and is added to it otherwise. Three files make it fail as nft can: a
# script that matches a line of `refuse` is refused, as the kernel refuses a transaction, and leaves a
# `#refused` line after its call; with `unlisted` the tables cannot be listed, and with
# `unlistable.<family>.<table>` that table cannot. `set.<table>.<set>` is that set's terse listing.
REMEMBERING_NFT = r"""#!/bin/sh
printf '%s\n' "$*" >>"$STUB_DIR/nft.calls"
named() {
	sed -nE -e 's/^[[:space:]]*(add |delete )?table ([a-z]+) ([a-z0-9_]+)( \{)?$/\2 \3/p' \
		-e 's/^[[:space:]]*(add|flush|insert|delete) (chain|set|rule|element) ([a-z]+) ([a-z0-9_]+)( .*)?$/\3 \4/p' | sort -u
}
remember() {
	text=$(cat)
	printf '%s\n' "$text" | named | while read -r family table; do
		if printf '%s\n' "$text" | grep -qx "delete table $family $table"; then
			printf '%s\n' "$text" >"$STUB_DIR/table.$family.$table"
		else
			printf '%s\n' "$text" >>"$STUB_DIR/table.$family.$table"
		fi
	done
}
case "$*" in
"-f -")
	n=$(ls "$STUB_DIR" | grep -c '^nft-script\.')
	cat >"$STUB_DIR/nft-script.$n"
	if [ -s "$STUB_DIR/refuse" ] && grep -qf "$STUB_DIR/refuse" "$STUB_DIR/nft-script.$n"; then
		echo '#refused' >>"$STUB_DIR/nft.calls"
		exit 1
	fi
	remember <"$STUB_DIR/nft-script.$n" ;;
"list tables")
	[ ! -e "$STUB_DIR/unlisted" ] || exit 1
	for f in "$STUB_DIR"/table.*; do [ ! -e "$f" ] || echo "table ${f##*/table.}"; done | tr . ' ' ;;
"-s list table "*) [ ! -e "$STUB_DIR/unlistable.$4.$5" ] && cat "$STUB_DIR/table.$4.$5" 2>/dev/null ;;
"list chain "*)
	[ -e "$STUB_DIR/table.$3.$4" ] && awk -v c="$5" '
		($1 == "chain" && $2 == c) || ($1 == "add" && $2 == "chain" && $5 == c) { on = 1 }
		$1 == "delete" && $2 == "chain" && $5 == c { on = 0 }
		END { exit !on }' "$STUB_DIR/table.$3.$4" ;;
"delete table "*) rm "$STUB_DIR/table.$3.$4" 2>/dev/null ;;
"-t list set "*) cat "$STUB_DIR/set.$5.$6" 2>/dev/null || true ;;
"-t list table "*) # as nft lists it, as far as the script reads it: each chain and set that stands
	awk '$1 == "add" && ($2 == "chain" || $2 == "set") { on[$2 " " $5] = 1 }
		$1 == "delete" && ($2 == "chain" || $2 == "set") { delete on[$2 " " $5] }
		END { for (one in on) print "\t" one " {" }' "$STUB_DIR/table.$4.$5" 2>/dev/null | sort ;;
"-j -t list table "*) echo '{"nftables": []}' ;;
*) printf '%s\n' "$*" | tr ';' '\n' | sed 's/^ *//' | remember ;;
esac
"""
# the four tables the script loads with load_table
LOADED = (
    ("inet", "tvgw"),
    ("netdev", "tvgw_l2"),
    ("inet", "tvgw_capture"),
    ("inet", "tvgw_names"),
)
ALL_ON = {**WALLS, **COUNTING}  # every table there is: the probe's chains, every counting switch's table


# ---- what a kernel makes of the calls ------------------------------------------------------------------
class Refused(Exception):
    """A transaction the kernel refuses whole."""


@dataclass
class Table:
    """One table's objects."""

    chains: dict = field(default_factory=dict)  # name -> [the base chain's `type` line or None, [rules]]
    sets: dict = field(default_factory=dict)  # name -> [its properties, sorted, and {its elements}]

    def defines(self) -> tuple:
        """What a load defines in this table: its chains with their hooks, its sets with their contents."""
        return (
            tuple(sorted((name, spec) for name, (spec, _rules) in self.chains.items())),
            tuple(
                sorted((name, props, frozenset(elements)) for name, (props, elements) in self.sets.items())
            ),
        )


def props_and_elements(declaration: str) -> tuple[tuple, set]:
    """A set's properties, sorted, and its elements, from what its braces hold."""
    head, _, tail = declaration.partition("elements = {")
    props = tuple(sorted(p.strip() for p in re.split(r"[;\n]", head) if p.strip()))
    return props, {e.strip() for e in tail.partition("}")[0].split(",") if e.strip()}


def statements(script: str) -> list[tuple]:
    """A script's statements in the order nft sends them. A table's block is sent as nft expands it: the
    table, its chains, its sets with their elements, then the rules, so a rule may jump to a chain the
    block declares after it."""
    out: list[tuple] = []
    block: dict | None = None  # the table block being read: its chains, sets and rules
    chain = None
    pending = False  # a chain opened, its `type` line not yet read
    inset: tuple | None = None
    for raw in script.splitlines():
        line = " ".join(raw.split())
        if not line or line.startswith("#"):
            continue
        if inset is not None:  # a set over several lines, read whole once it closes
            if line == "}":
                block["sets"].append((inset[0], *props_and_elements("\n".join(inset[1]))))
                inset = None
            else:
                inset[1].append(line)
        elif chain is not None:
            if pending:
                block["chains"].append((chain, line if line.startswith("type ") else None))
                pending = False
                if line.startswith("type "):
                    continue
            if line == "}":
                chain = None
            else:
                block["rules"].append((chain, line))
        elif block is not None and line == "}":
            t = block["table"]
            out += [("chain", *t, name, spec) for name, spec in block["chains"]]
            for name, props, elements in block["sets"]:
                out += [("set", *t, name, props), ("element", *t, name, elements)]
            out += [("rule", *t, name, rule, "add") for name, rule in block["rules"]]
            block = None
        elif block is not None and (m := re.fullmatch(r"chain (\w+) \{", line)):
            chain, pending = m[1], True
        elif block is not None and (m := re.fullmatch(r"set (\w+) \{(.*)", line)):
            if m[2].rstrip().endswith("}"):
                block["sets"].append((m[1], *props_and_elements(m[2].rstrip()[:-1])))
            else:
                inset = (m[1], [m[2]])
        elif m := re.fullmatch(r"table (\w+) (\w+) \{", line):
            block = {"table": (m[1], m[2]), "chains": [], "sets": [], "rules": []}
            out.append(("table", m[1], m[2]))
        else:
            out.append(command(line))
    return out


def command(line: str) -> tuple:
    """One command as a statement."""
    if m := re.fullmatch(r"(?:add )?table (\w+) (\w+)", line):
        return ("table", m[1], m[2])
    if m := re.fullmatch(r"(delete|flush) (table|chain|set) (\w+) (\w+)(?: (\w+))?", line):
        return (f"{m[1]} {m[2]}", m[3], m[4], *([m[5]] if m[5] else []))
    if m := re.fullmatch(r"add chain (\w+) (\w+) (\w+)(?: \{ (.*) \})?", line):
        return ("chain", m[1], m[2], m[3], m[4])
    if m := re.fullmatch(r"add set (\w+) (\w+) (\w+) \{ (.*) \}", line):
        return ("set", m[1], m[2], m[3], props_and_elements(m[4])[0])
    if m := re.fullmatch(r"add element (\w+) (\w+) (\w+) \{ (.*) \}", line):
        return ("element", m[1], m[2], m[3], {e.strip() for e in m[4].split(",")})
    if m := re.fullmatch(r"(add|insert) rule (\w+) (\w+) (\w+) (.*)", line):
        return ("rule", m[2], m[3], m[4], m[5], m[1])
    raise AssertionError(f"a statement this model does not know: {line!r}")


def commands(call: str) -> list[str]:
    """One call's commands: split at each `;` outside braces, where a chain's `type` line has its own."""
    parts, depth, start = [], 0, 0
    for i, c in enumerate(call):
        depth += {"{": 1, "}": -1}.get(c, 0)
        if c == ";" and depth == 0:
            parts.append(call[start:i])
            start = i + 1
    return [*parts, call[start:]]


def hook(spec: str) -> str:
    """A base chain's hook and priority, without its policy: what the kernel will not change in place."""
    return spec.partition("; policy")[0]


class Kernel:
    """nf_tables' objects as the calls leave them. `gone` lists each base chain whose hook was removed, as
    (family, table, chain, the index of the call that removed it); a chain that a transaction makes and
    deletes again never had a hook."""

    def __init__(self):
        self.tables: dict[tuple[str, str], Table] = {}
        self.gone: list[tuple[str, str, str, int]] = []

    def apply(self, stmts: list[tuple], at: int = -1) -> bool:
        tables, gone = copy.deepcopy(self.tables), []
        try:
            for s in stmts:
                self._do(tables, gone, s)
        except Refused:
            return False
        self.tables = tables
        self.gone += [(*g, at) for g in gone]
        return True

    def _hooked(self, family: str, name: str, chain: str) -> bool:
        before = self.tables.get((family, name))
        return before is not None and before.chains.get(chain, [None])[0] is not None

    def _do(self, tables: dict, gone: list, s: tuple) -> None:
        verb, family, name, *rest = s
        if verb == "table":
            tables.setdefault((family, name), Table())
            return
        if (family, name) not in tables:
            raise Refused
        t = tables[family, name]
        if verb == "delete table":
            gone += [(family, name, c) for c in t.chains if self._hooked(family, name, c)]
            del tables[family, name]
        elif verb == "chain":
            chain, spec = rest
            if chain not in t.chains:
                t.chains[chain] = [spec, []]
            elif spec is not None:
                was = t.chains[chain][0]
                if was is None or hook(was) != hook(spec):
                    raise Refused
                t.chains[chain][0] = spec  # the policy is the one thing an `add` changes
        elif verb in ("flush chain", "delete chain"):
            (chain,) = rest
            if chain not in t.chains:
                raise Refused
            if verb == "flush chain":
                t.chains[chain][1] = []
                return
            if any(
                re.search(rf"\b(jump|goto) {chain}\b", r) for _, rules in t.chains.values() for r in rules
            ):
                raise Refused
            if self._hooked(family, name, chain):
                gone.append((family, name, chain))
            del t.chains[chain]
        elif verb == "set":
            set_name, props = rest
            if set_name in t.sets and t.sets[set_name][0] != props:
                raise Refused
            t.sets.setdefault(set_name, [props, set()])
        elif verb in ("flush set", "delete set", "element"):
            set_name = rest[0]
            if set_name not in t.sets:
                raise Refused
            if verb == "flush set":
                t.sets[set_name][1] = set()
            elif verb == "element":
                t.sets[set_name][1] |= rest[1]
            elif any(f"@{set_name}" in r for _, rules in t.chains.values() for r in rules):
                raise Refused
            else:
                del t.sets[set_name]
        elif verb == "rule":
            chain, text, where = rest
            if chain not in t.chains or any(s not in t.sets for s in re.findall(r"@(\w+)", text)):
                raise Refused
            if any(c not in t.chains for c in re.findall(r"\b(?:jump|goto) (\w+)", text)):
                raise Refused
            rules = t.chains[chain][1]
            rules.insert(len(rules) if where == "add" else 0, text)


def replay(kernel: Kernel, tmp_path, start: int = 0) -> tuple[int, list[str]]:
    """The calls of nft.calls from line `start` on, applied to `kernel` in order: (where they end, the
    loads the kernel refused). A listing changes nothing; a load the stub refused is skipped."""
    calls = (tmp_path / "stub" / "nft.calls").read_text(encoding="utf-8").splitlines()
    scripts = sorted((tmp_path / "stub").glob("nft-script.*"), key=lambda p: int(p.suffix[1:]))
    loads = calls[:start].count("-f -")
    refused = []
    for i in range(start, len(calls)):
        skipped = i + 1 < len(calls) and calls[i + 1] == "#refused"
        if calls[i] == "-f -":
            text = scripts[loads].read_text(encoding="utf-8")
            loads += 1
            if not skipped and not kernel.apply(statements(text), i):
                refused.append(text)
        elif re.match(r"(add|insert|flush|delete) ", calls[i]):
            kernel.apply([command(part.strip()) for part in commands(calls[i])], i)
    return len(calls), refused


# ---- applying on a gateway that remembers ---------------------------------------------------------------
def gateway(tmp_path):
    """Where the applies run: the suite's two address lists, as the namespace tier has them."""
    for path, text in (
        (tmp_path / "state" / "doh4.txt", vnet.DOH4),
        (tmp_path / "etc" / "tvgw" / "block4.txt", vnet.BLOCK4),
    ):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


def apply(tmp_path, settings: dict, script: str | None = None):
    """One apply of `settings` as the gateway runs it, /run/tvgw and the tables kept from the last one,
    with a tvgw that names no clock rule, as test_fwcheck renders them. `script` is another version of the script."""
    script = (script or test_apply.APPLY).replace("/usr/local/bin/tvgw", f"{tmp_path}/bin/tvgw")
    proc = (*PROC, f"net/ipv4/conf/{vnet.VPN_IF}/forwarding")
    stubs = {"nft": REMEMBERING_NFT, "tvgw": tvgw_says("")}
    original, test_apply.APPLY = test_apply.APPLY, script
    try:
        out = run_apply(tmp_path, conf=vnet.render_conf(settings), proc=proc, stubs=stubs)
    finally:
        test_apply.APPLY = original
    assert out.returncode == 0, out.stderr
    return out


@dataclass
class Step:
    out: object
    calls: list[str]  # its nft calls
    first: int  # the index in nft.calls of its first call
    gone: list[tuple[str, str, str, int]]  # the hooks it removed

    @property
    def word(self) -> str:
        """How the apply says its tables went in: `in place`, or `remade: ` and each table and why."""
        (line,) = [ln for ln in self.out.stdout.splitlines() if ln.startswith("tvgw: load: ")]
        return line.removeprefix("tvgw: load: ")


class Gateway:
    """A gateway the applies run on one after another, and the kernel their calls leave."""

    def __init__(self, tmp_path):
        self.path, self.kernel, self.seen = gateway(tmp_path), Kernel(), 0

    def apply(self, settings: dict, script: str | None = None) -> Step:
        out = apply(self.path, settings, script)
        calls = (self.path / "stub" / "nft.calls").read_text(encoding="utf-8").splitlines()
        first, had = self.seen, len(self.kernel.gone)
        self.seen, refused = replay(self.kernel, self.path, first)
        assert refused == [], f"the kernel refuses a load the script sent:\n{refused[0][:600]}"
        return Step(out, calls[first:], first, self.kernel.gone[had:])

    def nft(self, *args: str) -> None:
        """A command typed by hand, through the same nft."""
        env = {"STUB_DIR": str(self.path / "stub"), "PATH": "/usr/bin:/bin"}
        assert subprocess.run([self.path / "bin" / "nft", *args], env=env, check=False).returncode == 0


@pytest.fixture(scope="session")
def fresh(tmp_path_factory):
    """The kernel after one apply of some settings on a gateway that held nothing, by its settings. One
    directory is emptied for each, so its stubs are written once."""
    where = gateway(tmp_path_factory.mktemp("fresh"))

    @functools.cache
    def of(*settings: tuple[str, str]) -> Kernel:
        for made in (where / "stub").glob("*"):
            made.unlink()
        shutil.rmtree(where / "run", ignore_errors=True)
        gw = Gateway(where)
        assert gw.apply(dict(settings)).gone == []
        return gw.kernel

    return of


def remade(word: str) -> set[tuple[str, str]]:
    """The tables a load word names as remade."""
    return {tuple(t.split()) for t in re.findall(r"(?:^remade: |; )(\w+ \w+) \(", word)}


def changes(fresh, was: dict | None, now: dict) -> set[tuple[str, str]]:
    """The tables whose objects one apply of `now` defines otherwise than one of `was`: a table made, taken
    away, or with other chains, hooks, sets or set contents."""
    before = fresh(*sorted(was.items())).tables if was is not None else {}
    after = fresh(*sorted(now.items())).tables
    return {
        t
        for t in before.keys() | after.keys()
        if (t in before) != (t in after) or (t in before and before[t].defines() != after[t].defines())
    }


def check(fresh, gw: Gateway, was: dict | None, now: dict) -> Step:
    """One apply of `now` after one of `was` (None: on a gateway that held nothing): it ends as a fresh load
    ends, object for object; it removes a hook only of a table whose objects it changes; and it remakes, and says it remakes, exactly the tables that stand and
    change. Every other table is changed in place."""
    step = gw.apply(now)
    assert gw.kernel.tables == fresh(*sorted(now.items())).tables
    changed = changes(fresh, was, now)
    assert {g[:2] for g in step.gone} <= changed
    stood = {t for t in changed if was is not None and t in fresh(*sorted(was.items())).tables}
    assert remade(step.word) == {t for t in LOADED if t in stood and t in fresh(*sorted(now.items())).tables}
    return step


# ---- the fault, and the change in place --------------------------------------------------------------------
def test_a_second_apply_removes_no_hook(tmp_path, fresh):
    """Pass 6, L4-14: every apply deleted and made again each of its tables, eight base chains in inet tvgw
    alone, and the kernel drops whatever waits in a netfilter queue, any program's, when a hook goes."""
    gw = Gateway(tmp_path)
    first, again = gw.apply(ALL_ON), gw.apply(ALL_ON)
    assert again.gone == []
    assert not [c for c in again.calls if c.startswith(("delete table", "delete chain"))]
    assert gw.kernel.tables == fresh(*sorted(ALL_ON.items())).tables
    # nothing stood at first: the tables were made, and nothing was removed; then nothing changed (decision 136)
    assert (first.word, again.word) == ("in place", "unchanged")
    loads = sorted((tmp_path / "stub").glob("nft-script.*"), key=lambda p: int(p.suffix[1:]))
    texts = [p.read_text(encoding="utf-8") for p in loads[-again.calls.count("-f -") :]]
    for family, table in LOADED:
        (text,) = [t for t in texts if f"table {family} {table} {{" in t]
        assert text.startswith(f"flush chain {family} {table} ") and "delete table" not in text
        # it touches no set: each holds what the last load put in it, which is what this one would
        assert not re.search(r"^\s*(set \w+ \{|add (set|element) )", text, re.M)
    spool = (tmp_path / "state" / "changes.spool").read_text(encoding="utf-8").splitlines()
    assert [line.split("\t")[4] for line in spool] == ["load: in place", "load: unchanged"]


def test_the_first_apply_after_an_install_remakes_its_tables_once(tmp_path, fresh):
    """The deploy: the tables stand, made by an older version that left no record of them."""
    gw = Gateway(tmp_path)
    gw.apply(ALL_ON)
    for record in (tmp_path / "run" / "tvgw").glob("loaded.*"):
        record.unlink()
    step = gw.apply(ALL_ON)
    assert gw.kernel.tables == fresh(*sorted(ALL_ON.items())).tables
    why = "no record of its last load"
    assert step.word == "remade: " + "; ".join(f"{f} {t} ({why})" for f, t in LOADED)
    assert (
        (tmp_path / "state" / "changes.spool").read_text(encoding="utf-8").endswith(f"\tload: {step.word}\n")
    )
    assert check(fresh, gw, ALL_ON, ALL_ON).gone == []  # and from then on, in place


def test_a_table_changed_after_its_load_is_remade_and_what_was_added_to_it_is_gone(tmp_path, fresh):
    direct = SETTINGS["the matrix's direct"]
    gw = Gateway(tmp_path)
    gw.apply(direct)
    gw.nft("add", "chain", "inet", "tvgw", "foreign", "{ type filter hook forward priority 0; policy drop; }")
    step = gw.apply(direct)
    assert step.word == "remade: inet tvgw (it was changed after its last load)"
    assert gw.kernel.tables == fresh(*sorted(direct.items())).tables


@pytest.mark.parametrize(
    ("knob", "content", "why", "tables"),
    [
        ("refuse", "^flush chain inet tvgw \n", "nft refused the change in place", [("inet", "tvgw")]),
        ("unlisted", "", "the tables could not be listed", [("inet", "tvgw"), ("netdev", "tvgw_l2")]),
        ("unlistable.netdev.tvgw_l2", "", "it could not be listed", [("netdev", "tvgw_l2")]),
    ],
    ids=["refused", "no list of the tables", "no listing of the table"],
)
def test_a_doubt_remakes_the_table_as_before(tmp_path, fresh, knob, content, why, tables):
    """What nft refuses or cannot say is no table this can vouch for: it is remade."""
    direct = SETTINGS["the matrix's direct"]
    gw = Gateway(tmp_path)
    gw.apply(direct)
    (tmp_path / "stub" / knob).write_text(content, encoding="utf-8")
    step = gw.apply(direct)
    assert step.word == "remade: " + "; ".join(f"{f} {t} ({why})" for f, t in tables)
    assert gw.kernel.tables == fresh(*sorted(direct.items())).tables


def test_an_address_list_that_changed_remakes_its_table_alone(tmp_path):
    """The set is never emptied and filled again in place: what that leaves would rest on how nft merges
    the intervals it adds with those it read before the flush."""
    direct = SETTINGS["the matrix's direct"]
    gw = Gateway(tmp_path)
    gw.apply(direct)
    (tmp_path / "state" / "doh4.txt").write_text(vnet.DOH4 + "192.0.2.53\n", encoding="utf-8")
    step = gw.apply(direct)
    assert step.word == "remade: inet tvgw (this load defines other chains, sets or addresses)"
    assert {g[:2] for g in step.gone} == {("inet", "tvgw")}
    assert "192.0.2.53" in gw.kernel.tables["inet", "tvgw"].sets["doh4"][1]


@pytest.mark.parametrize(
    ("was", "now"),
    [
        ("priority mangle + 10;", "priority mangle + 11;"),
        # (cast) the set's own line: the door's counting rules name the same ranges inline
        (
            "elements = { 10.0.0.0/8, 100.64.0.0/10, ",
            "elements = { 10.0.0.0/8, 198.18.0.0/15, 100.64.0.0/10, ",
        ),
    ],
    ids=["a chain moved", "the home network's set widened"],
)
def test_a_version_that_changes_a_chain_or_a_set_remakes_its_table_and_says_why(tmp_path, was, now):
    """The kernel will not move a hook in place (and adds a netdev chain's new device beside the old on
    some versions), and the change in place keeps a set as it stands: so a version whose chains or sets
    differ makes the table again, and ends as a fresh load of that version ends, resting on no refusal."""
    assert test_apply.APPLY.count(was) == 1
    changed = test_apply.APPLY.replace(was, now)
    direct = SETTINGS["the matrix's direct"]
    gw, fresh_load = Gateway(tmp_path / "gateway"), Gateway(tmp_path / "fresh")
    gw.apply(direct)
    step = gw.apply(direct, changed)
    assert step.word == "remade: inet tvgw (this load defines other chains, sets or addresses)"
    fresh_load.apply(direct, changed)
    assert gw.kernel.tables == fresh_load.kernel.tables


def test_the_probe_switched_off_takes_its_chains_and_its_rules_with_it(tmp_path, fresh):
    probe = SETTINGS["the matrix's probe"]
    gw = Gateway(tmp_path)
    gw.apply(probe)
    step = check(fresh, gw, probe, {**probe, "TV_PROBE": "off"})
    assert step.word == "remade: inet tvgw (this load defines other chains, sets or addresses)"
    assert not [c for c in gw.kernel.tables["inet", "tvgw"].chains if c.startswith("probe_")]


@pytest.mark.parametrize(
    ("line", "stands"),
    [("MINT=shadow", True), ("MINT=shadow", False), ("MINT=off", True), ("", True)],
    ids=["shadow, the table there", "shadow, the table gone", "off", "no line"],
)
def test_the_mint_table_an_older_apply_loaded_goes_once(tmp_path, line, stands):
    """(decision 123) The made-up-address shadow is gone. A gateway whose last apply, of an older version,
    was asked for it loses its table at the next apply; any other gateway's apply runs exactly the commands it ran before."""
    gw = Gateway(tmp_path)
    gw.apply(COUNTING)
    unchanged = gw.apply(COUNTING).calls
    if stands:
        gw.nft("add", "table", "inet", "tvgw_mint")
    record = tmp_path / "run" / "tvgw" / "settings.applied"
    record.write_text(record.read_text(encoding="utf-8") + line + "\n", encoding="utf-8")
    step = gw.apply(COUNTING)
    calls = step.calls[1 if stands else 0 :]  # the apply's own, after the one typed by hand
    asked, goes = line == "MINT=shadow", line == "MINT=shadow" and stands
    assert (calls == unchanged) is not asked  # asked: it looks for the table first
    assert [c for c in calls if "tvgw_mint" in c] == ["delete table inet tvgw_mint"] * goes
    assert (("inet", "tvgw_mint") in gw.kernel.tables) is (stands and not goes)
    # (ledger) a table taken away is a change, and so is a settings.applied other than this apply writes
    assert step.word == ("unchanged" if line == "" else "in place")


@pytest.mark.parametrize("stands", [True, False], ids=["the table there", "no table"])
@pytest.mark.parametrize("table", ["tvgw_attn", "tvgw_ntp"], ids=["the attention count", "the NTP count"])
def test_a_retired_counts_table_an_older_version_loaded_goes_once(tmp_path, table, stands):
    """(decisions 144 and 146) The attention count and the clock servers' count are gone. A gateway where
    0.8.0 or an older version loaded the table loses it at the next apply; on any other the apply deletes nothing and runs exactly the
    commands it ran before."""
    gw = Gateway(tmp_path)
    gw.apply(COUNTING)
    unchanged = gw.apply(COUNTING).calls
    if stands:
        gw.nft("add", "table", "inet", table)
    step = gw.apply(COUNTING)
    calls = step.calls[1 if stands else 0 :]  # the apply's own, after the one typed by hand
    assert [c for c in calls if table in c] == [f"delete table inet {table}"] * stands
    if not stands:
        assert calls == unchanged
    assert ("inet", table) not in gw.kernel.tables


# what 0.8.0's apply left in the gate's table with DNSGATE_FILL=inpath, one statement a line
HOLD = """\
add set inet tvgw_gate resolved4_inpath { type ipv4_addr; flags timeout; size 65536; }
add set inet tvgw_gate seen4_inpath { type ipv4_addr; flags dynamic, timeout; timeout 2m; size 65536; }
add set inet tvgw_gate inpath_live { type inet_service; }
add chain inet tvgw_gate answers { type filter hook output priority filter + 5; policy accept; }
add chain inet tvgw_gate forward_inpath { type filter hook forward priority filter - 4; policy accept; }
add rule inet tvgw_gate answers oifname "eth0" udp sport @inpath_live counter queue flags bypass to 53053
add rule inet tvgw_gate forward_inpath iifname "eth0" ip daddr != @resolved4_inpath counter
"""


@pytest.mark.parametrize(
    "left", [HOLD, HOLD[: HOLD.index("add chain")], ""], ids=["whole", "its sets", "none"]
)
def test_the_retired_hold_of_dns_answers_leaves_the_gates_table_once_and_the_gate_stays(
    tmp_path, fresh, left
):
    """(decision 148) The hold's chains and sets stood in the gate's own table, which an apply adds to and never
    remakes: without this they would have stayed until the gateway's next boot, the queue rule with them. The
    next apply takes away whichever stand, in one transaction, and names nothing of the gate's own; the apply
    after it, and any apply on a gateway that never had them, deletes nothing."""
    gw = Gateway(tmp_path)
    gw.apply(COUNTING)
    if left:
        gw.nft(*["add", "element", "inet", "tvgw_gate", "resolved4", "{ 203.0.113.9 }"])
        for line in left.splitlines():
            gw.nft(*line.split(" ", 5))
    step = gw.apply(COUNTING)
    assert step.word == ("in place" if left else "unchanged")
    gate = gw.kernel.tables["inet", "tvgw_gate"]
    if left:
        assert "203.0.113.9" in gate.sets["resolved4"][1]  # what the feeder put in the gate's own set stays
        gate.sets["resolved4"][1].clear()
    assert gw.kernel.tables == fresh(*sorted(COUNTING.items())).tables
    assert gw.apply(COUNTING).word == "unchanged"
    texts = [p.read_text(encoding="utf-8") for p in (tmp_path / "stub").glob("nft-script.*")]
    deleted = [
        s[3] for t in texts for s in statements(t) if s[0].startswith("delete ") and s[2] == "tvgw_gate"
    ]
    names = ("answers", "forward_inpath", "inpath_live", "resolved4_inpath", "seen4_inpath")
    assert sorted(deleted) == [n for n in names if n in left]  # each once, in three applies


# ---- (ledger) an apply says when it changed nothing (design decision 136) -------------------------------
def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def records(tmp_path) -> dict[tuple[str, str], list[str]]:
    """Each table's record of its last load, by table."""
    run = tmp_path / "run" / "tvgw"
    return {t: (run / "loaded.{}-{}".format(*t)).read_text(encoding="utf-8").splitlines() for t in LOADED}


def test_a_load_records_its_whole_text_third_and_keeps_the_listing_second_for_the_dispatcher(tmp_path):
    """The dispatcher skips an apply when the record's second line is the hash of the table's listing
    now: the third line goes after it, and moves neither of the first two."""
    gw = Gateway(tmp_path)
    gw.apply(ALL_ON)
    loads = {p.read_text(encoding="utf-8") for p in (tmp_path / "stub").glob("nft-script.*")}
    for (family, table), lines in records(tmp_path).items():
        listing = (tmp_path / "stub" / f"table.{family}.{table}").read_text(encoding="utf-8")
        (text,) = [t for t in loads if f"delete table {family} {table}\n" in t]  # the first apply makes it
        assert lines[1:] == [sha256(listing), sha256(text)]
        assert len(lines) == 3 and len(lines[0]) == 64


# what happens between two applies of the same settings: each returns the script the second one runs
def rule_changed(tmp_path) -> str:
    return test_apply.APPLY.replace("other Pi services", "other gateway services")


def record_text_other(tmp_path) -> None:
    for path in (tmp_path / "run" / "tvgw").glob("loaded.*"):
        lines = path.read_text(encoding="utf-8").splitlines()
        path.write_text("\n".join([*lines[:2], sha256("another load")]) + "\n", encoding="utf-8")


def record_of_two_lines(tmp_path) -> None:
    for path in (tmp_path / "run" / "tvgw").glob("loaded.*"):
        path.write_text(
            "".join(path.read_text(encoding="utf-8").splitlines(keepends=True)[:2]), encoding="utf-8"
        )


def inputs_other(tmp_path) -> None:
    path = tmp_path / "run" / "tvgw" / "inputs.applied"
    path.write_text(path.read_text(encoding="utf-8").replace("TV_PIN=", "TV_PIN=x"), encoding="utf-8")


def inputs_gone(tmp_path) -> None:
    (tmp_path / "run" / "tvgw" / "inputs.applied").unlink()


def table_gone(tmp_path) -> None:
    Gateway(tmp_path).nft("delete", "table", "inet", "tvgw_names")  # by hand


@pytest.mark.parametrize(
    "change",
    [rule_changed, record_text_other, record_of_two_lines, inputs_other, inputs_gone, table_gone],
    ids=[
        "a rule changed",
        "the record's text is another load's",
        "an older version's record of two lines",
        "the apply was made of other inputs",
        "no record of the last apply's inputs",
        "a table made again where it had gone",
    ],
)
def test_an_apply_in_place_that_may_have_changed_something_does_not_say_unchanged(tmp_path, change):
    """Before decision 136 every apply that remade nothing said `in place`, an apply of the same rules
    as one that changed them, so no count could tell the two apart. Now only an apply whose every table
    went in place with its last load's text, made of the last apply's inputs, says `unchanged`."""
    assert test_apply.APPLY.count("other Pi services") == 1
    gw = Gateway(tmp_path)
    gw.apply(ALL_ON)
    script = change(tmp_path)
    step = gw.apply(ALL_ON, script)
    assert step.word == "in place"
    assert all(len(lines) == 3 for lines in records(tmp_path).values())  # each record rewritten with three
    assert gw.apply(ALL_ON, script).word == "unchanged"  # and the next apply of the same is unchanged


# each a setting an apply records in settings.applied: those that feed only the gate's and the NTP count's
# tables, which load with `add` and leave no record of their own, LIVE_READING, which feeds none, and (cast)
# the door's
DIRECT = {**ALL_ON, "UPLINK": "direct"}  # the cast door opens only on the direct uplink


RECORDED = [
    (ALL_ON, "NAME_BINDING", "off"),
    (ALL_ON, "CLOCK_PORT", "any"),
    (ALL_ON, "LIVE_READING", "on"),
    (ALL_ON, "DNSGATE", "off"),
    (DIRECT, "CAST", "airplay"),
]


@pytest.mark.parametrize(("settings", "key", "value"), RECORDED, ids=[f"{k}={v}" for _, k, v in RECORDED])
def test_an_apply_after_a_recorded_setting_changed_never_says_unchanged(tmp_path, settings, key, value):
    """The ledger's read of commit 90ba0438: `unchanged` rested on the four recorded tables and the
    inputs, and an apply after only the clock port's key or another recorded setting changed said `unchanged`,
    which the review then counted as an apply that changed nothing. Now the settings the apply records
    are part of what must be as they were."""
    gw = Gateway(tmp_path)
    gw.apply(settings)
    assert gw.apply(settings).word == "unchanged"  # nothing changed: as before
    changed = {**settings, key: value}
    assert gw.apply(changed).word != "unchanged"
    assert gw.apply(changed).word == "unchanged"  # and the next apply of the same is unchanged


# ---- every variant, and every pair of them --------------------------------------------------------------
def circuit(nodes: list[str]) -> list[str]:
    """A walk that takes every pair of nodes, either way and each to itself, exactly once (Hierholzer's)."""
    left = {n: list(nodes) for n in nodes}
    stack, walk = [nodes[0]], []
    while stack:
        if left[stack[-1]]:
            stack.append(left[stack[-1]].pop())
        else:
            walk.append(stack.pop())
    return walk[::-1]


WALK = circuit(sorted(SETTINGS))
LEG = len(SETTINGS)  # pairs a test takes; the walk is cut into legs that run apart


def test_the_walk_takes_every_pair_once():
    pairs = list(itertools.pairwise(WALK))
    assert len(pairs) == len(set(pairs)) == len(SETTINGS) ** 2


@pytest.mark.parametrize("leg", range(0, len(WALK) - 1, LEG))
def test_after_any_variant_any_other_ends_as_its_fresh_load(tmp_path, fresh, leg):
    """Old loaded, new applied in place, for every pair of test_fwcheck's variants, each to itself too."""
    gw = Gateway(tmp_path)
    check(fresh, gw, None, SETTINGS[WALK[leg]])
    for was, now in itertools.pairwise(WALK[leg : leg + LEG + 1]):
        check(fresh, gw, SETTINGS[was], SETTINGS[now])


@pytest.mark.parametrize("name", SETTINGS)
def test_the_tables_changed_in_place_hold_only_sets_the_apply_fills(fresh, name):
    """The change in place keeps a set's contents and writes every chain's rules again: right only for
    sets the apply fills, with no timeout and not dynamic, which no daemon adds to."""
    tables = fresh(*sorted(SETTINGS[name].items())).tables
    for key in set(LOADED) & tables.keys():
        for set_name, (props, _) in tables[key].sets.items():
            # (cast) but the cast door's set, which a rule of its own table fills (design decision 126):
            # the change in place keeps the devices casting now, and a remade table would only lose them
            # until their next packet
            if (key, set_name) == (("inet", "tvgw"), "cast_peers"):
                assert "dynamic" in " ".join(props), props
                continue
            flags = " ".join(p for p in props if p.startswith(("flags", "timeout")))
            assert "timeout" not in flags and "dynamic" not in flags, (key, set_name)
