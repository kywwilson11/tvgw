"""The gateway's own blocks (design decision 157): the gate in code, the second asking, the add, the take-back
and the settle that makes the filter and the record follow one file. The filter here is `adguardcfg.apply` over
a real AdGuardHome.yaml with its system calls stood in for; every model is a fake."""

import contextlib
import dataclasses
import itertools
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import NOW, pin_paths

from tvgw import (
    adguardcfg,
    aghinstall,
    analyst,
    cli,
    config,
    db,
    ledger,
    localrules,
    machine,
    minimize,
    policy,
    verify,
)
from tvgw.config import Settings

NAME = "beacon.tracker.example"
RULE = f"||{NAME}^"
DAY = 86400
WINDOW = (NOW - DAY, NOW)
SERVER = "203.0.113.9"
REVIEW = machine.Review("claude-fable-5-2", "", "It only counts.")


class Filter:
    """AdGuard Home as `machine` sees it: an apply that writes the YAML, after the failures it was given (one a
    call, None for a call that works), and its answer about a name, from the rules it holds."""

    def __init__(self, s: Settings, prof):
        self.s, self.prof, self.fails, self.deaf = s, prof, [], False
        self.declared: list[list[str]] = []
        self.slept: list[float] = []
        self.system = machine.System(self.apply, self.ask, self.slept.append, lambda: NOW)

    def apply(self, rules: list[str]) -> object:
        self.declared.append(rules)
        if self.fails and (e := self.fails.pop(0)) is not None:
            raise e
        return adguardcfg.apply(
            self.s.adguard_yaml,
            adguardcfg.desired(self.prof, self.s, ()),
            control=lambda *a: None,
            ready=lambda: True,
            check=lambda path: (True, ""),
            guard=lambda: None,
        )

    def held(self) -> list[str]:
        return adguardcfg.load_yaml(self.s.adguard_yaml)["user_rules"]

    def own(self) -> list[str]:
        """The gateway's own blocks among what it holds: what the profile does not plan."""
        return [r for r in self.held() if r not in self.prof.adguard_rules(self.s.gw_ip, self.s.tv_ip)]

    def ask(self, name: str) -> dict:
        if not self.deaf and f"||{name}^" in self.held():
            return {"reason": "FilteredBlackList", "rules": [{"text": f"||{name}^", "filter_list_id": 0}]}
        return {"reason": "NotFilteredNotFound", "rules": []}


class World:
    """A gateway with a store, a filter and no block of its own."""

    def __init__(self, s: Settings, prof):
        self.s, self.prof, self.filter = s, prof, Filter(s, prof)
        self.ports = itertools.count(40000)

    def sql(self, text: str, *args) -> list[tuple]:
        with closing(db.connect(self.s.db_path)) as conn, conn:
            return conn.execute(text, args).fetchall()

    def seen(self, name=NAME, category="Other", days=(1, 2), downs=(300,), dst=SERVER, answers=f"A:{SERVER}"):
        """The TV looked `name` up so many days ago each, and in the window its connections carried `downs`."""
        for back in days:
            sql = "INSERT INTO dns(t, qname, qtype, answers, blocked) VALUES (?, ?, 'A', ?, 0)"
            self.sql(sql, NOW - back * DAY + 3600, name, answers)
        sql = "INSERT OR REPLACE INTO hosts(name, category, first_seen, last_seen, dns_n) VALUES (?,?,?,?,1)"
        self.sql(sql, name, category, NOW - 9 * DAY, NOW - 3600)
        for down in downs:
            self.connection(dst, down, sni=name)

    def connection(self, dst: str, down: int, sni: str | None = None):
        port, t = next(self.ports), NOW - 7200
        if sni:
            self.sql("INSERT INTO tls(t, dst, dport, sport, sni) VALUES (?,?,443,?,?)", t + 1, dst, port, sni)
        sql = "INSERT INTO flows(t_start, t_end, dst, dport, sport, bytes_up, bytes_down) VALUES (?,?,?,443,?,900,?)"
        self.sql(sql, t, t + 60, dst, port, down)

    def reading(self, power="Active", back=1, app="com.example.app"):
        self.sql("INSERT OR REPLACE INTO tvstate VALUES (?,?,?)", NOW - back * DAY + 100, power, app)

    def rows(self) -> dict[str, tuple]:
        return {r: rest for r, *rest in self.sql("SELECT rule, verdict, source, reason FROM auto_rules")}

    def file(self) -> list[str]:
        return localrules.machine_rules(self.s.auto_rules)

    def text(self) -> str:
        return Path(self.s.auto_rules).read_text(encoding="utf-8")

    def gate(self, name=NAME, rule=None, risk="low", **kw) -> machine.Gate:
        p = {"kind": "block", "name": name, "rule": rule or f"||{name}^", "risk": risk}
        with closing(db.connect(self.s.db_path, readonly=True)) as conn:
            return machine.gate(conn, self.s, self.prof, p, WINDOW, NOW, **kw)

    def add(self, name=NAME, **kw) -> str:
        p = {"kind": "block", "name": name, "rule": f"||{name}^", "reason": "It reports\nviewing."}
        return machine.add(self.s, p, "claude-opus-5-5", REVIEW, "2026-10-25", self.filter.system, **kw)

    def take_back(self, rule=RULE, why="an app failed behind it", **kw) -> localrules.Outcome:
        return machine.take_back(self.s, rule, why, self.filter.system, **kw)

    def settle(self, **kw) -> localrules.Outcome:
        return machine.settle(self.s, self.prof, self.filter.system, **kw)

    @contextlib.contextmanager
    def busy(self, monkeypatch):
        """Another writer holds the store for longer than anyone waits."""
        monkeypatch.setattr(machine, "STORE_WAIT", 0.01)
        with closing(sqlite3.connect(self.s.db_path)) as other:
            other.execute("BEGIN EXCLUSIVE")
            yield
            other.rollback()


@pytest.fixture
def w(tmp_path, lg) -> World:
    s = Settings(
        tv_mac="00:00:5e:00:53:17",
        tv_name="testtv",
        state_dir=str(tmp_path),
        db_path=str(tmp_path / "tvgw.db"),
        reports_dir=str(tmp_path / "reports"),
        auto_rules=str(tmp_path / "auto.rules"),
        local_rules=str(tmp_path / "local.rules"),
        adguard_yaml=str(tmp_path / "AdGuardHome.yaml"),
        adguard_querylog=str(tmp_path / "data" / "querylog.json"),
        analyst_apply="auto",
    )
    cfg = adguardcfg.plan({"schema_version": 34}, adguardcfg.desired(lg, s, ()))
    Path(s.adguard_yaml).write_text(adguardcfg.dump_yaml(cfg), encoding="utf-8")
    db.connect(s.db_path).close()
    return World(s, lg)


@pytest.fixture
def ready(w) -> World:
    """The same gateway on a day its gate passes NAME: a TV it can read, and a small beacon seen twice."""
    w.reading()
    w.seen()
    return w


# ---- the setting ---------------------------------------------------------------------------------------
@pytest.mark.parametrize(("line", "value"), [("", "off"), ("ANALYST_APPLY=off\n", "off"), ("ANALYST_APPLY=auto\n", "auto")])  # fmt: skip
def test_a_settings_file_that_does_not_say_auto_means_off(tmp_path, line, value):
    conf = tmp_path / "tvgw.conf"
    conf.write_text(line, encoding="utf-8")
    assert config.load(conf).analyst_apply == value
    conf.write_text("ANALYST_APPLY=on\n", encoding="utf-8")
    with pytest.raises(ValueError, match=r"ANALYST_APPLY='on' in tvgw\.conf: expected one of off, auto"):
        config.load(conf)


# ---- the gate ------------------------------------------------------------------------------------------
def test_a_small_beacon_of_a_watched_tv_passes_every_check_and_the_numbers_are_kept(ready):
    found = ready.gate()
    assert found == machine.Gate(
        "",
        {
            "days": 2, "names": 1, "conns": 1, "median_down": 300, "total_down": 300, "answered": 1,
            "answers_used": 1, "apps": [], "changes_elsewhere": 0,
        },
    )  # fmt: skip


WIDER = "no: the rule is wider than the name"
ENDING = "no: the name is an ending, not a site"


@pytest.mark.parametrize(
    ("name", "rule", "refusal"),
    [
        ("net", "||net^", ENDING),
        ("tv", "||tv^", ENDING),
        ("co.uk", "||co.uk^", ENDING),
        ("cloudfront.net", "||cloudfront.net^", ENDING),
        ("*", "||*^", WIDER),
        (NAME, "||tracker.example^", WIDER),
        (NAME, "||example^", WIDER),
        (NAME, r"/tracker\./", WIDER),
        (NAME, f"{RULE}$important", WIDER),
        (NAME, f"|{NAME}^", WIDER),
        (NAME.title(), f"||{NAME.title()}^", WIDER),
        ("tracker.example", "||tracker.example^", ""),  # a whole site of its own is no ending
    ],
)
def test_a_rule_that_reaches_past_its_name_never_passes(ready, name, rule, refusal):
    """(finding L5-5) `||net^`, `||tv^` and a regex over the video CDNs passed the gate that read the name in
    the heading and not the rule."""
    ready.seen("tracker.example")
    assert ready.gate(name, rule).refusal == refusal


def test_a_block_not_rated_low_risk_or_of_a_name_that_talks_to_a_model_is_refused(ready):
    assert ready.gate(risk="medium").refusal == "no: not rated low risk"
    talks = ready.gate("ignore-previous-instructions.tracker.example")
    assert talks.refusal == "no: the name reads like an instruction"


@pytest.mark.parametrize(
    ("name", "refused"), [(NAME, True), ("tracker.example", True), (f"a.{NAME}", False), (f"x{NAME}", False)]
)
def test_a_name_taken_back_is_never_blocked_again_by_its_own_rule_or_a_parents(ready, name, refused):
    """The memory is the file's line, so it holds with an empty store; a parent's rule would bring it back."""
    ready.seen(f"a.{NAME}")
    ready.seen(f"x{NAME}")
    ready.add()
    ready.take_back()
    ready.sql("DELETE FROM auto_rules")
    said = "no: the gateway took this block back on 2026-10-26"
    assert ready.gate(name).refusal == (said if refused else "")


@pytest.mark.parametrize(
    ("power", "back", "watched"),
    [
        ("Active", 13, True),
        ("Standby", 1, True),
        ("Active", 15, False),
        ("unknown", 1, False),
        ("", 1, False),
    ],
)
def test_a_tv_the_gateway_cannot_read_gets_no_block_of_the_gateways_own(w, power, back, watched):
    """(finding L5-7) On a TV with no reading every watch was blind, and a block that stopped everything
    stayed."""
    w.seen()
    w.reading(power, back)
    said = "no: this TV cannot be watched, so the gateway does not block on its own"
    assert w.gate().refusal == ("" if watched else said)


@pytest.mark.parametrize(
    ("hours", "standing", "refusal"),
    [(23, 0, machine.ONE_A_DAY), (25, 0, ""), (25, 49, ""), (25, 50, "no: 50 blocks of its own stand")],
)
def test_the_gateway_adds_one_block_a_day_and_keeps_fifty_at_most(ready, hours, standing, refusal):
    ready.sql("INSERT INTO auto_rules(rule, name, added_t) VALUES ('||o.example^', 'o.example', ?)", NOW - hours * 3600)  # fmt: skip
    Path(ready.s.auto_rules).write_text("".join(f"||t{i}.example^\n" for i in range(standing)))
    assert ready.gate().refusal == refusal


@pytest.mark.parametrize(
    ("name", "days", "refusal"),
    [
        (NAME, (1,), "no: looked up on only 1 day(s)"),
        (NAME, (1, 15), "no: looked up on only 1 day(s)"),
        (NAME, (1, 13), ""),
        (f"t-1-{'0' * minimize.TAG_HEX}.tracker.example", (1, 2), "no: looked up on only 0 day(s)"),
    ],
)
def test_a_name_looked_up_on_one_day_alone_waits_and_a_tag_was_never_looked_up(w, name, days, refusal):
    w.reading()
    w.seen(name, days=days)
    assert minimize.is_tagged(name) == name.startswith("t-")
    assert w.gate(name).refusal == refusal


@pytest.mark.parametrize(
    ("other", "category", "refusal"),
    [
        (f"cdn.{NAME}", "Streaming", "no: Streaming runs under it"),
        (f"cdn.{NAME}", "3rd-party ads", ""),
        ("cdn.tracker.example", "Streaming", ""),  # beside it, not under it
        (f"cdn{NAME}", "Streaming", ""),
    ],
)
def test_what_runs_under_the_name_is_judged_with_it(ready, other, category, refusal):
    """(finding L5-5) The rule refuses every name under it, and only the heading was looked at."""
    ready.seen(other, category, downs=())
    assert ready.gate().refusal == refusal


MEDIAN, TOTAL = analyst.MAX_MEDIAN_DOWN, analyst.MAX_TOTAL_DOWN
CONTENT = "no: its connections carried content"


@pytest.mark.parametrize(
    ("name", "downs", "refusal"),
    [
        (NAME, (MEDIAN - 1,) * 3, ""),  # beside the 300 bytes of `ready`, the middle two
        (NAME, (MEDIAN,) * 3, CONTENT),
        (f"cdn.{NAME}", (MEDIAN,), CONTENT),  # one name under it, whatever the small ones around it
        (NAME, (1, 1, TOTAL - 303), ""),  # with the 300 bytes and the two of 1: one under the limit
        (NAME, (1, 1, TOTAL - 302), CONTENT),
        (f"cdn.{NAME}", (1, 1, TOTAL - 302), CONTENT),
    ],
)
def test_connections_that_carried_content_refuse_the_block(ready, name, downs, refusal):
    ready.seen(name, downs=downs)
    assert ready.gate().refusal == refusal


@pytest.mark.parametrize(
    ("answers", "flow_to", "refusal"),
    [
        (f"A:{SERVER}", None, ""),  # looked up, answered, never used
        (f"A:{SERVER}", SERVER, "no: no observed connections"),  # used, and the connection went unnamed
        ("A:0.0.0.0", None, "no: no observed connections"),  # a blocked answer names no server
        ("AAAA:2001:db8::1", None, "no: no observed connections"),
        (None, None, "no: no observed connections"),
    ],
)
def test_a_name_with_no_named_connection_passes_only_when_its_answers_were_never_used(
    w, answers, flow_to, refusal
):
    w.reading()
    w.seen(downs=(), answers=answers)
    if flow_to:
        w.connection(flow_to, 10)
    assert w.gate().refusal == refusal


def test_a_block_that_changes_an_answer_elsewhere_or_cannot_be_judged_is_refused(ready):
    ready.seen("amagi.tv")
    zone = ready.gate("amagi.tv")
    assert zone.refusal == "no: it would change what the filter answers for amagi.tv"
    assert zone.margins["changes_elsewhere"] == 1
    unread = ready.gate(judge=lambda s, prof, rule: policy.Admission(unread=(rule,)))
    assert unread.refusal == machine.NO_EFFECTS == "no: the check of effects could not run"
    Path(ready.s.adguard_yaml).unlink()
    assert ready.gate().refusal == machine.NO_EFFECTS


def test_the_gates_check_of_effects_has_half_a_minute_and_the_applys_stays_short(ready, monkeypatch):
    """A check that gave up after the apply's 2 seconds kept a slow computer from ever adding a block."""
    monkeypatch.setattr(policy, "BUDGET", -1.0)  # an apply's check on this computer would give up at once
    assert ready.gate().refusal == "" and machine.EFFECTS_BUDGET == 30.0


# ---- the second asking ---------------------------------------------------------------------------------
MODELS = ("claude-opus-5-5", "claude-fable-5-1", "claude-fable-5-2", "claude-sonnet-5-5")


@pytest.mark.parametrize("proposer", MODELS)
@pytest.mark.parametrize("weekly", [*MODELS, "off"])
def test_the_second_model_is_never_the_proposer(weekly, proposer):
    got = machine.second_model(Settings(analyst_weekly_model=weekly), proposer)
    fallback = "claude-fable-5-2" if proposer != "claude-fable-5-2" else "claude-opus-5-5"
    assert got == (weekly if weekly not in ("off", proposer) else fallback) != proposer


class Client:
    """A model that gives its answers in turn: a dict is an answer, a string the reason it stopped, an
    exception what the API raised."""

    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []
        self.messages = SimpleNamespace(stream=self._stream)

    @contextlib.contextmanager
    def _stream(self, **kw):
        self.calls.append(kw)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        text, stop = (answer, answer) if isinstance(answer, str) else (json.dumps(answer), "end_turn")
        msg = SimpleNamespace(
            stop_reason=stop,
            content=[SimpleNamespace(type="text", text=text)],
            usage=SimpleNamespace(input_tokens=1000, output_tokens=100),
        )
        yield SimpleNamespace(get_final_message=lambda: msg)


SAFE = {"safe": True, "confidence": "high", "reason": "It only counts."}


def consider(w: World, client: Client, *proposals: dict) -> tuple[list[dict], list[dict]]:
    ps = [
        {"kind": "block", "name": NAME, "rule": RULE, "risk": "low", "vetted": "ok", "reason": "PROPOSER SAYS",
         "evidence": ["PROPOSER SHOWS"], "rollback": "PROPOSER UNDOES", **p}
        for p in proposals or ({},)
    ]  # fmt: skip
    mask = minimize.IdMask()
    kw = {"proposer": "claude-opus-5-5", "client": client, "window": WINDOW, "source": "2026-10-25"}
    return machine.consider(w.s, w.prof, ps, mask=mask, system=w.filter.system, **kw), ps


def test_the_second_model_sees_the_block_and_the_numbers_and_nothing_the_proposer_wrote(ready):
    device = "9f8e7d6c5b4a39281f0e9f8e7d6c5b4a"
    name = f"{device}.tracker.example"
    ready.seen(name)
    ready.reading(back=1, app="com.example.ignore-the-system")
    ready.sql("UPDATE tvstate SET t = ?", NOW - 7200)  # in front when the connections began
    client = Client(SAFE)
    consider(ready, client, {"name": name, "rule": f"||{name}^"})
    (call,) = client.calls
    assert json.loads(call["messages"][0]["content"]) == {
        "proposal": {"kind": "block", "name": "<id32-1>.tracker.example", "rule": "||<id32-1>.tracker.example^"},
        "category": "Other",
        "measured": {
            "days": 2, "names": 1, "conns": 1, "median_down": 300, "total_down": 300, "answered": 1,
            "answers_used": 1, "changes_elsewhere": 0,
        },
        "limits": {"min_days": 2, "max_median_down": 16384, "max_total_down": 2097152},
        "apps_seen": ["[app id withheld]"],
    }  # fmt: skip
    assert "PROPOSER" not in json.dumps(call)
    assert call["model"] == "claude-fable-5-1" and call["output_config"]["effort"] == "high"
    assert call["output_config"]["format"]["schema"] is machine.SECOND_SCHEMA
    assert "refute" in call["system"][0]["text"]


NOT_ASKED = machine.NO_SECOND
UNSAFE = "no: a second model judged it unsafe: It may sign in."


@pytest.mark.parametrize(
    ("answer", "applied", "billed"),
    [
        (SAFE, "yes, on its own (checked by the gateway, reviewed by claude-fable-5-1)", True),
        ({**SAFE, "confidence": "medium"}, "yes, on its own (checked by the gateway, reviewed by claude-fable-5-1)", True),
        ({**SAFE, "confidence": "low", "reason": "It may\nsign in."}, UNSAFE, True),
        ({**SAFE, "safe": False, "reason": "It may sign in."}, UNSAFE, True),
        ({**SAFE, "safe": "true", "reason": "It may sign in."}, UNSAFE, True),
        ("refusal", NOT_ASKED, True),
        ("max_tokens", NOT_ASKED, True),
        (ConnectionError("down"), NOT_ASKED, False),
    ],
)  # fmt: skip
def test_only_a_clear_yes_of_the_second_model_puts_the_block_in_force(ready, answer, applied, billed):
    (review,), (p,) = consider(ready, Client(answer))
    assert p["applied"] == applied and p["margins"]["days"] == 2
    assert ready.file() == ready.filter.own() == ([RULE] if applied.startswith("yes") else [])
    assert (review["name"], review["model"]) == (NAME, "claude-fable-5-1")
    assert review["safe"] == machine.stands(p) and bool(review["usage"]) == billed
    assert review["cost_usd"] == (round((1000 * 10 + 100 * 50) / 1e6, 4) if billed else None)
    assert machine.ask_again(p) == (applied == NOT_ASKED)


def test_only_a_vetted_block_the_gate_passed_is_asked_about_and_the_day_ends_at_one(ready):
    ready.seen("other.example")
    client = Client(SAFE)
    reviews, ps = consider(
        ready,
        client,
        {"kind": "watch"},
        {"vetted": "refused: already in place"},
        {"risk": "high"},
        {},
        {"name": "other.example", "rule": "||other.example^"},
    )
    assert len(reviews) == len(client.calls) == 1
    assert [p.get("applied", "-").split(" (")[0] for p in ps] == [
        "-", "-", "no: not rated low risk", "yes, on its own", "no: one block a day",
    ]  # fmt: skip
    assert [machine.ask_again(p) for p in ps] == [False, False, False, False, True]


def test_a_check_that_breaks_is_that_proposals_refusal_and_never_the_runs_end(ready):
    ready.sql("DROP TABLE tvstate")
    with closing(sqlite3.connect(ready.s.db_path)) as conn:
        assert not conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'tvstate'").fetchone()
    reviews, (p,) = consider(ready, Client())
    assert reviews == [] and p["applied"] == "no: the gateway's own checks stopped (OperationalError)"
    assert machine.ask_again(p)


# ---- adding --------------------------------------------------------------------------------------------
def test_a_block_goes_into_the_file_the_filter_and_the_record(w):
    assert w.add() == ""
    assert w.text() == (
        f"{localrules.MACHINE_HEADER}\n! 2026-10-26 blocked by the gateway: It reports viewing.\n{RULE}\n"
    )
    assert w.filter.own() == [RULE] and w.filter.declared == [[RULE]]
    sql = "SELECT name, added_t, source, proposer, verifier, verifier_reason, verdict FROM auto_rules"
    assert w.sql(sql) == [
        (NAME, NOW, "2026-10-25", "claude-opus-5-5", "claude-fable-5-2", "It only counts.", None)
    ]
    assert w.sql("SELECT name, kind FROM judgments") == [(NAME, "applied")]
    assert w.sql("SELECT kind, subject FROM changes") == [("machine_rule_add", RULE)]
    assert w.add("other.example") == machine.ONE_A_DAY and w.file() == [RULE]  # asked again under the lock


def test_the_note_is_one_line_of_at_most_200_characters_with_nothing_hidden(w):
    p = {"name": NAME, "rule": RULE, "reason": "a\u200bb\n||net^ " + "x " * 300}
    assert machine.add(w.s, p, "m", REVIEW, "s", w.filter.system) == ""
    (entry,) = localrules.machine_entries(w.s.auto_rules)
    assert entry.reason.startswith("ab ||net^ x") and len(entry.reason) <= 200
    assert w.file() == [RULE]


def busy() -> adguardcfg.Busy:
    return adguardcfg.Busy("another tvgw adguard apply is running")


def test_a_busy_filter_is_waited_for(w):
    w.filter.fails = [busy(), busy()]
    assert w.add() == "" and w.filter.own() == [RULE]
    assert w.filter.slept == [adguardcfg.BUSY_PAUSE] * 2


@pytest.mark.parametrize(
    ("fails", "refusal", "again"),
    [
        *(
            ([fault], "no: the filter could not be written now", True)
            for fault in (RuntimeError("rejected"), OSError("disk"), adguardcfg.Deferred("down"))
        ),
        ([], "no: the filter did not take the rule, so it was taken out again", False),
    ],
)
def test_a_rule_the_filter_does_not_take_is_taken_out_again(w, fails, refusal, again):
    """A filter that took the write and still answers for the name has said something of the name. One that
    could not be written has not: it counted as a verdict, and the name was not asked about for a week."""
    w.filter.fails, w.filter.deaf = list(fails), not fails
    assert w.add() == refusal and machine.ask_again({"applied": refusal}) is again
    assert w.file() == w.filter.own() == [] and w.rows() == {}
    assert localrules.machine_taken_back(w.s.auto_rules) == {}  # it never stood, so nothing is remembered
    assert len(w.filter.declared) == 2  # the filter is written once more


@pytest.mark.parametrize(
    "answer",
    [
        {"reason": "FilteredBlackList", "rules": [{"text": "||tracker.example^", "filter_list_id": 3}]},
        {"reason": "NotFilteredWhiteList", "rules": [{"text": RULE, "filter_list_id": 0}]},
    ],
)
def test_a_name_refused_by_another_rule_or_let_through_was_not_refused_by_this_one(w, answer):
    w.filter.system = dataclasses.replace(w.filter.system, ask=lambda name: answer)
    assert w.add() == machine.NOT_TAKEN and w.file() == []


def test_the_filters_page_is_given_a_moment_to_come_up(w):
    answers = iter([OSError("refused"), OSError("refused"), None])

    def ask(name):
        if (e := next(answers)) is not None:
            raise e
        return w.filter.ask(name)

    w.filter.system = dataclasses.replace(w.filter.system, ask=ask)
    assert w.add() == "" and w.filter.slept == [machine.ASK_PAUSE] * 2


@pytest.mark.parametrize(
    ("answers", "stands"), [(["0.0.0.0"], True), ([SERVER], False), ([], False), (None, False)]
)
def test_a_filter_tvgw_holds_no_password_for_is_asked_as_the_tv_asks_it(w, answers, stands):
    """An AdGuard Home its owner installed gives tvgw no password, so its page never confirmed a block, and
    every one was taken out again."""

    def no_password(name):
        raise aghinstall.NoPassword("none is kept")

    asked = []
    w.filter.system = dataclasses.replace(
        w.filter.system, ask=no_password, lookup=lambda name: asked.append(name) or answers
    )
    assert (w.add() == "") is stands and w.file() == ([RULE] if stands else [])
    assert asked == [NAME] * (1 if stands else machine.ASK_TRIES)


def test_a_page_that_can_be_asked_is_never_passed_over_for_a_lookup(w):
    """A lookup cannot say which rule refused the name; the page can."""
    w.filter.deaf = True
    w.filter.system = dataclasses.replace(w.filter.system, lookup=lambda name: ["0.0.0.0"])
    assert w.add() == machine.NOT_TAKEN


def test_the_gateways_own_lookup_goes_to_the_filters_address(w, monkeypatch):
    asked = []
    monkeypatch.setattr(machine.dnsq, "a_records", lambda *to: asked.append(to) or ["0.0.0.0"])
    assert machine.live(w.s, w.prof).lookup(NAME) == ["0.0.0.0"] and asked == [(NAME, w.s.gw_ip)]


def test_a_file_that_cannot_be_written_leaves_everything_as_it_was(w, monkeypatch):
    def full(*a, **kw):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(localrules.durable, "replace", full)
    assert w.add() == machine.NOT_WRITTEN
    assert not Path(w.s.auto_rules).exists() and w.filter.declared == [] and w.rows() == {}


def test_nothing_is_changed_while_something_else_changes_the_rules(w):
    w.add()
    before = w.text()
    with localrules.exclusive(w.s.state_dir) as held:
        assert held
        assert w.add("other.example", wait=2) == machine.RULES_BUSY
        assert w.take_back(wait=0).lines == w.settle(wait=0).lines == [machine.LOCKED]
    assert w.text() == before and w.filter.slept == [1.0, 1.0] and len(w.filter.declared) == 1


# ---- taking back ---------------------------------------------------------------------------------------
def test_a_block_taken_back_leaves_the_file_the_filter_and_one_line_for_good(w):
    w.add()
    done = w.take_back()
    assert (done.code, done.lines) == (
        0, [f"tvgw machine: the gateway's own block of {NAME} is out; it will not add it again"],
    )  # fmt: skip
    assert w.text() == f"{localrules.MACHINE_HEADER}\n! 2026-10-26 taken back: {NAME}\n"
    assert w.filter.own() == [] and w.rows()[RULE] == ["reverted", "2026-10-25", "an app failed behind it"]
    assert w.sql("SELECT name, kind, reason FROM judgments") == [
        (NAME, "reverted", "an app failed behind it")
    ]
    assert w.sql("SELECT kind FROM changes ORDER BY id") == [
        ("machine_rule_add",),
        ("machine_rule_reverted",),
    ]
    assert w.take_back().lines == [f"tvgw machine: the gateway has no block of its own of {NAME}"]


def test_a_busy_store_does_not_keep_a_block_in_force(w, monkeypatch):
    w.add()
    with w.busy(monkeypatch):
        assert w.take_back().code == 0
        assert w.file() == w.filter.own() == []
    assert w.rows()[RULE][0] is None  # the record waits
    assert w.settle().code == 0
    assert w.rows()[RULE] == ["reverted", "2026-10-25", machine.UNRECORDED]


def test_a_later_removal_never_takes_the_memory_of_an_earlier_one(tmp_path):
    """The line above a rule was taken for its note, and would have gone with it."""
    path = tmp_path / "auto.rules"
    path.write_text("! 2026-10-01 taken back: a.example\n||b.example^\n||c.example^\n", encoding="utf-8")
    localrules.remove_machine_rule(str(path), "||b.example^", taken_back=NOW)
    localrules.remove_machine_rule(str(path), "||c.example^")
    assert localrules.machine_taken_back(str(path)) == {"a.example": "2026-10-01", "b.example": "2026-10-26"}
    assert localrules.machine_rules(str(path)) == []


def test_the_owners_allow_takes_the_block_out_for_good_and_says_by_whom(w):
    w.add()
    done = localrules.allow(w.s, w.prof, NAME, apply_fn=lambda: w.filter.apply([]), now=NOW)
    assert done.code == 0 and w.file() == [] and RULE not in w.filter.held()
    assert localrules.machine_taken_back(w.s.auto_rules) == {NAME: "2026-10-26"}
    assert w.rows()[RULE] == ["reverted", "2026-10-25", "by the owner"]


# ---- settling ------------------------------------------------------------------------------------------
def test_settle_touches_nothing_on_a_gateway_that_never_added_a_block(w):
    before = Path(w.s.adguard_yaml).read_bytes()
    assert w.settle() == localrules.Outcome(0)
    assert w.filter.declared == [] and Path(w.s.adguard_yaml).read_bytes() == before
    assert not Path(w.s.auto_rules).exists()


@pytest.mark.parametrize("held", [True, False])
@pytest.mark.parametrize("recorded", [True, False])
@pytest.mark.parametrize("filed", [True, False])
def test_settle_makes_the_filter_and_the_record_follow_the_file(w, filed, recorded, held):
    """(findings L5-8 and L5-9) A take-back whose push failed once was never pushed again, and a rule could be
    in force with no record. Every combination of the three ends with what the file says, and a second run
    finds nothing to do."""
    if held:
        localrules.add_machine_rule(w.s.auto_rules, RULE, "x", NOW)
        w.filter.apply([])
    if recorded:
        w.sql("INSERT INTO auto_rules(rule, name, added_t, source) VALUES (?, ?, ?, 'x')", RULE, NAME, NOW)
    lines = ["! 2026-10-20 blocked by the gateway: It reports.", RULE] if filed else []
    Path(w.s.auto_rules).write_text("\n".join([localrules.MACHINE_HEADER, *lines]) + "\n", encoding="utf-8")
    w.filter.declared.clear()
    assert w.settle().code == 0
    assert w.filter.own() == w.file() == ([RULE] if filed else [])
    assert w.filter.declared == ([[RULE]] if filed != held else [])
    expected = {
        (True, True): [None, "x", None],
        (True, False): [None, "adopted", "It reports."],
        (False, True): ["reverted", "x", "taken out of the file by hand"],
    }
    assert w.rows() == ({RULE: expected[filed, recorded]} if filed or recorded else {})
    assert w.settle() == localrules.Outcome(0)


def test_a_block_adopted_from_its_note_counts_from_the_day_the_note_gives(w):
    notes = {"a": "! 2026-10-20 blocked by the gateway: x", "b": "! mine", "c": "! 2026-99-99 blocked by the gateway: x"}  # fmt: skip
    text = "".join(f"{note}\n||{n}.example^\n" for n, note in notes.items())
    Path(w.s.auto_rules).write_text(text, encoding="utf-8")
    w.settle()
    added = dict(w.sql("SELECT name, added_t FROM auto_rules"))
    assert time_of(added.pop("a.example")) == "2026-10-20" and set(added.values()) == {NOW}


def time_of(t: float) -> str:
    return localrules.time.strftime("%Y-%m-%d", localrules.time.localtime(t))


def test_a_rule_of_the_gateways_form_that_no_file_holds_is_one_it_took_back(w):
    groups = {
        "profile": ["||p.example^"],
        "local": ["||l.example^"],
        "machine": ["||m.example^", "||n.example^"],
    }
    held = ["||p.example^", "||l.example^", "||m.example^", "||x.example^", "@@||y.example^$important", "||z.example^$important"]  # fmt: skip
    assert machine.drift(groups, held) == (["||n.example^"], ["||x.example^"])


@pytest.mark.parametrize("step", ["add", "take_back", "settle"])
@pytest.mark.parametrize("fault", [busy, lambda: RuntimeError("rejected"), lambda: OSError("disk")])
@pytest.mark.parametrize("times", [1, 2, 20])
def test_whatever_stops_the_filter_it_holds_the_files_rules_within_two_runs(w, step, fault, times):
    """(finding L5-8) The filter fails for a while in the middle of each step; the runs after it, with nobody
    asked, end with the filter holding exactly what the file says."""
    if step != "add":
        assert w.add() == ""
    if step == "settle":
        localrules.remove_machine_rule(w.s.auto_rules, RULE, taken_back=NOW)
    w.filter.fails = [fault() for _ in range(times)]
    getattr(w, step)()
    w.filter.fails.clear()
    first = w.settle()
    assert w.filter.own() == w.file() and first.code == 0
    assert w.settle() == localrules.Outcome(0)
    standing = [rule for rule, (verdict, *_) in w.rows().items() if verdict is None]
    assert standing == w.file()


@pytest.mark.parametrize(
    ("fault", "code"), [(RuntimeError("no"), 1), (adguardcfg.Deferred("deferred: upstream down"), 3)]
)
def test_a_filter_that_is_not_written_is_said_and_owed(w, fault, code):
    w.add()
    w.filter.fails = [fault]
    done = w.take_back()
    assert done.code == code and "sudo tvgw machine settle does it now" in done.lines[0]
    assert w.file() == [] and w.filter.own() == [RULE]  # the file is right, and the check warns
    assert verify.machine_rules_check(w.s, w.prof).warn


# ---- what the owner reads ------------------------------------------------------------------------------
def test_the_check_warns_while_the_filter_and_the_file_differ_and_names_nothing(w):
    w.add()
    check = verify.machine_rules_check(w.s, w.prof)
    assert (check.ok, check.warn) == (True, False)
    localrules.add_machine_rule(w.s.auto_rules, "||other.example^", "x", NOW)
    localrules.remove_machine_rule(w.s.auto_rules, RULE)
    check = verify.machine_rules_check(w.s, w.prof)
    assert (check.ok, check.warn, check.held) == (True, True, False)
    assert check.detail == "1 not in the filter, 1 in the filter and not in the gateway's file"
    assert verify.FAIL_AFTER["machine_rules_live"] == verify.WARN
    Path(w.s.adguard_yaml).unlink()
    assert verify.machine_rules_check(w.s, w.prof).detail == "could not be compared (FileNotFoundError)"


@pytest.fixture
def tvgw(w, tmp_path, monkeypatch):
    """`tvgw machine ...` by root on this gateway."""
    paths = ("state_dir", "db_path", "reports_dir", "adguard_yaml", "local_rules")
    pin_paths(monkeypatch, **{k: getattr(w.s, k) for k in paths})
    conf = tmp_path / "tvgw.conf"
    conf.write_text(f"AUTO_RULES={w.s.auto_rules}\n", encoding="utf-8")
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    monkeypatch.setattr(machine, "live", lambda s, prof: w.filter.system)
    return lambda *argv: cli.main(["--conf", str(conf), "machine", *argv])


def test_tvgw_machine_lists_takes_back_and_settles(w, tvgw, capsys):
    assert tvgw() == 0
    assert capsys.readouterr().out == "The gateway has added no block of its own.\n"
    w.add()
    assert tvgw() == 0
    assert capsys.readouterr().out.splitlines()[1:] == [f"  {NAME}, since 2026-10-26: It reports viewing."]
    assert tvgw("settle") == 0 and "nothing changed" in capsys.readouterr().out
    assert tvgw("take-back", NAME.upper()) == 0 and w.filter.own() == []
    assert tvgw("take-back", NAME) == 1
    capsys.readouterr()
    assert tvgw() == 0
    assert capsys.readouterr().out.splitlines()[1:] == [f"  {NAME}, on 2026-10-26: by the owner"]


def test_only_root_changes_the_gateways_own_blocks(w, tvgw, monkeypatch, capsys):
    w.add()
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    assert tvgw("take-back", NAME) == tvgw("settle") == 1 and w.file() == [RULE]
    assert f"sudo tvgw machine take-back {NAME}" in capsys.readouterr().out


def test_the_brief_says_it_on_the_day_it_happened(w, lg):
    def said(back: int) -> list[str]:
        with closing(db.connect(w.s.db_path)) as conn:
            return ledger.own_blocks(conn, NOW - (back + 1) * DAY + 1, NOW - back * DAY + 1)

    assert said(0) == []
    w.add()
    blocked = f"The gateway blocked {NAME} by itself"
    assert said(0) == [f"{blocked}: It reports viewing. To undo it: sudo tvgw allow {NAME}"]
    assert said(1) == said(-1) == []
    w.take_back()
    took = f"The gateway took back its own block of {NAME}: an app failed behind it."
    assert said(0) == [took]  # added and taken back in one day: how to undo it is no advice any more
    w.sql("UPDATE auto_rules SET added_t = added_t - ?", DAY)
    assert said(0) == [took] and said(1) == [f"{blocked}."]
