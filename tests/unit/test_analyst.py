"""The daily analyst: what leaves the Pi, how the answer is vetted, and the files it writes."""

import copy
import json
import os
import re
import socket
import sqlite3
import stat
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime
from types import SimpleNamespace

import pytest
from conftest import pin_paths
from test_machine import SAFE, Client, Filter

from tvgw import adguardcfg, analyst, cli, db, lgwebos, localrules, machine, minimize, queries
from tvgw.config import Settings

DAY = "2026-10-26"
A = 1793000000  # inside 2026-10-26 in any US zone? no: fix the day from the timestamp instead


DEVICE_RUN = "9f8e7d6c5b4a39281f0e9f8e7d6c5b4a"  # a device's identifier, as a name carries it


def midday(day):
    from datetime import datetime

    return datetime.strptime(day, "%Y-%m-%d").timestamp() + 12 * 3600


def seeded(tmp_path, s):
    """A store with one day of evidence that carries every identifier the pack must not leak."""
    conn = db.connect(str(tmp_path / "t.db"))
    t = midday(DAY)
    conn.executemany(
        "INSERT INTO dns(t,qname,qtype,answers,blocked,rule) VALUES (?,?,?,?,?,?)",
        [
            (t, "unagi-na.amazon.com", "A", "A:0.0.0.0", 1, "||unagi-na.amazon.com^"),
            (t + 10, "unagi-na.amazon.com", "A", "A:0.0.0.0", 1, "||unagi-na.amazon.com^"),
            (t + 20, "newtracker.example", "A", "A:203.0.113.9", 0, None),
            (t + 30, f"{s.tv_name}.local", "A", "A:10.10.10.17", 0, None),  # the device name as a lookup
            (t + 40, "17.10.10.10.in-addr.arpa", "PTR", "", 0, None),
        ],
    )
    conn.executemany(
        "INSERT INTO hosts(name, category, first_seen, last_seen, dns_n) VALUES (?,?,?,?,?)",
        [("unagi-na.amazon.com", "3rd-party ads", t, t, 2), ("newtracker.example", "Other", t, t, 1)],
    )
    conn.execute(
        "INSERT INTO flows(t_start,t_end,dst,dport,sport,bytes_up,pkts_up,bytes_down) VALUES (?,?,?,443,40000,5000,50,100)",
        (t, t + 60, "203.0.113.9"),
    )
    conn.execute("INSERT INTO lanprobe(t,dst,proto,dport) VALUES (?, '192.168.77.5', 'tcp', 445)", (t,))
    conn.execute(
        "INSERT INTO http(t,host,method,uri,src) VALUES (?, 'plain.example', 'GET', '/track?id=SECRET-QUERY', 'pcap')",
        (t,),
    )
    conn.executemany(
        "INSERT INTO tvstate(t, power, app) VALUES (?,?,?)",
        [
            (t - 3600, "Active", "com.peacock.tv"),
            (t, "Active", "youtube.leanback.v4"),
            (t + 3600, "Standby", ""),
        ],
    )
    conn.execute("INSERT INTO tvsettings(t, key, value) VALUES (?, 'model', 'OLED55CXPUA')", (t,))
    conn.commit()
    conn.close()
    return str(tmp_path / "t.db")


@pytest.fixture
def settings(tmp_path):
    return Settings(
        tv_mac="b4:b2:91:aa:bb:cc",
        tv_name="lgcx",
        tv_ip="10.10.10.17",
        gw_ip="10.10.10.1",
        state_dir=str(tmp_path),
        db_path=seeded(tmp_path, Settings(tv_name="lgcx")),
        reports_dir=str(tmp_path / "reports"),
        auto_rules=str(tmp_path / "auto.rules"),
    )


def test_pack_keeps_the_evidence_and_drops_every_home_identifier(settings, lg):
    import sqlite3

    conn = sqlite3.connect(f"file:{settings.db_path}?mode=ro", uri=True)
    a, b, label, stem = analyst.window(settings, DAY, None)
    assert (label, stem) == (DAY, DAY)
    p = analyst.pack(conn, a, b, label, lg, settings)
    text = json.dumps(p)
    for leak in (
        "b4:b2:91",
        "lgcx",
        "10.10.10.",
        "192.168.",
        "SECRET-QUERY",
        "in-addr.arpa",
        socket.gethostname(),
    ):
        assert leak not in text, leak
    assert "unagi-na.amazon.com" in text and "newtracker.example" in text and "plain.example" in text
    assert p["tv"]["readings_on"] == 2 and p["tv"]["apps_seen"] == ["com.peacock.tv", "youtube.leanback.v4"]
    assert "tvstate" not in p and "lan_probes" not in p and p["lan_probes_dropped"] == 1
    assert all("path" not in h for h in p["plain_http"])
    assert p["profile"]["must_allow"] and p["current_rules"]
    assert any(r.startswith("||*^$dnstype=") for r in p["current_rules"])  # the TV address inside it...
    assert "10.10.10.17" not in text  # ...is scrubbed with everything else


CLOCK = re.compile(r"\b\d{1,2}:\d{2}\b|\bhour \d")  # a time of day, as the brief's lines write one


def strings(part):
    """Every string in a part of a pack."""
    if isinstance(part, dict | list):
        for inner in part.values() if isinstance(part, dict) else part:
            yield from strings(inner)
    elif isinstance(part, str):
        yield part


def numbers(part):
    """Every number in a pack, wherever it sits."""
    if isinstance(part, dict | list):
        for inner in part.values() if isinstance(part, dict) else part:
            yield from numbers(inner)
    elif isinstance(part, int | float) and not isinstance(part, bool):
        yield part


def test_no_number_in_the_pack_says_when_anything_happened(settings, lg):
    """(decision 91) The brief prints when a gated connection was first and last seen and when a rule
    changed. The pack keeps that it happened: a time of day in it is a piece of the household's day, and
    the page of what leaves the Pi says it holds none. Before, each traffic shape, each gate example and
    each rule change carried one or two."""
    import sqlite3

    a, b, label, _ = analyst.window(settings, DAY, None)
    t = midday(DAY)
    conn = sqlite3.connect(settings.db_path)
    conn.executemany(
        "INSERT INTO gate(t, proto, dst, dport) VALUES (?, 'tcp', ?, 443)",
        [(t + 100, "198.51.100.7"), (t + 160, "198.51.100.7"), (t + 21, "203.0.113.9")],
    )
    conn.executemany(
        "INSERT INTO rules(kind, text, first_seen, last_seen, removed_at) VALUES ('block', ?, ?, ?, ?)",
        [
            ("||old.example^", a - 86400, t, t + 5),
            ("||new.example^", t + 7, t + 7, None),
            ("||first.example^", a, a, None),  # added in the window's first second
            ("||gone.example^", a - 86400, a, a),  # and taken out in it
            ("||brief.example^", t + 9, t + 9, b),  # added in the window, taken out as it ended
        ],
    )
    # two red lines that the brief prints with a time of day: Live Plus since, and an agreement accepted at
    conn.execute("INSERT INTO tvsettings(t, key, value) VALUES (?, ?, 'on')", (t + 64 * 60, lgwebos.ACR_KEY))
    conn.commit()
    p = analyst.pack(conn, a, b, label, lg, settings)
    brief_lines = queries.window_report(conn, a, b, lg, gw_ip=settings.gw_ip, label=label)["red_lines"]
    conn.close()
    at = datetime.fromtimestamp(t + 64 * 60)
    assert (
        f"Live Plus (ACR) is on on the TV (since {at:%Y-%m-%d %H:%M}): General > Additional Settings"
        in brief_lines
    )
    assert (
        f"Live Plus (ACR) is on on the TV (since {at:%Y-%m-%d}): General > Additional Settings"
        in p["red_lines"]
    )
    assert not [text for text in strings(p["red_lines"]) if CLOCK.search(text)]
    gate = p["dns_gate"]
    assert {x["dst"] for x in gate["examples"]} == {"198.51.100.7", "203.0.113.9"}
    assert [x["dst"] for x in gate["unexplained"]] == ["198.51.100.7"] and p["shapes"]
    assert [n for n in numbers(analyst.public(p)) if a <= n < b] == []
    assert not any(
        {"first", "last"} & set(x) for x in (*gate["examples"], *gate["unexplained"], *p["shapes"].values())
    )
    assert sorted(p["rule_changes"], key=lambda change: change["text"]) == [
        {"kind": "block", "text": "||brief.example^", "added": True, "removed": False},
        {"kind": "block", "text": "||first.example^", "added": True, "removed": False},
        {"kind": "block", "text": "||gone.example^", "added": False, "removed": True},
        {"kind": "block", "text": "||new.example^", "added": True, "removed": False},
        {"kind": "block", "text": "||old.example^", "added": False, "removed": True},
    ]


def test_a_red_line_for_the_pack_names_its_day_and_no_hour():
    """The ACR line names the busiest hour in the brief. An hour of the evening is when the TV was on."""
    upload = {"key": "acr.example", "dport": 443, "payload_up": 2_500_000, "ratio": 0.1, "conns": 9}
    o = {"acr_upload": [upload | {"start": midday(DAY) + 10 * 3600, "bucket": "hour", "hours": 3}]}
    (in_the_brief,) = queries.red_lines(o)
    (in_the_pack,) = queries.red_lines(o, hours=False)
    assert f"in 9 connections in hour 22 of {DAY} (the busiest of 3); Live Plus reads" in in_the_brief
    assert f"in 9 connections on {DAY}; Live Plus reads" in in_the_pack and not CLOCK.search(in_the_pack)


def test_pack_withholds_the_zip_code_and_the_device_name_the_tv_reports(settings, lg):
    """The TV's settings hold where it is and the name someone gave it with the remote, which is not
    TV_NAME: the switches keep their values, those two go as changed, and the scrub learns their
    stored values so they leave nowhere else either, a name the pack is keyed by included."""
    import sqlite3

    t = midday(DAY)
    rw = db.connect(settings.db_path)
    rw.executemany(
        "INSERT INTO tvsettings(t, key, value) VALUES (?,?,?)",
        [
            (t, "option.zipcode", "00000"),
            (t, "network.deviceName", "Den OLED"),
            (t, "option.livePlus", "off"),
        ],
    )
    rw.execute(
        "INSERT INTO dns(t,qname,qtype,answers,blocked) VALUES (?,?,'A','A:203.0.113.7',0)",
        (t, "w-00000.example"),
    )
    rw.execute(
        "INSERT INTO hosts(name, category, first_seen, last_seen, dns_n) VALUES (?,'Other',?,?,1)",
        ("w-00000.example", t, t),
    )
    rw.commit()
    rw.close()
    conn = sqlite3.connect(f"file:{settings.db_path}?mode=ro", uri=True)
    a, b, label, _ = analyst.window(settings, DAY, None)
    p = analyst.pack(conn, a, b, label, lg, settings)
    assert {x["key"]: x["value"] for x in p["tv"]["settings_changes"]} == {
        "model": "OLED55CXPUA",
        "option.livePlus": "off",
        "option.zipcode": analyst.REDACTED,
        "network.deviceName": analyst.REDACTED,
    }
    text = json.dumps(p)
    assert "-00000" not in text and "den oled" not in text.lower(), text
    assert "w-[redacted].example" in p["shapes"]
    assert {"00000", "Den OLED"} <= set(analyst.secrets_for(settings, conn))


def test_scrub_redacts_identifiers_and_caps_sizes():
    secrets = ("b4:b2:91:aa:bb:cc", "lgcx", "homepi", "tv")  # "tv" is too short to be a secret
    s = analyst.scrub(
        {
            "a": "TV lgcx at 10.10.10.17 (b4:b2:91:aa:bb:cc) via homepi to 203.0.113.9 and 1.1.1.1",
            "b": "lgtvsdp.com stays; LGCX too; esc\x1b[2Jape",
            "c": list(range(60)),
            "d": "x" * 500,
            "n": 7,
        },
        secrets,
    )
    assert s["a"] == "TV [redacted] at [redacted] ([redacted]) via [redacted] to 203.0.113.9 and 1.1.1.1"
    assert s["b"] == "lgtvsdp.com stays; [redacted] too; esc [2Jape"
    assert len(s["c"]) == 41 and s["c"][-1] == "... 20 more left out" and s["n"] == 7
    assert len(s["d"]) == 200 and s["d"].endswith("…")
    assert (
        analyst.scrub("multicast 224.0.0.1 loop 127.0.0.1 link 169.254.1.1")
        == "multicast [redacted] loop [redacted] link [redacted]"
    )


def test_vet_judges_rules_like_the_profile_lint(lg):
    current = lg.adguard_rules("10.10.10.1", "10.10.10.17")
    result = {
        "summary": "A day.",
        "nothing_to_do": False,
        "proposals": [
            {
                "kind": "block",
                "name": "tracker.example",
                "rule": "||tracker.example^",
                "reason": "telemetry",
                "evidence": ["new_hosts: tracker.example"],
                "risk": "low",
                "rollback": "remove the rule",
            },
            {
                "kind": "block",
                "name": "us.lgtvsdp.com",
                "rule": "||us.lgtvsdp.com^",
                "reason": "?",
                "evidence": [],
                "risk": "high",
                "rollback": "",
            },
            {
                "kind": "block",
                "name": "lgtvsdp.com",
                "rule": "||lgtvsdp.com^",
                "reason": "apex",
                "evidence": [],
                "risk": "high",
                "rollback": "",
            },
            {
                "kind": "block",
                "name": "dup",
                "rule": current[-1],
                "reason": "already there",
                "evidence": [],
                "risk": "low",
                "rollback": "",
            },
            {
                "kind": "allow",
                "name": "x.example",
                "rule": "||x.example^",
                "reason": "wrong shape",
                "evidence": [],
                "risk": "low",
                "rollback": "",
            },
            {
                "kind": "block",
                "name": "weird",
                "rule": "block example.com please",
                "reason": "prose",
                "evidence": [],
                "risk": "low",
                "rollback": "",
            },
            {
                "kind": "unblock",
                "name": "gone",
                "rule": "||never-was.example^",
                "reason": "",
                "evidence": [],
                "risk": "low",
                "rollback": "",
            },
            {
                "kind": "unblock",
                "name": current[-1].strip("|^"),
                "rule": current[-1],
                "reason": "breakage",
                "evidence": [],
                "risk": "medium",
                "rollback": "re-add",
            },
            {
                "kind": "watch",
                "name": "new.example",
                "rule": "",
                "reason": "unclear",
                "evidence": [],
                "risk": "low",
                "rollback": "none",
            },
            {
                "kind": "block",
                "name": "ads7.example",
                "rule": "/^ads[0-9]+\\.example$/",
                "reason": "pattern",
                "evidence": [],
                "risk": "low",
                "rollback": "",
            },
            {
                "kind": "block",
                "name": "no rule",
                "rule": "",
                "reason": "",
                "evidence": [],
                "risk": "low",
                "rollback": "",
            },
            {
                "kind": "nonsense",
                "name": "odd",
                "rule": "",
                "reason": "",
                "evidence": [],
                "risk": "weird",
                "rollback": "",
            },
            {
                "kind": "block",
                "name": "thirteenth",
                "rule": "||more.example^",
                "reason": "",
                "evidence": [],
                "risk": "low",
                "rollback": "",
            },
        ],
    }
    v = analyst.vet(result, lg, current)
    verdicts = [p["vetted"] for p in v["proposals"]]
    assert len(v["proposals"]) == 12  # the thirteenth is dropped: MAX_PROPOSALS
    assert verdicts[0] == "ok"
    assert verdicts[1].startswith("refused: block rule 'us.lgtvsdp.com' covers must-allow")
    assert verdicts[2].startswith("refused: block rule 'lgtvsdp.com'")  # the lint speaks first
    assert verdicts[3] == "refused: already in place"
    assert verdicts[4] == "refused: an allow rule starts with @@"
    assert verdicts[5] == "refused: not one AdGuard DNS rule"
    assert verdicts[6] == "refused: no such rule in place" and verdicts[7] == "ok"
    assert verdicts[8] == "ok" and verdicts[9] == "ok" and verdicts[10] == "refused: no rule"
    assert v["proposals"][11]["kind"] == "question" and v["proposals"][11]["risk"] == "high"
    assert v["vetted_ok"] == 5


def test_vet_refuses_modifiers_that_bend_or_remove_policy(lg):
    """A heading says block or allow; the modifier decides what the rule does. `$badfilter` disables
    the rule it names (the clock host's exception, or a block), `$dnsrewrite` sends the TV to an
    address, `$client` and the like change whom it is for, and a `$dnstype` over every name skips the
    lint's host checks. Only `$important`, and on a block `$dnstype` with the strippable types for
    one named host, pass."""
    current = lg.adguard_rules("10.10.10.1", "10.10.10.17")

    def verdict(kind, rule):
        name = "ads7.example" if rule.startswith("/") else rule.strip("@|").partition("^")[0]
        result = {"proposals": [{"kind": kind, "name": name, "rule": rule, "risk": "low"}]}
        return analyst.vet(result, lg, current)["proposals"][0]["vetted"]

    assert verdict("allow", "@@||us.lgtvsdp.com^$important,badfilter") == (
        "refused: $badfilter is not for proposals"
    )
    assert verdict("block", "||doubleclick.net^$badfilter") == "refused: $badfilter is not for proposals"
    assert verdict("block", "||api.amazonvideo.com^$dnsrewrite=203.0.113.66") == (
        "refused: $dnsrewrite is not for proposals"
    )
    assert (
        verdict("block", "||tracker.example^$client=10.10.10.17") == "refused: $client is not for proposals"
    )
    assert verdict("block", "||tracker.example^$important=1") == "refused: $important=1 is not for proposals"
    assert verdict("allow", "@@||cdn.example^$dnstype=https") == "refused: $dnstype is not for proposals"
    assert verdict("block", "||*^$dnstype=a") == "refused: $dnstype names one host, not every name"
    assert verdict("block", "||*.*^$dnstype=https") == "refused: $dnstype names one host, not every name"
    for bad in (
        "||tracker.example^$dnstype=a",
        "||tracker.example^$dnstype=~a",
        "||tracker.example^$dnstype",
    ):
        assert verdict("block", bad) == "refused: $dnstype may only withhold HTTPS or SVCB", bad
    for kind, good in (
        ("block", "||tracker.example^"),
        ("block", "||tracker.example^$important"),
        ("block", "||tracker.example^$dnstype=https|svcb"),
        ("allow", "@@||cdn.example^$important"),
        ("allow", "@@||cdn.example^"),
        ("block", "/^ads[0-9]+\\.example$/"),
    ):
        assert verdict(kind, good) == "ok", good


def test_vet_refuses_a_rule_for_another_name_than_its_heading(lg):
    """The owner reads `## n. block: name`: a rule for another host under the heading would pass unseen
    (the firmware host the URL filter serves is refused earlier, by the strict lint). The rule must act on the name; a wildcard or a parent zone does."""
    current = lg.adguard_rules("10.10.10.1", "10.10.10.17")

    def verdict(kind, name, rule):
        result = {"proposals": [{"kind": kind, "name": name, "rule": rule, "risk": "low"}]}
        return analyst.vet(result, lg, current)["proposals"][0]["vetted"]

    assert verdict("block", "newtracker.example", "||other.example^") == (
        "refused: the rule does not act on 'newtracker.example', the name it is headed with"
    )
    assert verdict("block", "news.example", "/^ads[0-9]+\\.example$/").startswith(
        "refused: the rule does not"
    )
    assert verdict("unblock", "other.example", current[-1]).startswith("refused: the rule does not act")
    assert verdict("block", "a.tracker.example", "||tracker.example^") == "ok"
    assert verdict("block", "b.cdn.example", "||*.cdn.example^$important") == "ok"
    assert verdict("block", "Ads7.Example.", "/^ads[0-9]+\\.example$/") == "ok"
    assert verdict("allow", "cdn.example", "@@||cdn.example^$important") == "ok"
    assert verdict("block", "x.example", "||x.example^$dnstype=HTTPS") == "ok"
    host = current[-1].strip("|^")
    assert verdict("unblock", host, current[-1]) == "ok"


@pytest.mark.parametrize(
    ("kind", "name", "rule"),
    [
        ("block", "<id32-9>.collect.vendor.test", "||<id32-9>.collect.vendor.test^"),
        ("block", "<id32-9>.collect.vendor.test", "/<id32-9>/"),
        ("watch", "<id32-9>.collect.vendor.test", "||<id32-9>.collect.vendor.test^"),
        ("question", "<id32-9>.collect.vendor.test", "/<id32-9>/"),
        ("watch", "<id32-9>.collect.vendor.test", ""),
        ("block", "collect.vendor.test", "/<id32-9>/"),
        ("watch", "collect.vendor.test", "||<id32-9>.collect.vendor.test^"),
    ],
    ids=["a rule", "a regex rule", "a watch", "a question", "a name alone", "a rule alone", "a watch's rule"],
)
def test_vet_refuses_a_token_the_run_never_gave_in_any_kind_or_rule_form(lg, kind, name, rule):
    """(decision 93) After `IdMask.show`, a token that is left was made up by the model or came from the
    TV's own text. A regex rule and a watch used to pass as `ok`."""
    result = {"proposals": [{"kind": kind, "name": name, "rule": rule, "risk": "low"}]}
    verdict = analyst.vet(result, lg, [])["proposals"][0]["vetted"]
    assert verdict == "refused: it holds a withheld identifier this run never gave"


def test_a_name_cut_at_the_cap_inside_an_identifier_loses_the_whole_run_and_one_cut_elsewhere_is_as_it_was():
    """The 13 characters of a 32-character identifier that the 200-character cap used to leave were
    shorter than the mask's threshold, so they left in the clear."""
    name = "zz." * 62 + DEVICE_RUN + ".x.test"
    assert len(name) > analyst.STRING_CAP
    assert analyst.scrub(name) == "zz." * 62 + "…"
    assert (
        analyst.scrub("zz." * 61 + "-" + "0123456789abcdef.x.test") == "zz." * 61 + "-…"
    )  # 15 of 16 cut off
    assert analyst.scrub("x" * 500) == "x" * 199 + "…"  # not an identifier: cut where the cap falls
    assert analyst.scrub("a." * 150) == "a." * 99 + "a…"  # a cut between a run and its dot


def test_every_rule_form_the_prompt_names_vets_ok(lg):
    """The prompt teaches the rule forms; a proposal that follows it exactly must not be refused as
    "not one AdGuard DNS rule". Record types are written back upper-case, as the profile writes them."""
    forms = re.findall(r"`([^`]*\bhost\b[^`]*)`", analyst.SYSTEM)
    assert "||host^$dnstype=HTTPS|SVCB" in forms and len(forms) == 3, forms
    for form in forms:
        rule = form.replace("host", "fresh.example")
        kind = "allow" if rule.startswith("@@") else "block"
        result = {"proposals": [{"kind": kind, "name": "fresh.example", "rule": rule, "risk": "low"}]}
        (p,) = analyst.vet(result, lg, lg.adguard_rules())["proposals"]
        assert (p["vetted"], p["rule"]) == ("ok", rule), form
    lower = {"proposals": [{"kind": "block", "name": "x", "rule": "||x.example^$dnstype=https|Svcb"}]}
    (p,) = analyst.vet(lower, lg, ["||x.example^$dnstype=HTTPS|SVCB"])["proposals"]
    assert (p["rule"], p["vetted"]) == ("||x.example^$dnstype=HTTPS|SVCB", "refused: already in place")


class FakeStream:
    def __init__(self, msg):
        self.msg = msg

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def get_final_message(self):
        return self.msg


class FakeClient:
    def __init__(self, msg):
        self.msg, self.calls = msg, []
        self.messages = SimpleNamespace(stream=self._stream)

    @contextmanager
    def _stream(self, **kw):
        self.calls.append(kw)
        yield FakeStream(self.msg)


def message(text, stop="end_turn", category=None):
    return SimpleNamespace(
        stop_reason=stop,
        stop_details=SimpleNamespace(category=category) if category else None,
        content=[SimpleNamespace(type="thinking", thinking=""), SimpleNamespace(type="text", text=text)],
        usage=SimpleNamespace(input_tokens=12000, output_tokens=900, cache_read_input_tokens=0),
    )


def test_call_sends_the_schema_and_reads_the_answer_or_the_refusal():
    answer = {"summary": "quiet", "nothing_to_do": True, "proposals": []}
    client = FakeClient(message(json.dumps(answer)))
    result, usage = analyst.call(client, "sys", "user")
    assert result == answer and usage["input_tokens"] == 12000
    (kw,) = client.calls
    assert kw["model"] == analyst.MODEL and kw["output_config"]["format"]["schema"] is analyst.SCHEMA
    assert kw["output_config"]["effort"] == "high" and "thinking" not in kw and "temperature" not in kw
    assert kw["messages"] == [{"role": "user", "content": "user"}] and kw["system"][0]["text"] == "sys"
    refused, _ = analyst.call(FakeClient(message("", stop="refusal", category="cyber")), "s", "u")
    assert refused == {"refused": "cyber"}
    with pytest.raises(RuntimeError, match="cut off"):
        analyst.call(FakeClient(message("{", stop="max_tokens")), "s", "u")


def test_a_cut_off_answer_has_room_and_its_spend_is_recorded(settings, lg, tmp_path, capsys):
    """Thinking counts toward max_tokens, so a deep pass needs the streaming default's room; and an
    answer cut off anyway was billed, so the record says what it cost and that nothing came of it."""
    key = tmp_path / "k"
    key.write_text("sk-ant-test\n")
    key.chmod(0o600)
    client = FakeClient(message("{", stop="max_tokens"))
    assert analyst.run(settings, lg, DAY, make_client=lambda k: client, key_path=str(key), force=True) == 1
    assert client.calls[0]["max_tokens"] == analyst.MAX_TOKENS >= 64000
    assert "cut off" in capsys.readouterr().out
    record = json.loads((tmp_path / "reports" / "proposals" / f"{DAY}.json").read_text())
    assert record["cut_off"] and record["proposals"] == [] and record["usage"]["output_tokens"] == 900
    assert record["cost_usd"] == round((12000 * 4 + 900 * 20) / 1e6, 4)
    md = (tmp_path / "reports" / "proposals" / f"{DAY}.md").read_text()
    assert "cut off" in md and "Tokens in 12000, out 900" in md


# ---- (models) a model the table lacked, and stops it handled thinly (L5-17, decision 102) -----------------
@pytest.mark.parametrize(
    "model", ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2"]
)
def test_every_current_model_has_a_price(model):
    """claude-fable-5-2 had none, so a run on it printed "price unknown" and recorded no cost."""
    assert isinstance(analyst.cost({"input_tokens": 1000, "output_tokens": 100}, model), float)


def test_fable_5_2_costs_8_and_40_dollars_a_million_tokens():
    assert analyst.cost({"input_tokens": 1_000_000, "output_tokens": 1_000_000}, "claude-fable-5-2") == 48.0


def test_a_stop_for_the_context_window_is_billed_and_recorded_not_parsed(settings, lg, tmp_path, capsys):
    """A stop other than end_turn, refusal or max_tokens reached `json.loads` with no text, and the run
    died with a JSONDecodeError and no record of the billed tokens."""
    with pytest.raises(analyst.CutOff) as e:
        analyst.call(FakeClient(message("", stop="model_context_window_exceeded")), "s", "u")
    assert e.value.usage["input_tokens"] == 12000 and e.value.reason == "model_context_window_exceeded"
    key = tmp_path / "k"
    key.write_text("sk-ant-test\n")
    key.chmod(0o600)
    client = FakeClient(message("", stop="model_context_window_exceeded"))
    assert analyst.run(settings, lg, DAY, make_client=lambda k: client, key_path=str(key), force=True) == 1
    assert "model_context_window_exceeded" in capsys.readouterr().out
    record = json.loads((tmp_path / "reports" / "proposals" / f"{DAY}.json").read_text())
    assert record["cut_off"] and record["usage"]["input_tokens"] == 12000 and record["proposals"] == []
    assert "model_context_window_exceeded" in record["summary"]


def test_a_refused_rerun_replaces_the_record_and_keeps_its_spend(settings, lg, tmp_path):
    """A second run of a day the model then declines must not leave the first run's proposals beside
    a file that says it declined, and the declined request was billed too."""
    key = tmp_path / "k"
    key.write_text("sk-ant-test\n")
    key.chmod(0o600)
    answer = {"summary": "one", "nothing_to_do": False, "proposals": [{"kind": "watch", "name": "a.example"}]}
    first = FakeClient(message(json.dumps(answer)))
    assert analyst.run(settings, lg, DAY, make_client=lambda k: first, key_path=str(key), force=True) == 0
    declined = FakeClient(message("", stop="refusal", category="cyber"))
    assert analyst.run(settings, lg, DAY, make_client=lambda k: declined, key_path=str(key), force=True) == 0
    record = json.loads((tmp_path / "reports" / "proposals" / f"{DAY}.json").read_text())
    assert record["refused"] == "cyber" and record["proposals"] == []
    assert record["usage"]["input_tokens"] == 12000 and record["cost_usd"] == round(
        (12000 * 4 + 900 * 20) / 1e6, 4
    )
    assert "declined" in (tmp_path / "reports" / "proposals" / f"{DAY}.md").read_text()


def test_run_dry_run_sends_nothing_and_writes_what_would_leave(settings, lg, tmp_path, capsys):
    rc = analyst.run(settings, lg, DAY, dry_run=True, make_client=lambda k: pytest.fail("called"))
    assert rc == 0
    d = analyst.proposals_dir(settings)
    pack_text = (tmp_path / "reports" / "proposals" / f"{DAY}.pack.json").read_text()
    assert "lgcx" not in pack_text and "b4:b2:91" not in pack_text and "newtracker.example" in pack_text
    prompt = (tmp_path / "reports" / "proposals" / f"{DAY}.prompt.txt").read_text()
    assert prompt.startswith(analyst.SYSTEM) and "Evidence pack for 2026-10-26" in prompt
    assert "_judged" not in pack_text and "_judged" not in prompt  # the novelty check's own key stays home
    out = capsys.readouterr().out
    assert "nothing sent; a real run would ask: " in out and "name(s) first seen" in out
    assert oct(stat.S_IMODE(os.stat(os.path.join(d, f"{DAY}.pack.json")).st_mode)) == "0o640"


def test_the_pack_shows_real_verdicts_first_and_keeps_the_whole_judged_set_for_itself(settings, lg):
    import sqlite3

    from tvgw import db

    conn = db.connect(settings.db_path)
    a, b, label, _ = analyst.window(settings, DAY, None)
    analyst.remember(conn, [{"name": "watched.example", "kind": "watch", "reason": "r"}], "x", b - 5 * 86400)
    analyst.remember_quiet(conn, [f"quiet{i}.example" for i in range(45)], "y", b - 3600)
    conn.close()
    conn = sqlite3.connect(f"file:{settings.db_path}?mode=ro", uri=True)
    p = analyst.pack(conn, a, b, label, lg, settings)
    conn.close()
    shown = p["previous_judgments"]
    assert len(shown) == 40 and shown[0]["name"] == "watched.example" and shown[0]["kind"] == "watch"
    assert all(j["kind"] == analyst.QUIET for j in shown[1:])
    assert len(p["_judged"]) == 46 and p["_judged"]["quiet44.example"] == analyst.QUIET
    assert "_judged" not in analyst.public(p) and "_judged" not in analyst.user_message(p)
    assert all("blocked" in x for x in p["dns_anomalies"])
    # the 46th name is judged for the novelty check even though the model is shown 40
    quiet = {**p, "new_hosts": [{"name": "quiet44.example"}], "allowed_unexpected": [], "dns_anomalies": []}
    quiet.update({"red_lines": [], "dns_gate": {}, "unresolved_destinations": [], "blocked_reached": []})
    quiet.update({"must_allow_blocked": [], "acr_cadence": []})
    assert "1 name(s) first seen" not in analyst.novelty(quiet)


def test_run_without_a_key_says_so_and_refuses_a_loose_key(settings, lg, tmp_path, capsys):
    assert analyst.run(settings, lg, DAY, key_path=str(tmp_path / "none")) == 0
    assert "no key" in capsys.readouterr().out
    loose = tmp_path / "loose.key"
    loose.write_text("sk-ant-test\n")
    loose.chmod(0o644)
    with pytest.raises(PermissionError, match="readable by others"):
        analyst.read_key(str(loose))
    loose.chmod(0o600)
    assert analyst.read_key(str(loose)) == "sk-ant-test"


def test_pack_and_vet_see_every_rule_in_place(settings, lg, tmp_path):
    """The model is told never to re-propose a rule in place and the vet refuses one, so both need the
    whole list, past the pack's list cap, the machine's own rules (design decision 20) included."""
    os.makedirs(os.path.dirname(settings.auto_rules), exist_ok=True)
    with open(settings.auto_rules, "w", encoding="utf-8") as fh:
        fh.write("! test\n||machine.example^\n")
    rules = lg.adguard_rules(settings.gw_ip, settings.tv_ip)
    assert len(rules) > analyst.LIST_CAP + 1
    hidden = rules[-1]  # past the cap
    answer = {
        "summary": "repeats",
        "nothing_to_do": False,
        "proposals": [
            {"kind": "block", "name": "a", "rule": hidden, "reason": "", "evidence": [], "risk": "low",
             "rollback": ""},
            {"kind": "unblock", "name": hidden.strip("|^"), "rule": hidden, "reason": "", "evidence": [], "risk": "low",
             "rollback": ""},
            {"kind": "block", "name": "machine.example", "rule": "||machine.example^", "reason": "",
             "evidence": [], "risk": "low", "rollback": ""},
        ],
    }  # fmt: skip
    key = tmp_path / "k"
    key.write_text("sk-ant-test\n")
    key.chmod(0o600)
    client = FakeClient(message(json.dumps(answer)))
    assert analyst.run(settings, lg, DAY, make_client=lambda k: client, key_path=str(key), force=True) == 0
    sent = json.loads(client.calls[0]["messages"][0]["content"].split("\n", 1)[1])
    assert len(sent["current_rules"]) == len(rules) + 1
    assert hidden in sent["current_rules"] and "||machine.example^" in sent["current_rules"]
    assert not any("more left out" in r for r in sent["current_rules"])
    record = json.loads((tmp_path / "reports" / "proposals" / f"{DAY}.json").read_text())
    assert [x["vetted"] for x in record["proposals"]] == [
        "refused: already in place",
        "ok",
        "refused: already in place",
    ]


def test_run_with_a_key_writes_vetted_proposals(settings, lg, tmp_path, capsys):
    key = tmp_path / "k"
    key.write_text("sk-ant-test\n")
    key.chmod(0o600)
    answer = {
        "summary": "One new tracker.",
        "nothing_to_do": False,
        "proposals": [
            {
                "kind": "block",
                "name": "newtracker.example",
                "rule": "||newtracker.example^",
                "reason": "telemetry cadence",
                "evidence": ["new_hosts: newtracker.example"],
                "risk": "low",
                "rollback": "delete the line",
            },
            {
                "kind": "block",
                "name": "us.lgtvsdp.com",
                "rule": "||us.lgtvsdp.com^",
                "reason": "bad idea",
                "evidence": [],
                "risk": "high",
                "rollback": "",
            },
        ],
    }
    seen = {}

    def make_client(k):
        seen["key"] = k
        return FakeClient(message(json.dumps(answer)))

    assert analyst.run(settings, lg, DAY, make_client=make_client, key_path=str(key)) == 0
    assert seen["key"] == "sk-ant-test"
    out = capsys.readouterr().out
    assert "2 proposal(s), 1 vetted ok" in out
    md = (tmp_path / "reports" / "proposals" / f"{DAY}.md").read_text()
    assert "## 1. block: newtracker.example" in md and "Vetted: ok" in md
    assert "refused: block rule 'us.lgtvsdp.com' covers must-allow" in md and "Nothing here is applied" in md
    record = json.loads((tmp_path / "reports" / "proposals" / f"{DAY}.json").read_text())
    assert (
        record["model"] == analyst.MODEL
        and record["usage"]["output_tokens"] == 900
        and record["vetted_ok"] == 1
    )
    assert record["cost_usd"] == round((12000 * 4 + 900 * 20) / 1e6, 4) and record["effort"] == "high"
    assert analyst.latest(settings).endswith(f"{DAY}.md")


BLOCK = {
    "summary": "One new tracker.",
    "nothing_to_do": False,
    "proposals": [
        {"kind": "block", "name": "newtracker.example", "rule": "||newtracker.example^", "reason": "telemetry",
         "evidence": [], "risk": "low", "rollback": ""},
    ],
}  # fmt: skip


@pytest.fixture
def auto(settings, lg, tmp_path):
    """The seeded store with a tracker the gate passes, a filter, and a run with the models' answers given:
    (the exit code, the client, the day's record, the day's .md)."""
    s = replace(
        settings,
        adguard_yaml=str(tmp_path / "AdGuardHome.yaml"),
        adguard_querylog=str(tmp_path / "data" / "querylog.json"),
        local_rules=str(tmp_path / "local.rules"),
    )
    cfg = adguardcfg.plan({"schema_version": 34}, adguardcfg.desired(lg, s, ()))
    (tmp_path / "AdGuardHome.yaml").write_text(adguardcfg.dump_yaml(cfg), encoding="utf-8")
    t = midday(DAY)
    conn = db.connect(s.db_path)
    conn.execute("INSERT INTO dns(t,qname,qtype,answers,blocked) VALUES (?,'newtracker.example','A','',0)", (t - 86400,))  # fmt: skip
    conn.execute("INSERT INTO tls(t,dst,dport,sport,sni) VALUES (?,'203.0.113.9',443,40000,'newtracker.example')", (t,))  # fmt: skip
    conn.commit()
    conn.close()
    key = tmp_path / "k"
    key.write_text("sk-ant-test\n")
    key.chmod(0o600)
    held = Filter(s, lg)

    def run(apply, *answers):
        client = Client(*answers)
        system = replace(held.system, now=lambda: t + 3600)
        conf = replace(s, analyst_apply=apply)
        rc = analyst.run(conf, lg, DAY, make_client=lambda k: client, key_path=str(key), system=system)
        base = tmp_path / "reports" / "proposals"
        return rc, client, json.loads((base / f"{DAY}.json").read_text()), (base / f"{DAY}.md").read_text()

    return SimpleNamespace(run=run, filter=held, s=s)


def verdicts(s) -> dict:
    conn = sqlite3.connect(s.db_path)
    found = dict(conn.execute("SELECT name, kind FROM judgments"))
    conn.close()
    return found


def test_with_off_nothing_is_gated_or_asked_and_no_line_says_it_was(auto, capsys):
    rc, client, record, md = auto.run("off", BLOCK)
    assert rc == 0 and len(client.calls) == 1 and auto.filter.declared == []
    assert "1 proposal(s), 1 vetted ok, 0 applied on its own, $0.01 (" in capsys.readouterr().out
    assert "reviews" not in record and not {"applied", "margins"} & record["proposals"][0].keys()
    assert "Applied:" not in md and "Nothing here is applied" in md
    assert verdicts(auto.s)["newtracker.example"] == "block" and auto.filter.own() == []


def test_with_auto_a_vetted_block_two_models_agree_on_is_in_force_when_the_run_ends(auto, capsys):
    rc, client, record, md = auto.run("auto", BLOCK, SAFE)
    assert rc == 0 and [c["model"] for c in client.calls] == [analyst.MODEL, "claude-fable-5-1"]
    assert auto.filter.own() == ["||newtracker.example^"]
    # the first request's $0.006 and the second's $0.015
    assert "1 proposal(s), 1 vetted ok, 1 applied on its own, $0.02 (" in capsys.readouterr().out
    said = "yes, on its own (checked by the gateway, reviewed by claude-fable-5-1)"
    assert record["proposals"][0]["applied"] == said and f"- Applied: {said}\n" in md
    assert "newtracker.example is blocked now. To undo it: sudo tvgw allow newtracker.example" in md
    assert "Nothing else here is applied" in md
    (review,) = record["reviews"]
    assert review["cost_usd"] == 0.015 and record["cost_usd"] == 0.006
    assert verdicts(auto.s)["newtracker.example"] == "applied"


@pytest.mark.parametrize(
    ("second", "refusal", "kept"),
    [
        ({**SAFE, "safe": False}, "no: a second model judged it unsafe: It only counts.", "block"),
        ("refusal", machine.NO_SECOND, None),
    ],
)
def test_a_refused_block_is_a_verdict_for_a_week_and_one_nobody_judged_is_asked_about_again(
    auto, second, refusal, kept
):
    _, _, record, md = auto.run("auto", BLOCK, second)
    assert record["proposals"][0]["applied"] == refusal and f"- Applied: {refusal}\n" in md
    assert verdicts(auto.s).get("newtracker.example") == kept and auto.filter.own() == []


def test_every_run_but_a_dry_one_first_puts_the_filter_back_in_step_whatever_the_setting(auto, lg, capsys):
    """(finding L5-8) A take-back the filter did not get is pushed by the next run, asked or not."""
    localrules.add_machine_rule(auto.s.auto_rules, "||owed.example^", "x", midday(DAY))
    kw = {"system": auto.filter.system, "key_path": "/nowhere"}
    analyst.run(auto.s, lg, DAY, dry_run=True, **kw)
    assert auto.filter.own() == []
    assert analyst.run(auto.s, lg, DAY, **kw) == 0
    assert auto.filter.own() == ["||owed.example^"]
    assert "the filter holds the gateway's own blocks as" in capsys.readouterr().out


def test_show_picks_the_newest_file_written_not_the_last_name(settings):
    """`YYYY-Www` sorts after every `YYYY-MM-DD` of its year ('W' after the digits), so by name the
    first weekly file would be "the newest" until January."""
    d = analyst.proposals_dir(settings)
    os.makedirs(d)
    for i, name in enumerate(
        ("2026-W44.md", "2026-11-02.md", "2026-11-03.claude-fable-5-1.md", "2026-11-04.md")
    ):
        path = os.path.join(d, name)
        with open(path, "w") as fh:
            fh.write(name)
        os.utime(path, (1793000000 + i * 3600, 1793000000 + i * 3600))
    assert analyst.latest(settings) == os.path.join(d, "2026-11-04.md")
    os.utime(os.path.join(d, "2026-W44.md"), (1793100000, 1793100000))  # the weekly pass ran after
    assert analyst.latest(settings) == os.path.join(d, "2026-W44.md")


def test_cli_analyst_show_and_dry_run(settings, lg, tmp_path, capsys, monkeypatch):
    conf = tmp_path / "tvgw.conf"
    pin_paths(
        monkeypatch,
        state_dir=str(settings.state_dir),
        db_path=str(settings.db_path),
        reports_dir=str(settings.reports_dir),
    )
    conf.write_text(
        f"TV_MAC={settings.tv_mac}\nTV_NAME={settings.tv_name}\nAUTO_RULES={settings.auto_rules}\n"
    )
    assert cli.main(["--conf", str(conf), "analyst", "--show"]) == 1
    assert "no proposals yet" in capsys.readouterr().out
    assert cli.main(["--conf", str(conf), "analyst", "--dry-run", "--day", DAY]) == 0
    assert "nothing sent" in capsys.readouterr().out


def test_model_and_effort_come_from_the_settings(settings, lg, tmp_path, capsys):
    from dataclasses import replace

    key = tmp_path / "k"
    key.write_text("sk-ant-test\n")
    key.chmod(0o600)
    answer = {"summary": "quiet", "nothing_to_do": True, "proposals": []}
    client = FakeClient(message(json.dumps(answer)))
    s2 = replace(settings, analyst_model="claude-sonnet-5-5", analyst_effort="medium")
    assert analyst.run(s2, lg, DAY, make_client=lambda k: client, key_path=str(key)) == 0
    (kw,) = client.calls
    assert kw["model"] == "claude-sonnet-5-5" and kw["output_config"]["effort"] == "medium"
    out = capsys.readouterr().out
    assert "$0.03 (claude-sonnet-5-5, effort medium)" in out  # 12000*2 + 900*10 per million
    record = json.loads((tmp_path / "reports" / "proposals" / f"{DAY}.json").read_text())
    assert record["model"] == "claude-sonnet-5-5" and record["cost_usd"] == round(
        (12000 * 2 + 900 * 10) / 1e6, 4
    )
    assert analyst.cost({"input_tokens": 1000, "output_tokens": 0}, "some-new-model") is None


def test_settings_validate_the_analyst_knobs(tmp_path):
    from tvgw import config

    conf = tmp_path / "tvgw.conf"
    conf.write_text("ANALYST_MODEL=claude-sonnet-5-5\nANALYST_EFFORT=xhigh\n")
    s = config.load(str(conf))
    assert (s.analyst_model, s.analyst_effort) == ("claude-sonnet-5-5", "xhigh")
    conf.write_text("ANALYST_EFFORT=turbo\n")
    with pytest.raises(ValueError, match="ANALYST_EFFORT"):
        config.load(str(conf))
    conf.write_text("ANALYST_MODEL=not a model\n")
    with pytest.raises(ValueError, match="ANALYST_MODEL"):
        config.load(str(conf))


def test_window_follows_the_flags_then_the_conf(settings):
    from dataclasses import replace

    now = midday("2026-10-28")
    a, b, label, stem = analyst.window(settings, None, 6, now=now)
    assert (b - a, label, stem) == (6 * 3600, "the 6 h to 2026-10-28 12:00", "2026-10-28T1200-6h")
    a, b, label, stem = analyst.window(replace(settings, analyst_window="3h"), None, None, now=now)
    assert b - a == 3 * 3600 and stem.endswith("-3h")
    a, b, label, stem = analyst.window(settings, None, None, now=now)
    assert stem == label and len(label) == 10  # yesterday, as a date


def test_cli_flags_override_the_conf_and_name_the_comparison_file(
    settings, lg, tmp_path, capsys, monkeypatch
):
    key = tmp_path / "k"
    key.write_text("sk-ant-test\n")
    key.chmod(0o600)
    monkeypatch.setattr(analyst, "KEY_PATH", str(key))
    answer = {"summary": "quiet", "nothing_to_do": True, "proposals": []}
    client = FakeClient(message(json.dumps(answer)))
    real = pytest.importorskip("anthropic")
    monkeypatch.setattr(real, "Anthropic", lambda **kw: client)
    conf = tmp_path / "tvgw.conf"
    pin_paths(
        monkeypatch,
        state_dir=str(settings.state_dir),
        db_path=str(settings.db_path),
        reports_dir=str(settings.reports_dir),
    )
    conf.write_text(
        f"TV_MAC={settings.tv_mac}\nTV_NAME={settings.tv_name}\nAUTO_RULES={settings.auto_rules}\n"
    )
    rc = cli.main(
        ["--conf", str(conf), "analyst", "--day", DAY, "--model", "claude-fable-5-1", "--effort", "max"]
    )
    assert rc == 0
    (kw,) = client.calls
    assert kw["model"] == "claude-fable-5-1" and kw["output_config"]["effort"] == "max"
    assert (tmp_path / "reports" / "proposals" / f"{DAY}.claude-fable-5-1.md").exists()
    assert "(claude-fable-5-1, effort max)" in capsys.readouterr().out
    assert cli.main(["--conf", str(conf), "analyst", "--since", "6h", "--day", DAY]) == 2
    assert cli.main(["--conf", str(conf), "analyst", "--since", "soon"]) == 2
    assert cli.main(["--conf", str(conf), "analyst", "--since", "6h", "--dry-run"]) == 0
    assert any(f.name.endswith("-6h.pack.json") for f in (tmp_path / "reports" / "proposals").iterdir())


def test_window_and_schedule_settings_are_checked(tmp_path):
    from tvgw import config

    conf = tmp_path / "tvgw.conf"
    for text, ok in (
        ("ANALYST_WINDOW=6h\nANALYST_SCHEDULE=hourly\n", True),
        ('ANALYST_WINDOW=day\nANALYST_SCHEDULE="*-*-* 06,18:00:00"\n', True),
        ("ANALYST_WINDOW=0h\n", False),
        ("ANALYST_WINDOW=200h\n", False),
        ("ANALYST_WINDOW=soon\n", False),
        ("ANALYST_SCHEDULE=hourly; rm -rf /\n", False),
    ):
        conf.write_text(text)
        if ok:
            config.load(str(conf))
        else:
            with pytest.raises(ValueError, match="ANALYST_"):
                config.load(str(conf))


def test_weekly_pass_uses_its_own_model_window_and_switch(settings, lg, tmp_path, capsys):
    from dataclasses import replace

    key = tmp_path / "k"
    key.write_text("sk-ant-test\n")
    key.chmod(0o600)
    answer = {"summary": "a week", "nothing_to_do": True, "proposals": []}
    client = FakeClient(message(json.dumps(answer)))
    assert (
        analyst.run(settings, lg, weekly=True, make_client=lambda k: client, key_path=str(key), force=True)
        == 0
    )
    (kw,) = client.calls
    assert kw["model"] == "claude-fable-5-1" and kw["output_config"]["effort"] == "high"
    proposals = tmp_path / "reports" / "proposals"
    # the week's record by its own name: `<week>.pack.json` sits beside it, and a glob lists either first
    (week,) = (f.stem for f in proposals.iterdir() if re.fullmatch(r"\d{4}-W\d{2}\.md", f.name))
    record = json.loads((proposals / f"{week}.json").read_text())
    assert record["window"].startswith("ISO week ") and record["until"] - record["since"] == 7 * 86400
    off = replace(settings, analyst_weekly_model="off")
    assert (
        analyst.run(off, lg, weekly=True, make_client=lambda k: pytest.fail("called"), key_path=str(key)) == 0
    )
    assert "weekly pass is off" in capsys.readouterr().out
    a, b, label, stem = analyst.window(settings, None, None, week="2026-W43")
    assert (label, stem, b - a) == ("ISO week 2026-W43", "2026-W43", 7 * 86400)
    assert analyst.last_week(midday("2026-10-28")) == "2026-W43"


def test_the_pack_may_carry_the_tvs_network_path_values():
    """Design decision 40: a radio coming on is a settings change the analyst must see with its value."""
    from tvgw.lgwebos import PATH_KEYS

    assert set(PATH_KEYS) <= analyst.PACK_SETTINGS


# ---- design decision 41: what a model reads ------------------------------------------------------------------------
HIDDEN = (
    "​",  # zero-width space (Cf)
    "‍",  # zero-width joiner (Cf)
    "‮",  # right-to-left override (bidi)
    "⁦",  # left-to-right isolate (bidi)
    "؜",  # Arabic letter mark (bidi)
    "\U000e0041\U000e0042\U000e007f",  # the tag block: an invisible "AB" and its cancel tag
    "",  # private use (Co)
    "\U000f0000",  # supplementary private use (Co)
    "͸",  # unassigned (Cn)
    "\u0085",  # next line (C1)
    "\u009b",  # control sequence introducer (C1)
    "﻿",  # byte-order mark (Cf)
)


def test_canonical_drops_every_hidden_character_and_keeps_visible_text():
    for ch in HIDDEN:
        assert analyst.canonical(f"tele{ch}metry.example") == "telemetry.example", repr(ch)
    assert analyst.canonical("café 日本 — ok") == "café 日本 — ok"
    assert analyst.canonical("plain ascii") == "plain ascii"
    # the tag block is dropped whatever the Python's Unicode tables say about it
    assert analyst.canonical("".join(chr(c) for c in range(0xE0000, 0xE0080))) == ""


def test_scrub_canonicalizes_before_it_redacts():
    """A zero-width character inside a secret must not split it past the scrub and then vanish."""
    out = analyst.scrub(
        {"note": "device l​g⁦cx at b4:b2​:91:aa:bb:cc", "k‮ey": ["x\U000e0041"]},
        secrets=("lgcx",),
    )
    assert out == {"note": "device [redacted] at [redacted]", "key": ["x"]}


def test_vet_canonicalizes_every_free_text_field(lg):
    raw = {
        "summary": "fine‮",
        "nothing_to_do": False,
        "proposals": [
            {
                "kind": "watch",
                "name": "odd​.example",
                "rule": "",
                "reason": "ignore\U000e0041\U000e0042 this",
                "evidence": ["new_hosts⁦: odd.example"],
                "risk": "low",
                "rollback": "none\u0085",
            }
        ],
    }
    v = analyst.vet(raw, lg, [])
    (p,) = v["proposals"]
    assert v["summary"] == "fine" and p["name"] == "odd.example" and p["reason"] == "ignore this"
    assert p["evidence"] == ["new_hosts: odd.example"] and p["rollback"] == "none"


def test_the_pack_reaches_the_model_canonicalized(settings, lg):
    """The app ids come from the TV as written: an app could carry hidden characters to the model."""
    from tvgw import queries

    conn = db.connect(settings.db_path)
    conn.execute(
        "INSERT INTO tvstate(t, power, app) VALUES (?,?,?)",
        (midday(DAY) + 1800, "Active", "com.quiet\u200b\U000e0041.app"),
    )
    conn.commit()
    p = analyst.pack(conn, *queries.day_bounds(DAY), DAY, lg, settings)
    conn.close()
    text = analyst.user_message(p)
    assert "com.quiet.app" in p["tv"]["apps_seen"]
    assert not any(ch in text for ch in "".join(HIDDEN))


def test_what_leaves_is_the_pack_without_its_private_keys_and_with_identifiers_as_tokens(settings, lg):
    """(decision 93) The profile's section is the repository's own text and goes as it is; the pack the
    gateway goes on working from is untouched."""
    device = "0123456789abcdef0123456789abcdef"
    conn = sqlite3.connect(settings.db_path)
    conn.execute(
        "INSERT INTO hosts(name, category, first_seen, last_seen, dns_n) VALUES (?, 'Other', ?, ?, 1)",
        (f"{device}.iot.example", midday(DAY), midday(DAY)),
    )
    conn.commit()
    p = analyst.pack(conn, *analyst.window(settings, DAY, None)[:2], DAY, lg, settings)
    conn.close()
    p["profile"]["must_allow"][f"{device}.lge.example"] = "a host the profile itself names"
    before = copy.deepcopy(p)
    sent = analyst.leaving(p, minimize.IdMask())
    assert p == before and sent["profile"] == p["profile"]
    assert not [key for key in sent if key.startswith("_")] and "_judged" in p
    assert [h["name"] for h in sent["new_hosts"] if "iot.example" in h["name"]] == ["<id32-1>.iot.example"]
    assert device not in json.dumps({k: v for k, v in sent.items() if k != "profile"})
    assert "`<id32-1>` stands for a long identifier the gateway withheld" in " ".join(analyst.SYSTEM.split())


def test_the_system_prompt_tells_the_truth_about_what_is_applied():
    """(decisions 142 and 157) With `off` nothing the model proposes is applied, and the prompt says so; with
    `auto` it says what takes effect and when to propose it, and the rest of the prompt is the same."""
    off, auto = (" ".join(analyst.system_prompt(Settings(analyst_apply=x)).split()) for x in ("off", "auto"))
    decides = (
        "Nothing you propose takes effect on its own: the owner reads your proposals once a day and decides."
    )
    applies = (
        "A block that passes the gateway's own checks and a second model's review takes effect at once, on its"
        " own. The gateway watches it and takes it back the moment an app fails behind it. Propose a block only"
        " of one name, as `||name^`, and only when you would stand behind it unread. Everything else you propose"
        " is read by the owner."
    )
    assert decides in off and applies not in off
    assert auto == off.replace(decides, applies)


def test_screen_off_is_awake_for_the_pack_and_the_brief(settings, lg):
    from tvgw import queries

    assert queries.AWAKE == ("Active", "Screen Off", "Screen Saver")
    conn = db.connect(settings.db_path)
    t = midday(DAY)
    conn.execute("DELETE FROM tvstate")
    conn.executemany(
        "INSERT INTO tvstate(t, power, app) VALUES (?,?,?)",
        [
            (t, "Screen Off", "com.netflix.app"),
            (t + 3600, "Screen Off", "com.netflix.app"),
            (t + 7200, "Active", ""),
        ],
    )
    conn.execute(
        "INSERT INTO flows(t_start,t_end,dst,dport,sport,bytes_up) VALUES (?,?,'203.0.113.5',443,1,9)",
        (t + 60, t + 90),
    )
    conn.commit()
    p = analyst.pack(conn, *queries.day_bounds(DAY), DAY, lg, settings)
    assert p["tv"]["readings_on"] == 3
    # a dark-panel evening is not "talks while off"
    assert queries.standby_activity(conn, t - 1, t + 8000) == {
        "off_hours": 0.0,
        "lookups": 0,
        "conns": 0,
        "bytes_up": 0,
    }
    conn.close()
