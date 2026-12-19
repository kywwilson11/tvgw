"""(lists) AdGuard Home's upgrade and outage discipline: the keys the plan now owns, the schema ceiling,
the restart guard, `upgrade()` with its rollback, and the --no-check-update drop-in. Every binary,
service call and resolver is a stand-in; nothing here touches the host or the network."""

from __future__ import annotations

import contextlib
import copy
import dataclasses
import fcntl
import os
import re
import socket
import struct
import threading
from pathlib import Path

import pytest
import yaml
from conftest import ROOT

from tvgw import adguardcfg, aghinstall, cli, config, profile, verify
from tvgw.config import Settings

BASE = {
    "http": {"address": "127.0.0.1:3000"},
    "dns": {"upstream_dns": ["https://192.0.2.53/dns-query"]},
    "filtering": {"blocking_mode": "default"},
    "schema_version": 34,
}
S = Settings(tv_ip="10.10.10.17", tv_mac="aa:bb:cc:dd:ee:ff", tv_name="lgcx")


@pytest.fixture()
def lg():
    return profile.load("lg-webos")


def desired(lg, **settings) -> adguardcfg.Desired:
    return adguardcfg.desired(lg, Settings(**{**S.__dict__, **settings}))


# ---- the keys the plan owns ---------------------------------------------------------------------


def test_the_plan_owns_the_list_interval_the_ignore_switches_and_the_cache(lg):
    cfg = adguardcfg.plan(BASE, desired(lg))
    assert cfg["filtering"]["filters_update_interval"] == 24
    assert cfg["filtering"]["rewrites_enabled"] is True
    assert cfg["querylog"]["ignored_enabled"] is False and cfg["statistics"]["ignored_enabled"] is False
    dns = cfg["dns"]
    assert dns["cache_enabled"] is True and dns["cache_optimistic"] is True
    # the strings AdGuard itself writes for these durations, so a save in its UI is not drift
    assert dns["cache_optimistic_answer_ttl"] == "30s" and dns["cache_optimistic_max_age"] == "12h"
    assert dns["fallback_dns"] == []


@pytest.mark.parametrize(
    ("section", "key", "ui_value", "owned"),
    [
        ("filtering", "filters_update_interval", 0, 24),  # 0 freezes every list
        ("querylog", "ignored_enabled", True, False),  # ignored names vanish from the evidence
        ("statistics", "ignored_enabled", True, False),
        ("dns", "cache_enabled", False, True),
        ("dns", "cache_optimistic_max_age", "1h", "12h"),
        ("filtering", "rewrites_enabled", False, True),
        ("filtering", "blocking_mode", "refused", "default"),  # never refused (report section 17)
        ("filtering", "blocking_mode", "nxdomain", "default"),
        ("dns", "ratelimit", 20, 0),  # (adguard) AdGuard's default drops a burst unlogged
        ("dns", "upstream_mode", "parallel", "load_balance"),  # every lookup to every upstream
        ("dns", "upstream_mode", "fastest_addr", "load_balance"),  # the gateway times the answers
    ],
)
def test_a_ui_edit_of_an_owned_key_is_drift_and_the_plan_puts_it_back(lg, section, key, ui_value, owned):
    edited = {**BASE, section: {**BASE.get(section, {}), key: ui_value}}
    planned = adguardcfg.plan(edited, desired(lg))
    assert planned[section][key] == owned
    assert f"{section}.{key}: {ui_value!r} -> {owned!r}" in adguardcfg.changes(edited, planned)
    assert adguardcfg.changes(planned, adguardcfg.plan(planned, desired(lg))) == []  # idempotent


# (adguard) what AdGuard Home v0.107.79 writes for the three keys when nobody changed them
# (internal/home/config.go's defaults at the tag): a gateway set up by AdGuard's own wizard holds these
AGH_DEFAULTS = {
    "ratelimit": 20,
    "ratelimit_subnet_len_ipv4": 24,
    "ratelimit_subnet_len_ipv6": 56,
    "ratelimit_whitelist": [],
    "upstream_mode": "load_balance",
    "edns_client_subnet": {"custom_ip": "", "enabled": False, "use_custom": False},
}


def with_dns(cfg: dict, **keys) -> dict:
    out = copy.deepcopy(cfg)
    out["dns"].update(copy.deepcopy(keys))
    return out


def test_the_plan_owns_the_rate_limit_the_client_subnet_and_the_upstream_mode(lg):
    for start in ({}, BASE):
        dns = adguardcfg.plan(start, desired(lg))["dns"]
        assert dns["ratelimit"] == 0 == adguardcfg.RATELIMIT  # AdGuard's "no limit"
        assert dns["edns_client_subnet"] == {"enabled": False, "use_custom": False}
        assert dns["upstream_mode"] == "load_balance" == adguardcfg.UPSTREAM_MODE


def test_adguards_own_defaults_differ_from_the_plan_by_the_rate_limit_alone(lg):
    """The reference gateway's case: its AdGuard was set up through AdGuard's own wizard, so its YAML
    holds AdGuard's defaults for the three keys. Only the rate limit changes; the subnet lengths and the
    allowlist the plan does not own stay as AdGuard wrote them, and so does the unused custom_ip."""
    planned = adguardcfg.plan(BASE, desired(lg))
    live = with_dns(planned, **AGH_DEFAULTS)
    after = adguardcfg.plan(live, desired(lg))
    assert adguardcfg.changes(live, after) == ["dns.ratelimit: 20 -> 0"]
    for key in ("ratelimit_subnet_len_ipv4", "ratelimit_subnet_len_ipv6", "ratelimit_whitelist"):
        assert after["dns"][key] == AGH_DEFAULTS[key]
    assert after["dns"]["edns_client_subnet"] == AGH_DEFAULTS["edns_client_subnet"]
    assert adguardcfg.changes(after, adguardcfg.plan(after, desired(lg))) == []  # and then it holds


def test_a_client_subnet_switched_on_in_the_ui_is_switched_off_again(lg):
    """With ECS on, AdGuard adds a subnet to the lookups it sends upstream: one the client put in its
    query, or with use_custom the custom one, such as the home's public address."""
    planned = adguardcfg.plan(BASE, desired(lg))
    edited = with_dns(
        planned, edns_client_subnet={"custom_ip": "203.0.113.7", "enabled": True, "use_custom": True}
    )
    after = adguardcfg.plan(edited, desired(lg))
    assert adguardcfg.changes(edited, after) == [
        "dns.edns_client_subnet.enabled: True -> False",
        "dns.edns_client_subnet.use_custom: True -> False",
    ]
    assert after["dns"]["edns_client_subnet"]["custom_ip"] == "203.0.113.7"  # read by neither switch


def test_apply_takes_adguards_defaults_to_the_plan_in_one_restart(tmp_path, lg):
    path = tmp_path / "AdGuardHome.yaml"
    live = with_dns(adguardcfg.plan(BASE, desired(lg)), **AGH_DEFAULTS)
    path.write_text(adguardcfg.dump_yaml(live), encoding="utf-8")
    calls: list = []
    asked: list = []
    run = {
        "control": lambda *a: calls.append(a),
        "ready": lambda: True,
        "check": lambda p: (True, ""),
        "guard": lambda: asked.append(1),
    }
    assert adguardcfg.apply(str(path), desired(lg), **run) == ["dns.ratelimit: 20 -> 0"]
    assert calls == [("stop", "AdGuardHome"), ("start", "AdGuardHome")] and asked == [1]
    written = adguardcfg.load_yaml(str(path))["dns"]
    assert written["ratelimit"] == 0 and written["upstream_mode"] == "load_balance"
    assert written["edns_client_subnet"] == {"custom_ip": "", "enabled": False, "use_custom": False}
    assert written["ratelimit_whitelist"] == [] and written["ratelimit_subnet_len_ipv4"] == 24
    calls.clear()
    assert adguardcfg.apply(str(path), desired(lg), **run) == [] and calls == [] and asked == [1]


def test_blocking_mode_default_is_an_invariant_of_every_plan(lg):
    """The 0.0.0.0 answers dnsmsg.is_blocked_answer, verify and the hardware suite read as blocked, and
    the empty NOERROR the HTTPS strip relies on, exist only in `default` mode."""
    for start in ({}, BASE, {"filtering": {"blocking_mode": "custom_ip", "blocking_ipv4": "203.0.113.1"}}):
        assert adguardcfg.plan(start, desired(lg))["filtering"]["blocking_mode"] == "default"


def test_retention_and_fallback_come_from_the_settings(lg):
    d = desired(lg, querylog_days=3, stats_days=7, dns_fallback="https://198.51.100.9/dns-query")
    cfg = adguardcfg.plan(BASE, d)
    assert cfg["querylog"]["interval"] == "3d" and cfg["statistics"]["interval"] == "7d"
    assert cfg["dns"]["fallback_dns"] == ["https://198.51.100.9/dns-query"]
    defaults = adguardcfg.plan(BASE, desired(lg))
    assert defaults["querylog"]["interval"] == "90d" == defaults["statistics"]["interval"]  # today's


def test_the_probe_name_is_the_first_must_allow_host(lg):
    assert desired(lg).probe_name == next(iter(lg.must_allow))


def test_the_local_name_is_one_the_profiles_own_rules_block(lg):
    """The guard's proof that AdGuard is alive: a name its filter answers without an upstream."""
    d = desired(lg)
    # (guard) the profile holds its red-line blocks with $important, so the rule may carry it
    held = (f"||{d.local_name}^", f"||{d.local_name}^$important")
    assert d.local_name and any(rule in d.user_rules for rule in held)
    assert adguardcfg._locally_blocked(
        ["@@||a.example^$important", "||b.example^$client=x", "||c.example^"]
    ) == ("c.example")
    assert adguardcfg._locally_blocked(["@@||a.example^"]) is None
    assert adguardcfg._locally_blocked(["||d.example^$important"]) == "d.example"  # a held block is local too


def test_the_settings_defaults_keep_todays_behaviour():
    s = Settings()
    assert (s.querylog_days, s.stats_days, s.dns_fallback) == (90, 90, "")
    for key in ("QUERYLOG_DAYS", "STATS_DAYS", "DNS_FALLBACK"):
        assert key in config.CONF_KEYS and key in config.writable_keys()


@pytest.mark.parametrize(
    ("line", "error"),
    [
        ("QUERYLOG_DAYS=0", "must be at least 1"),
        ("QUERYLOG_DAYS=366", "1 to 365 days"),
        ("STATS_DAYS=1000", "1 to 365 days"),
        ("DNS_FALLBACK=198.51.100.9", "encrypted resolver by IPv4 address"),  # plain DNS
        ("DNS_FALLBACK=https://dns.example/dns-query", "encrypted resolver by IPv4 address"),  # a name
        ("DNS_FALLBACK=https://1.1.1.1/dns-query", "already an upstream"),  # the same operator
        ("DNS_FALLBACK=tls://300.1.1.1", "encrypted resolver by IPv4 address"),
    ],
)
def test_settings_the_plan_cannot_use_are_refused(tmp_path, line, error):
    conf = tmp_path / "tvgw.conf"
    conf.write_text(line + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match=error):
        config.load(conf)


def test_a_second_operator_by_address_is_accepted(tmp_path):
    conf = tmp_path / "tvgw.conf"
    conf.write_text(
        "DNS_FALLBACK=https://198.51.100.9/dns-query,tls://203.0.113.9:853\nQUERYLOG_DAYS=3\n",
        encoding="utf-8",
    )
    s = config.load(conf)
    assert s.dns_fallback.startswith("https://198.51.100.9/") and s.querylog_days == 3
    assert config.fallback_host("quic://203.0.113.9") == "203.0.113.9"


# ---- the schema ceiling -------------------------------------------------------------------------


def test_a_schema_above_the_ceiling_is_refused_with_the_way_forward():
    adguardcfg.check_schema({"schema_version": 35}, "x.yaml")  # (decision 121) v1.0.1's
    adguardcfg.check_schema({"schema_version": 34}, "x.yaml")  # v0.107.80's, which a gateway keeps
    adguardcfg.check_schema({"schema_version": "30"}, "x.yaml")  # older: AdGuard migrates it at start
    with pytest.raises(
        RuntimeError, match=r"schema_version 36, above 35.*nothing changed.*docs/how-it-works/adguard.md"
    ):
        adguardcfg.check_schema({"schema_version": 36}, "x.yaml")
    assert adguardcfg.schema_version({"schema_version": True}) is None


# (decision 121) the one key v1.0's migration from 34 to 35 changed, in the YAML v0.107.80 and v1.0.1
# each saved over the plan in the namespace CI: a persistent client's upstreams_cache_size
CACHE_SIZE_AT = {34: 0, 35: "0B"}


def test_the_release_before_the_pin_and_the_pin_take_the_same_plan(lg):
    """plan() and desired() read no version, and a gateway stays on v0.107.80 (schema 34) until its owner
    runs the upgrade to v1.0.1 (schema 35). Over either file the plan sets the same keys to the same
    values and leaves the schema and the one key the migration changed as the running version wrote
    them, so `tvgw adguard diff` finds nothing after an apply on either."""
    d, planned = desired(lg), {}
    for schema, size in CACHE_SIZE_AT.items():
        client = {"name": S.tv_name, "ids": [S.tv_ip], "upstreams_cache_size": size}
        planned[schema] = adguardcfg.plan(
            {**BASE, "schema_version": schema, "clients": {"persistent": [client]}}, d
        )
        assert planned[schema]["schema_version"] == schema
        assert adguardcfg.changes(planned[schema], adguardcfg.plan(planned[schema], d)) == []
    assert adguardcfg.changes(planned[34], planned[35]) == [
        "clients.persistent.0.upstreams_cache_size: 0 -> '0B'"
    ]


def test_apply_refuses_a_newer_schema_before_the_service_is_touched(tmp_path, lg):
    path = tmp_path / "AdGuardHome.yaml"
    path.write_text(yaml.safe_dump({**BASE, "schema_version": 36}), encoding="utf-8")
    calls: list = []
    with pytest.raises(RuntimeError, match="above 35"):
        adguardcfg.apply(
            str(path), desired(lg), control=lambda *a: calls.append(a), check=lambda p: (True, "")
        )
    assert calls == [] and not list(tmp_path.glob("*.bak-*"))


# ---- the restart guard --------------------------------------------------------------------------


def test_the_guard_defers_only_on_a_down_upstream():
    adguardcfg.restart_guard("us.example.com", state=lambda n: "up")
    adguardcfg.restart_guard("us.example.com", state=lambda n: "unknown")  # AdGuard may be the problem
    with pytest.raises(adguardcfg.Deferred, match=r"^deferred: upstream down") as e:
        adguardcfg.restart_guard("us.example.com", state=lambda n: "down")
    assert isinstance(e.value, RuntimeError)  # every caller that handles a refused apply handles this


def asking_the_planned_upstreams(lg) -> dict:
    """BASE with the upstreams the plan names: the guard's deferral holds only for those (resolver)."""
    return {**BASE, "dns": {**BASE["dns"], "upstream_dns": list(desired(lg).upstreams)}}


def test_a_deferred_apply_changes_nothing_and_restarts_nothing(tmp_path, lg):
    path = tmp_path / "AdGuardHome.yaml"
    path.write_text(yaml.safe_dump(asking_the_planned_upstreams(lg)), encoding="utf-8")
    before = path.read_text(encoding="utf-8")
    calls: list = []

    def down():
        raise adguardcfg.Deferred("deferred: upstream down (test)")

    with pytest.raises(adguardcfg.Deferred):
        adguardcfg.apply(
            str(path), desired(lg), control=lambda *a: calls.append(a), check=lambda p: (True, ""), guard=down
        )
    assert calls == [] and path.read_text(encoding="utf-8") == before
    assert not list(tmp_path.glob("*.bak-*")) and not list(tmp_path.glob(".AdGuardHome.*"))


def down():
    raise adguardcfg.Deferred("deferred: upstream down (test)")


def drifted_apply(tmp_path, lg, yaml_dns: dict, direct):
    """apply() on a YAML whose dns is `yaml_dns`, with the guard deferring and `direct` as the direct
    test of the planned upstreams: (changes or the Deferred raised, the systemctl calls, the YAML after)."""
    path = tmp_path / "AdGuardHome.yaml"
    path.write_text(yaml.safe_dump({**BASE, "dns": yaml_dns}), encoding="utf-8")
    before = path.read_text(encoding="utf-8")
    calls: list = []
    asked: list = []

    def test(d):
        asked.append(tuple(d.upstreams))
        return direct

    try:
        got = adguardcfg.apply(
            str(path),
            desired(lg),
            control=lambda *a: calls.append(a),
            check=lambda p: (True, ""),
            ready=lambda: True,
            guard=down,
            direct=test,
        )
    except adguardcfg.Deferred as e:
        got = e
    return got, calls, before, path.read_text(encoding="utf-8"), asked


def test_drift_with_the_planned_upstreams_answering_goes_past_the_guard_and_repairs(tmp_path, lg, capsys):
    """(resolver) The guard keeps a working config's cache through an outage. AdGuard asking upstreams
    the settings do not name (a resolver change cut short, a hand edit) while the planned ones answer
    a direct test from here is not that: the apply goes on, behind the readiness wait."""
    got, calls, _, after, asked = drifted_apply(tmp_path, lg, BASE["dns"], direct=True)
    assert any(c.startswith("dns.upstream_dns") for c in got) and ("start", "AdGuardHome") in calls
    assert adguardcfg.upstreams_of(yaml.safe_load(after)) == list(desired(lg).upstreams)
    assert asked == [desired(lg).upstreams]
    assert "the ones the settings name answer from here: applying them" in capsys.readouterr().err


def test_drift_in_an_outage_defers_and_restarts_nothing(tmp_path, lg):
    """The review's blocker: with the internet or the tunnel down the planned upstreams do not answer
    either, and a restart would empty the optimistic cache the TV lives on. The deferral holds."""
    got, calls, before, after, asked = drifted_apply(tmp_path, lg, BASE["dns"], direct=False)
    assert isinstance(got, adguardcfg.Deferred) and calls == [] and after == before and asked
    assert not list(tmp_path.glob("*.bak-*")) and not list(tmp_path.glob(".AdGuardHome.*"))


@pytest.mark.parametrize(
    "cosmetic",
    [
        ["https://1.0.0.1/dns-query", "https://1.1.1.1/dns-query"],  # the other order
        ["https://1.1.1.1:443/dns-query", "https://1.0.0.1/dns-query/"],  # the default port, a slash
        ["# Cloudflare", "HTTPS://1.1.1.1/dns-query", "https://1.0.0.1/dns-query", ""],  # a comment, case
    ],
    ids=["order", "port-and-slash", "comment-and-case"],
)
def test_a_list_that_differs_only_in_form_is_no_drift(tmp_path, lg, cosmetic):
    """Drift is a different set of servers, not a different way of writing them: the deferral holds, and
    the direct test is not even asked."""
    got, calls, _, _, asked = drifted_apply(tmp_path, lg, {"upstream_dns": cosmetic}, direct=True)
    assert isinstance(got, adguardcfg.Deferred) and calls == [] and asked == []


def test_a_missing_list_is_drift_and_the_direct_test_decides(tmp_path, lg):
    got, calls, _, _, _ = drifted_apply(tmp_path, lg, {}, direct=False)
    assert isinstance(got, adguardcfg.Deferred) and calls == []
    got, calls, _, _, _ = drifted_apply(tmp_path, lg, {}, direct=True)
    assert ("start", "AdGuardHome") in calls


@pytest.mark.parametrize(
    ("a", "b", "same"),
    [
        (["1.1.1.1"], ["udp://1.1.1.1:53"], True),
        (["tls://1.1.1.1"], ["tls://1.1.1.1:853"], True),
        (["https://1.1.1.1/dns-query"], ["https://1.1.1.1:8443/dns-query"], False),
        (["https://1.1.1.1/dns-query"], ["https://1.1.1.1/resolve"], False),
        (["https://1.1.1.1/dns-query"], ["tls://1.1.1.1"], False),
        (None, [], True),
        (None, ["https://1.1.1.1/dns-query"], False),
        (
            ["https://[2606:4700:4700::1111]/dns-query"],
            ["https://[2606:4700:4700::1111]:443/dns-query"],
            True,
        ),
    ],
)
def test_upstream_lists_compare_as_sets_of_servers(a, b, same):
    assert adguardcfg.same_upstreams(a, b) is same and adguardcfg.same_upstreams(b, a) is same


def test_the_default_direct_test_asks_every_planned_upstream_and_stops_at_the_first_that_fails(
    lg, monkeypatch
):
    from tvgw import resolver

    real = resolver.ask_doh
    asked: list = []
    monkeypatch.setattr(resolver, "ask_doh", lambda url, name: asked.append(url) or (False, "no answer"))
    d = desired(lg)
    assert adguardcfg.planned_answer(d) is False and asked == [d.upstreams[0]]
    asked.clear()
    monkeypatch.setattr(resolver, "ask_doh", lambda url, name: asked.append(url) or (True, ""))
    assert adguardcfg.planned_answer(d) is True and asked == list(d.upstreams)
    host_named = dataclasses.replace(d, upstreams=("https://dns.example/dns-query",))
    monkeypatch.setattr(resolver, "ask_doh", real)  # refuses a host name before any network
    assert adguardcfg.planned_answer(host_named) is False  # a host name cannot be asked by address


def test_the_guard_is_not_asked_when_there_is_nothing_to_apply(tmp_path, lg):
    path = tmp_path / "AdGuardHome.yaml"
    path.write_text(adguardcfg.dump_yaml(adguardcfg.plan(BASE, desired(lg))), encoding="utf-8")
    asked: list = []
    assert adguardcfg.apply(str(path), desired(lg), control=None, guard=lambda: asked.append(1)) == []
    assert asked == []


@pytest.mark.parametrize(("timeout", "wait"), [(None, 12.0), ("5s", 7.0), ("1m", 32.0)])
def test_the_default_guard_probes_the_must_allow_name_past_adguards_own_timeout(
    tmp_path, lg, monkeypatch, timeout, wait
):
    """The first probe listens past dns.upstream_timeout (10 s when unset), so the SERVFAIL AdGuard sends
    only after giving up on a silent upstream is still heard; the local name goes along."""
    path = tmp_path / "AdGuardHome.yaml"
    base = asking_the_planned_upstreams(lg)
    dns = {**base["dns"], **({"upstream_timeout": timeout} if timeout else {})}
    path.write_text(yaml.safe_dump({**base, "dns": dns}), encoding="utf-8")
    seen: list = []
    monkeypatch.setattr(adguardcfg, "upstream_state", lambda name, **kw: seen.append((name, kw)) or "down")
    with pytest.raises(adguardcfg.Deferred):
        adguardcfg.apply(str(path), desired(lg), control=lambda *a: None, check=lambda p: (True, ""))
    assert seen == [(next(iter(lg.must_allow)), {"wait": wait, "local": desired(lg).local_name})]
    seen.clear()
    with pytest.raises(adguardcfg.Deferred):  # the CLI's guard for upgrade and service reads the same
        adguardcfg.guard_for(str(path), desired(lg))()
    assert seen == [(next(iter(lg.must_allow)), {"wait": wait, "local": desired(lg).local_name})]


@pytest.mark.parametrize(
    ("text", "secs"),
    [
        ("10s", 10.0),
        ("1m30s", 90.0),
        ("1.5s", 1.5),
        ("500ms", 0.5),
        ("90d", 7776000.0),
        ("10", None),
        ("", None),
    ],
)
def test_durations_read_the_way_adguard_writes_them(text, secs):
    assert adguardcfg.duration_seconds(text) == secs


def responder(flags: int, delay: float = 0.0, probes: bool = True, others: bool = True):
    """A UDP server on 127.0.0.1 answering every question with these header flags after `delay` seconds,
    the guard's probes only when `probes` and any other name only when `others`; (port, stop, seen)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(0.2)
    stop, seen = threading.Event(), []

    def answer(q, peer):
        with contextlib.suppress(OSError):
            sock.sendto(q[:2] + struct.pack(">HHHHH", flags, 1, 0, 0, 0) + q[12:], peer)

    def serve():
        while not stop.is_set():
            try:
                q, peer = sock.recvfrom(512)
            except TimeoutError:
                continue
            seen.append(q)
            if probes if b"tvgw-probe-" in q else others:
                threading.Timer(delay, answer, (q, peer)).start()
        stop.wait(delay + 0.5)
        sock.close()

    threading.Thread(target=serve, daemon=True).start()
    return sock.getsockname()[1], stop, seen


@pytest.mark.parametrize(("flags", "state"), [(0x8182, "down"), (0x8183, "up"), (0x8180, "up")])
def test_upstream_state_reads_the_rcode_of_a_fresh_label(flags, state):
    port, stop, seen = responder(flags)
    try:
        assert adguardcfg.upstream_state("us.example.com", port=port, tries=2) == state
    finally:
        stop.set()
    # a label the cache cannot hold: new on every try, under the must-allow name
    labels = [q[13 : 13 + q[12]].decode() for q in seen]
    assert all(re.fullmatch(r"tvgw-probe-[0-9a-f]{8}", x) for x in labels) and len(set(labels)) == len(labels)
    assert all(b"\x02us\x07example\x03com\x00" in q for q in seen)


def test_a_slow_servfail_is_down():
    """An upstream that drops packets: AdGuard SERVFAILs only after its own upstream timeout (10 s by
    default), long after the 1.5 s the probe used to wait. The first try listens past it."""
    port, stop, _ = responder(0x8182, delay=2.0)
    try:
        assert adguardcfg.upstream_state("us.example.com", port=port, tries=2, wait=3.5) == "down"
    finally:
        stop.set()


def test_silent_probes_while_adguard_answers_its_own_rules_is_down():
    """Upstreams that never answer within the wait (several silent upstreams tried in turn): AdGuard is
    alive, its filter answers a locally blocked name at once, so the silence is the upstreams'."""
    port, stop, seen = responder(0x8180, probes=False)
    try:
        got = adguardcfg.upstream_state(
            "us.example.com", port=port, tries=2, wait=0.5, local="blocked.example"
        )
        assert got == "down"
        assert sum(b"tvgw-probe-" in q for q in seen) == 2 and any(
            b"\x07blocked\x07example\x00" in q for q in seen
        )
    finally:
        stop.set()


def test_upstream_state_is_unknown_without_a_resolver():
    """Silent on the probe and on the local name: AdGuard itself may be broken, and an apply the cure."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    assert adguardcfg.upstream_state("us.example.com", port=port, tries=1, wait=0.3) == "unknown"
    got = adguardcfg.upstream_state("us.example.com", port=port, tries=1, wait=0.3, local="blocked.example")
    assert got == "unknown"


# ---- upgrade() ----------------------------------------------------------------------------------


def fake_bin(path: Path, text: str) -> Path:
    path.write_text(f"#!/bin/sh\n# {text}\n", encoding="utf-8")
    path.chmod(0o755)
    return path


@pytest.fixture()
def site(tmp_path):
    """A live install (binary and YAML) and a new binary beside it in a download directory."""
    live = tmp_path / "opt"
    live.mkdir()
    exe = fake_bin(live / "AdGuardHome", "old")
    yml = live / "AdGuardHome.yaml"
    yml.write_text(yaml.safe_dump(BASE), encoding="utf-8")
    new = fake_bin(tmp_path / "AdGuardHome.new", "new")
    return exe, yml, new


def run_upgrade(site, **kw):
    exe, yml, new = site
    calls: list = []
    defaults = dict(
        binary=str(exe),
        control=lambda *a: calls.append(a),
        ready=lambda: True,
        check=lambda candidate, bin_: (True, ""),
        verify=lambda: set(),
        guard=lambda: None,
        # (decision 121) the move the pin asks of a gateway: from v0.107.80 to v1.0.1, a major version
        version=lambda path: (1, 0, 1) if "new" in path else (0, 107, 80),
        now=1793020000,
    )
    defaults.update(kw)
    return adguardcfg.upgrade(str(yml), str(new), **defaults), calls


def test_upgrade_checks_then_swaps_with_backups(site):
    exe, yml, new = site
    checked: list = []
    done, calls = run_upgrade(
        site, check=lambda candidate, bin_: checked.append((candidate, bin_)) or (True, "")
    )
    assert "new" in exe.read_text(encoding="utf-8") and os.access(exe, os.X_OK)
    assert calls == [("stop", "AdGuardHome"), ("start", "AdGuardHome")]
    ((candidate, bin_),) = checked
    assert bin_ == str(new) and candidate != str(yml) and not os.path.exists(candidate)  # a copy, gone
    assert done[0] == "binary: v0.107.80 -> v1.0.1"
    (bak,) = exe.parent.glob("AdGuardHome.bak-*")
    assert "old" in bak.read_text(encoding="utf-8") and list(exe.parent.glob("AdGuardHome.yaml.bak-*"))


def test_the_copy_an_upgrade_leaves_takes_it_back_through_the_same_upgrade(site):
    """(pass 4) The rollback docs/how-it-works/adguard.md gives for an upgrade: hand the `.bak` binary it
    left to `tvgw adguard upgrade`. The older binary is at the floor, so the same checks and the same
    swap put it back, and that run leaves a copy of the newer one."""
    exe, yml, _new = site
    versions = {"old": (0, 107, 79), "new": (0, 107, 80)}

    def version(path: str):  # what the binary at `path` reports, by the word fake_bin wrote into it
        return next(
            v for word, v in versions.items() if f"# {word}" in Path(path).read_text(encoding="utf-8")
        )

    done, _ = run_upgrade(site, version=version)
    assert done[0] == "binary: v0.107.79 -> v0.107.80"
    (bak,) = exe.parent.glob("AdGuardHome.bak-*")
    back, calls = run_upgrade((exe, yml, bak), version=version, now=1793020600)
    assert back[0] == "binary: v0.107.80 -> v0.107.79"
    assert calls == [("stop", "AdGuardHome"), ("start", "AdGuardHome")]
    assert "# old" in exe.read_text(encoding="utf-8") and os.access(exe, os.X_OK)
    newer = [b for b in exe.parent.glob("AdGuardHome.bak-*") if "# new" in b.read_text(encoding="utf-8")]
    assert len(newer) == 1  # the copy of the newer binary that run left
    assert bak.exists()  # the copy handed in is copied into place, never moved


@pytest.mark.parametrize(
    ("kw", "message"),
    [
        ({"check": lambda c, b: (False, "unknown field clients.persistent.ids")}, "rejected the live"),
        ({"version": lambda p: (0, 107, 78)}, "below the floor v0.107.79"),
        ({"version": lambda p: None}, "names no version"),
        (
            {"guard": lambda: (_ for _ in ()).throw(adguardcfg.Deferred("deferred: upstream down"))},
            "deferred",
        ),
    ],
)
def test_an_upgrade_refused_before_the_swap_changes_nothing(site, kw, message):
    exe, yml, _ = site
    before = yml.read_text(encoding="utf-8")
    with pytest.raises(RuntimeError, match=message):
        run_upgrade(site, **kw)
    assert "old" in exe.read_text(encoding="utf-8") and yml.read_text(encoding="utf-8") == before
    assert not list(exe.parent.glob("*.bak-*"))


def migrating_to(schema: int):
    """A `--check-config` that passes and migrates the copy it checks to `schema`, as a newer binary does."""

    def check(candidate, bin_):
        Path(candidate).write_text(yaml.safe_dump({**BASE, "schema_version": schema}), encoding="utf-8")
        return True, ""

    return check


def test_a_check_that_migrates_past_the_ceiling_is_refused(site):
    exe, yml, _ = site
    with pytest.raises(RuntimeError, match="above 35"):
        run_upgrade(site, check=migrating_to(36))
    assert (
        "old" in exe.read_text(encoding="utf-8")
        and yaml.safe_load(yml.read_text(encoding="utf-8"))["schema_version"] == 34
    )


def test_a_check_that_migrates_to_the_ceiling_goes_on_to_the_swap(site):
    """(decision 121) v1.0.1's `--check-config` migrates the copy of v0.107.80's file from 34 to 35: within
    the ceiling, so the upgrade goes on; the live file stays as it was until the new binary starts."""
    exe, yml, _ = site
    done, _ = run_upgrade(site, check=migrating_to(35))
    assert done[0] == "binary: v0.107.80 -> v1.0.1" and "new" in exe.read_text(encoding="utf-8")
    assert yaml.safe_load(yml.read_text(encoding="utf-8"))["schema_version"] == 34


@pytest.mark.parametrize(
    ("kw", "message"),
    [
        (lambda: {"ready": lambda: False}, "did not answer DNS on the new binary"),
        (
            # made for each run: an iterator made once, at collection, is spent after the first, and
            # mutmut runs the suite more than once in one process
            lambda: {"verify": iter([{"tv_paths"}, {"tv_paths", "resolver_must_allow"}]).__next__},
            "resolver_must_allow",
        ),
    ],
)
def test_a_new_binary_that_does_not_hold_is_rolled_back(site, kw, message):
    exe, yml, _ = site
    before = yml.read_text(encoding="utf-8")

    def started_and_migrated(*a):
        calls.append(a)
        if a[0] == "start" and len(calls) == 2:  # the new binary migrates its YAML at start, 34 to 35
            yml.write_text(yaml.safe_dump({**BASE, "schema_version": 35, "migrated": True}), encoding="utf-8")

    calls: list = []
    with pytest.raises(RuntimeError, match=rf"{message}.*were put back"):
        run_upgrade(site, control=started_and_migrated, **kw())
    assert "old" in exe.read_text(encoding="utf-8") and yml.read_text(encoding="utf-8") == before
    assert calls == [("stop", "AdGuardHome"), ("start", "AdGuardHome")] * 2


def test_a_check_that_already_failed_does_not_block_the_upgrade(site):
    exe, _, _ = site
    run_upgrade(site, verify=lambda: {"tv_paths"})  # failing before and after: not the new binary's doing
    assert "new" in exe.read_text(encoding="utf-8")


def test_upgrade_refuses_the_installed_binary_itself(site):
    exe, yml, _ = site
    with pytest.raises(RuntimeError, match="is the installed binary"):
        adguardcfg.upgrade(str(yml), str(exe), binary=str(exe), version=lambda p: (0, 107, 79))


# ---- the --no-check-update drop-in --------------------------------------------------------------

UNIT = """[Unit]
Description=AdGuard Home: Network-level blocker
ConditionFileIsExecutable=/opt/AdGuardHome/AdGuardHome

[Service]
StartLimitInterval=5
StartLimitBurst=10
ExecStart=/opt/AdGuardHome/AdGuardHome "-s" "run"
WorkingDirectory=/opt/AdGuardHome
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
"""


def test_the_drop_in_resets_execstart_and_repeats_it_with_the_flag():
    text = adguardcfg.dropin_text(UNIT)
    lines = text.splitlines()
    assert lines[1:] == [
        "[Service]",
        "ExecStart=",
        'ExecStart=/opt/AdGuardHome/AdGuardHome "-s" "run" --no-check-update',
    ]
    assert adguardcfg.dropin_text(UNIT.replace('"run"', '"run" "--no-check-update"')) is None  # quoted
    assert adguardcfg.dropin_text(UNIT.replace('"run"', '"run" --no-check-update')) is None
    assert adguardcfg.dropin_text(UNIT.replace("ExecStart=", "ExecStart=x\nExecStart=", 1)) is None
    assert adguardcfg.dropin_text("[Service]\nRestart=always\n") is None


@pytest.mark.parametrize(
    "unit",
    [UNIT.replace("ExecStart=", "ExecStart=/bin/true\nExecStart=", 1), "[Service]\nRestart=always\n"],
)
def test_ensure_service_refuses_a_unit_whose_execstart_it_cannot_read(tmp_path, unit):
    """Two ExecStart lines, or none: there is no one command to repeat with the flag, and reporting
    'already runs with' would be a success verify's adguard_pinned contradicts on its next run."""
    fragment, dropin = service_site(tmp_path, unit)
    with pytest.raises(RuntimeError, match=r"cannot read one ExecStart from .*add --no-check-update by hand"):
        adguardcfg.ensure_service(str(fragment), dropin=str(dropin), control=None, lock_dir=str(tmp_path))
    assert not dropin.exists()


def test_a_unit_that_passes_the_flag_itself_needs_no_drop_in(tmp_path):
    fragment, dropin = service_site(tmp_path, UNIT.replace('"run"', '"run" --no-check-update'))
    got = adguardcfg.ensure_service(str(fragment), dropin=str(dropin), control=None, lock_dir=str(tmp_path))
    assert got == "AdGuardHome already runs with --no-check-update" and not dropin.exists()


def service_site(tmp_path, unit=UNIT):
    fragment = tmp_path / "AdGuardHome.service"
    fragment.write_text(unit, encoding="utf-8")
    return fragment, tmp_path / "AdGuardHome.service.d" / "20-tvgw-no-update.conf"


def test_ensure_service_writes_reloads_and_restarts_once(tmp_path):
    fragment, dropin = service_site(tmp_path)
    calls: list = []
    common = dict(
        dropin=str(dropin),
        control=lambda *a: calls.append(a),
        ready=lambda: True,
        effective=lambda: "argv[]=/opt/AdGuardHome/AdGuardHome -s run --no-check-update ;",
        guard=lambda: None,
        lock_dir=str(tmp_path),
        running=lambda: ["/opt/AdGuardHome/AdGuardHome", "-s", "run", "--no-check-update"],
    )
    assert "restarted with --no-check-update" in adguardcfg.ensure_service(str(fragment), **common)
    assert calls == [("daemon-reload",), ("restart", "AdGuardHome")]
    assert dropin.read_text(encoding="utf-8") == adguardcfg.dropin_text(UNIT)
    calls.clear()
    assert adguardcfg.ensure_service(str(fragment), **common).endswith("is in place") and calls == []


def test_a_drop_in_the_running_process_predates_is_restarted_into(tmp_path):
    """The drop-in is right and systemd reloaded, but the restart never happened (killed in between, or
    a drop-in written by hand): the running AdGuard still lacks the flag, so it is restarted once."""
    fragment, dropin = service_site(tmp_path)
    dropin.parent.mkdir()
    dropin.write_text(adguardcfg.dropin_text(UNIT), encoding="utf-8")
    calls: list = []
    got = adguardcfg.ensure_service(
        str(fragment),
        dropin=str(dropin),
        control=lambda *a: calls.append(a),
        ready=lambda: True,
        effective=lambda: "argv[]=/opt/AdGuardHome/AdGuardHome -s run --no-check-update ;",
        guard=lambda: None,
        lock_dir=str(tmp_path),
        running=lambda: ["/opt/AdGuardHome/AdGuardHome", "-s", "run"],
    )
    assert "restarted with" in got and calls == [("daemon-reload",), ("restart", "AdGuardHome")]
    calls.clear()
    stopped = adguardcfg.ensure_service(  # not running: nothing to restart into, and nothing started
        str(fragment),
        dropin=str(dropin),
        control=lambda *a: calls.append(a),
        lock_dir=str(tmp_path),
        running=lambda: None,
    )
    assert stopped.endswith("is in place") and calls == []


def test_ensure_service_waits_for_no_apply_or_upgrade(tmp_path):
    """The hourly re-apply must not stop and start AdGuard while the drop-in's restart is under way."""
    fragment, dropin = service_site(tmp_path)
    held = os.open(tmp_path / ".tvgw-adguard.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(held, fcntl.LOCK_EX)
        with pytest.raises(RuntimeError, match="another tvgw adguard apply or upgrade is running"):
            adguardcfg.ensure_service(
                str(fragment), dropin=str(dropin), control=None, guard=lambda: None, lock_dir=str(tmp_path)
            )
    finally:
        os.close(held)
    assert not dropin.exists()


@pytest.mark.parametrize(
    ("kw", "message", "tail"),
    [
        # failed before any restart: AdGuard still runs as it was, so it keeps its cache
        ({"effective": lambda: "argv[]=/opt/AdGuardHome/AdGuardHome -s run ;"}, "does not show", []),
        ({"ready": lambda: False}, "did not answer DNS", [("restart", "AdGuardHome")]),
    ],
)
def test_ensure_service_puts_the_previous_unit_back_on_failure(tmp_path, kw, message, tail):
    fragment, dropin = service_site(tmp_path)
    dropin.parent.mkdir()
    dropin.write_text("[Service]\n# an older drop-in\n", encoding="utf-8")
    calls: list = []
    args = dict(
        dropin=str(dropin),
        control=lambda *a: calls.append(a),
        ready=lambda: True,
        effective=lambda: "--no-check-update",
        guard=lambda: None,
        lock_dir=str(tmp_path),
    )
    args.update(kw)
    with pytest.raises(RuntimeError, match=rf"{message}.*put back"):
        adguardcfg.ensure_service(str(fragment), **args)
    assert dropin.read_text(encoding="utf-8") == "[Service]\n# an older drop-in\n"
    restarts = [("restart", "AdGuardHome")] if tail else []
    assert calls == [("daemon-reload",), *restarts, ("daemon-reload",), *tail]


def test_ensure_service_with_no_previous_drop_in_removes_its_own_on_failure(tmp_path):
    fragment, dropin = service_site(tmp_path)
    with pytest.raises(RuntimeError, match="put back"):
        adguardcfg.ensure_service(
            str(fragment),
            dropin=str(dropin),
            control=lambda *a: None,
            ready=lambda: False,
            effective=lambda: "--no-check-update",
            guard=lambda: None,
            lock_dir=str(tmp_path),
        )
    assert not dropin.exists()


def test_ensure_service_is_deferred_while_the_upstreams_are_down(tmp_path):
    fragment, dropin = service_site(tmp_path)

    def down():
        raise adguardcfg.Deferred("deferred: upstream down")

    with pytest.raises(adguardcfg.Deferred):
        adguardcfg.ensure_service(
            str(fragment), dropin=str(dropin), control=None, guard=down, lock_dir=str(tmp_path)
        )
    assert not dropin.exists()


# ---- verify: the sentinels and the pinned service -----------------------------------------------


def test_the_sentinels_are_those_of_the_subscribed_lists(lg):
    assert verify.sentinels(lg) == [
        "h4g3z1-native-lgwebos.web.app",
        "h4g3z1-doh.web.app",
        "h4g3z1-pro.web.app",
    ]
    assert verify.sentinels(profile.load("roku")) == ["h4g3z1-doh.web.app", "h4g3z1-pro.web.app"]


def test_a_sentinel_the_profile_names_comes_before_the_table(lg):
    """(profile) A filters entry's own sentinel is used, for a list SENTINELS does not know and over the
    one it does; a list with neither still adds none (design decision 62)."""
    own = profile.from_dict(
        {
            "adguard": {
                "filters": [
                    {
                        "name": "new",
                        "url": "https://lists.example/new.txt",
                        "sentinel": "sentinel.lists.example",
                    },
                    {
                        "name": "pro",
                        "url": "https://x.example/filter_48.txt",
                        "sentinel": "pro.lists.example",
                    },
                    {
                        "name": "dup",
                        "url": "https://y.example/filter_48.txt",
                        "sentinel": "pro.lists.example",
                    },
                    {"name": "none", "url": "https://lists.example/unknown.txt"},
                ]
            }
        }
    )
    assert verify.sentinels(own) == ["sentinel.lists.example", "pro.lists.example"]
    assert verify.sentinels(lg) == [
        "h4g3z1-native-lgwebos.web.app",
        "h4g3z1-doh.web.app",
        "h4g3z1-pro.web.app",
    ]


def test_a_sentinel_that_resolves_means_a_list_is_not_in_force(lg):
    blocked = {n: ["0.0.0.0"] for n in verify.sentinels(lg)}
    ok = verify.sentinel_check(lg, blocked.get)
    assert ok.ok and ok.detail == "3 lists in force"
    emptied = {**blocked, "h4g3z1-pro.web.app": ["198.51.100.7"], "h4g3z1-doh.web.app": None}
    bad = verify.sentinel_check(lg, emptied.get)
    assert not bad.ok
    # (scrub) the printed detail names no address outside TV_NET; the answer stays in `raw`
    assert bad.detail == (
        "list not in force: h4g3z1-doh.web.app->no answer, h4g3z1-pro.web.app->['<lan address>']"
    )
    assert bad.raw.endswith("h4g3z1-pro.web.app->['198.51.100.7']")


def test_the_service_must_run_with_no_check_update():
    assert verify.no_update_check(lambda cmd: "argv[]=/x -s run --no-check-update ;").ok
    off = verify.no_update_check(lambda cmd: "argv[]=/x -s run ;")
    assert not off.ok and "tvgw adguard service" in off.detail
    assert not verify.no_update_check(lambda cmd: "").ok


def test_the_running_process_must_carry_the_flag_too():
    """A drop-in reloaded but never restarted into: systemd shows the flag, the process lacks it."""
    shows = {"ExecStart": "argv[]=/x -s run --no-check-update ;", "MainPID": "812\n"}

    def run(cmd):
        return shows[cmd[3]]

    old = verify.no_update_check(run, {"/proc/812/cmdline": "/x\0-s\0run\0"}.get)
    assert not old.ok and "pid 812" in old.detail and "tvgw adguard service" in old.detail
    assert verify.no_update_check(run, {"/proc/812/cmdline": "/x\0-s\0run\0--no-check-update\0"}.get).ok
    assert verify.no_update_check(run, lambda path: "").ok  # /proc unreadable: the ExecStart decides
    shows["MainPID"] = "0\n"  # not running: the services check reports that
    assert verify.no_update_check(run, lambda path: "/x\0").ok


def test_the_floor_is_the_one_the_report_set():
    # (decision 121) the ceiling is v1.0.1's schema, the floor stays where the report put it
    assert verify.ADGUARD_MIN == (0, 107, 79) and adguardcfg.SCHEMA_CEILING == 35


# ---- the command line and the installer ---------------------------------------------------------


@pytest.fixture()
def conf_with(gateway, tmp_path, monkeypatch):
    real_load = cli.config.load
    monkeypatch.setattr(
        cli.config, "load", lambda path, **kw: real_load(path, adguard_yaml=gateway.adguard_yaml, **kw)
    )
    return ["--conf", str(tmp_path / "none.conf")]


def test_a_deferred_apply_exits_3_and_says_so(conf_with, monkeypatch, capsys):
    def deferred(*a, **kw):
        raise adguardcfg.Deferred("deferred: upstream down (test)")

    monkeypatch.setattr(adguardcfg, "apply", deferred)
    assert cli.main([*conf_with, "adguard", "apply"]) == cli.DEFERRED_EXIT == 3
    assert "tvgw adguard: deferred: upstream down" in capsys.readouterr().err


def test_apply_refuses_a_newer_schema_from_the_command_line(conf_with, gateway, capsys):
    text = Path(gateway.adguard_yaml).read_text(encoding="utf-8")
    Path(gateway.adguard_yaml).write_text(text + "schema_version: 36\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="schema_version 36, above 35"):
        cli.main([*conf_with, "adguard", "apply"])
    assert cli.main([*conf_with, "adguard", "diff"]) == 1  # diff still reports, with a warning
    assert "warning: " in capsys.readouterr().err
    assert cli.main([*conf_with, "adguard", "apply", "--dry-run"]) == 0  # changes nothing: warns too
    assert "warning: " in capsys.readouterr().err


@pytest.fixture()
def foreign(gateway, tmp_path, monkeypatch):
    """(adguard) The fake gateway's AdGuard Home as a household's: its binary beside the YAML, no marker,
    no TV client among its clients, no dns section (so it listens everywhere), and in its query log
    (conftest's) another client, 192.0.2.33, this morning. The apply itself is recorded, never run."""
    exe = Path(gateway.adguard_yaml).with_name("AdGuardHome")
    exe.write_text("#!/bin/sh\necho 'AdGuard Home, version v0.107.79'\n", encoding="utf-8")
    exe.chmod(0o755)
    monkeypatch.setattr(aghinstall, "MARKER", str(tmp_path / "no-marker"))
    real_load = cli.config.load
    yes = {"adguard_yaml": gateway.adguard_yaml, "adguard_querylog": gateway.adguard_querylog}

    def load(path, **kw):
        return real_load(path, **{**yes, **kw})

    monkeypatch.setattr(cli.config, "load", load)
    applied = []
    monkeypatch.setattr(adguardcfg, "apply", lambda *a, **kw: applied.append(a[0]) or ["one change"])
    return ["--conf", str(tmp_path / "none.conf")], applied, yes


def test_apply_refuses_a_foreign_adguard_that_serves_other_devices_and_changes_nothing(foreign, capsys):
    """H1: install.sh, the postinst and setup all run this apply. On a household's AdGuard Home it would
    have moved the page and replaced the lists of every device; now it says what it found and stops."""
    conf, applied, _ = foreign
    assert cli.main([*conf, "adguard", "apply"]) == cli.TAKEOVER_EXIT == 4
    err = capsys.readouterr().err
    assert (
        "tvgw adguard: AdGuard Home on this computer was not set up by tvgw, and it serves more than the TV:"
        " it answers DNS on every address of this computer, and in the last 7 days it answered 192.0.2.33."
    ) in err
    assert "Nothing was changed." in err and "ADGUARD_TAKE_OVER=yes in /etc/tvgw/tvgw.conf" in err
    assert "--take-over" in err and applied == []


def test_the_owners_yes_takes_it_over_by_the_flag_or_the_setting(foreign, capsys):
    conf, applied, yes = foreign
    assert cli.main([*conf, "adguard", "apply", "--take-over"]) == 0 and len(applied) == 1
    yes["adguard_take_over"] = "yes"
    assert cli.main([*conf, "adguard", "apply"]) == 0 and len(applied) == 2
    assert "serves more than the TV" not in capsys.readouterr().err


def test_diff_and_a_dry_run_say_the_apply_would_refuse_and_change_nothing(foreign, capsys):
    conf, applied, _ = foreign
    assert cli.main([*conf, "adguard", "diff"]) == 1  # drift, as before
    assert "warning: tvgw adguard apply would refuse" in capsys.readouterr().err
    assert cli.main([*conf, "adguard", "apply", "--dry-run"]) == 0
    assert "would refuse" in capsys.readouterr().err and applied == []


def test_a_wide_listen_with_nobody_else_in_the_log_is_taken_over_with_one_line(foreign, tmp_path, capsys):
    """The weak evidence alone, the fresh wizard's every-interface answer with no other device in its
    log: an unattended apply (install.sh, the postinst) takes it over and says so in one line; only
    ADGUARD_TAKE_OVER=no refuses it. A dry run and diff say what the apply would do."""
    conf, applied, yes = foreign
    yes["adguard_querylog"] = str(tmp_path / "empty-querylog.json")  # a fresh wizard has logged nothing
    assert cli.main([*conf, "adguard", "apply"]) == 0 and len(applied) == 1
    err = capsys.readouterr().err
    assert (
        "tvgw adguard: AdGuard Home listens on every address of this computer but served no other device in"
        " the last 7 days: tvgw takes it over; set ADGUARD_TAKE_OVER=no to refuse\n"
    ) in err
    assert "Nothing was changed" not in err
    assert cli.main([*conf, "adguard", "apply", "--dry-run"]) == 0
    assert "note: the apply would take it over" in capsys.readouterr().err and len(applied) == 1
    yes["adguard_take_over"] = "no"
    assert cli.main([*conf, "adguard", "apply"]) == cli.TAKEOVER_EXIT and len(applied) == 1
    err = capsys.readouterr().err
    assert (
        "it may serve more than the TV (it answers DNS on every address of this computer, and its log" in err
    )
    assert "which ADGUARD_TAKE_OVER=no refuses. " in err and "Nothing was changed." in err
    assert cli.main([*conf, "adguard", "apply", "--take-over"]) == 0 and len(applied) == 2


def test_strong_evidence_is_refused_under_ask_and_no_alike(foreign, capsys):
    conf, applied, yes = foreign
    for setting in ("ask", "no"):
        yes["adguard_take_over"] = setting
        assert cli.main([*conf, "adguard", "apply"]) == cli.TAKEOVER_EXIT
        assert "it serves more than the TV" in capsys.readouterr().err
    assert applied == []


def test_take_over_goes_with_apply_alone(foreign, capsys):
    conf, applied, _ = foreign
    assert cli.main([*conf, "adguard", "diff", "--take-over"]) == 2
    assert "adguard diff takes no --take-over" in capsys.readouterr().err and applied == []


def test_allow_and_block_cannot_take_it_over_either(foreign, gateway):
    """`tvgw allow`, `tvgw block` apply through adguardcfg.adguardcfg_apply."""
    _, applied, _ = foreign
    s = dataclasses.replace(gateway, profile="lg-webos")
    with pytest.raises(
        RuntimeError, match=r"not set up by tvgw, and it serves more than the TV.*nothing changed"
    ):
        adguardcfg.adguardcfg_apply(s, profile.load("lg-webos"))
    assert applied == []
    assert adguardcfg.adguardcfg_apply(
        dataclasses.replace(s, adguard_take_over="yes"), profile.load("lg-webos")
    )
    # the weak evidence alone (nobody else in the log): taken over under ask, refused under no
    weak = dataclasses.replace(s, adguard_querylog=str(Path(s.adguard_yaml).with_name("none.json")))
    assert adguardcfg.adguardcfg_apply(weak, profile.load("lg-webos")) and len(applied) == 2
    with pytest.raises(RuntimeError, match="ADGUARD_TAKE_OVER=no refuses it"):
        adguardcfg.adguardcfg_apply(
            dataclasses.replace(weak, adguard_take_over="no"), profile.load("lg-webos")
        )


def test_upgrade_needs_its_binary_and_diff_takes_none(conf_with, capsys):
    assert cli.main([*conf_with, "adguard", "upgrade"]) == 2
    assert cli.main([*conf_with, "adguard", "diff", "/tmp/AdGuardHome"]) == 2
    assert cli.main([*conf_with, "adguard", "service", "/tmp/AdGuardHome"]) == 2
    err = capsys.readouterr().err
    assert err.count("tvgw adguard: error: ") == 3 and "tvgw report" not in err


def test_install_sets_the_service_up_before_the_apply_and_survives_a_deferral():
    text = (ROOT / "deploy" / "install.sh").read_text(encoding="utf-8")
    service, apply_ = (
        text.index("tvgw adguard service || agh_rc=$?"),
        text.index("tvgw adguard apply || agh_rc=$?"),
    )
    assert text.index("workdir.conf") < service < apply_
    tail = text[apply_ : text.index("\tesac\n", apply_)]
    assert "3) echo" in tail and '*) die "tvgw adguard apply failed' in tail
