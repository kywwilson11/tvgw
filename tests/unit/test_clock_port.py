"""(ports) The clock port in tvgw-apply (design decision 71), against the stub commands of test_apply.py.

CLOCK_PORT=profile (the default) builds what the profile's [firewall] ntp says, read through `tvgw profile
--firewall`; any, resolved and none say it outright. any lets UDP 123 through in tv_out, ahead of the
odd-port rules, with a counter (design decision 146); none closes it there, unless that counter, the
retired count's set or the record says the TV sent NTP (within the last 14 days); resolved is held back
on a live gateway (CLOCK_RESOLVED_SUPPORTED=no), and a copy with the line set to yes builds it in the gate's
table beside the in-path filler's set. What the kernel makes of the rules is the namespace tier's
(tests/virtual/test_virtual_clock.py); what the script asks of nft, and what it records, is checked here."""

from __future__ import annotations

import re
import shutil

import pytest
import test_apply
from test_apply import CONF, STUBS, chain, ruleset, run_apply
from test_apply_check import checked, nft_calls, run_check

from tvgw import config, verify

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="tvgw-apply is a bash script")

APPLY = test_apply.APPLY
CLOSE_LOG = 'udp dport 123 limit rate 6/minute log prefix "tvgw-ntp: "'
CLOSE = 'udp dport 123 counter reject comment "clock port: closed, NTP to no server"'
RESOLVED = "clock port: only to an address a lookup returned"
ODD_LOG = 'tcp dport != { 80, 443 } limit rate 6/minute log prefix "tvgw-oddport: "'
OPEN = 'udp dport 123 counter comment "NTP from the TV, let through"'
# nft as test_apply's stub, on a kernel where an older version loaded the retired NTP count (decision 146),
# whose set holds two servers the TV asked
COUNTED = STUBS["nft"].replace(
    'case "$*" in\n',
    'case "$*" in\n"list set inet tvgw_ntp ntp4") printf \'table inet tvgw_ntp {\\n\\tset ntp4 {\\n'
    "\\t\\ttype ipv4_addr\\n\\t\\tsize 1024\\n\\t\\tflags dynamic,timeout\\n\\t\\ttimeout 10d\\n"
    "\\t\\telements = { 203.0.113.10 counter packets 2 bytes 152 expires 9d23h, 203.0.113.53 counter packets 1"
    " bytes 76 expires 9d }\\n\\t}\\n}\\n' ;;\n",
    1,
)


def live(packets: int) -> str:
    """nft as test_apply's stub, whose tv_out (as nft lists it) lets NTP through with a counter that has
    counted `packets`, after a rule whose counter has counted more."""
    listing = (
        "table inet tvgw {\n\tchain tv_out {\n"
        '\t\toifname != "wlan0" counter packets 9 bytes 540 drop comment "only via the chosen uplink"\n'
        f"\t\t{OPEN.replace('counter', f'counter packets {packets} bytes {76 * packets}')}\n"
        "\t}\n}"
    )
    case = f"\"list chain inet tvgw tv_out\")\n\tcat <<'LISTED'\n{listing}\nLISTED\n\t;;\n"
    return STUBS["nft"].replace('case "$*" in\n', 'case "$*" in\n' + case, 1)


def tvgw_says(
    text: str, rc: int = 0, seen: str = "ntp_requests=0\nntp_record=counted\n", seen_rc: int = 0
) -> str:
    """A `tvgw` that answers `profile --firewall` with `text` and `rc`, and `ports --ntp-seen` (the
    record's NTP requests over 14 days) with `seen` and `seen_rc`, and records each call."""
    return (
        '#!/bin/sh\nprintf \'%s\\n\' "$*" >>"$STUB_DIR/tvgw.calls"\n'
        f"if [ \"$1 $2\" = \"ports --ntp-seen\" ]; then printf '%s' '{seen}'; exit {seen_rc}; fi\n"
        f"printf '%s' '{text}'\nexit {rc}\n"
    )


def calls(tmp_path) -> list[str]:
    path = tmp_path / "stub" / "tvgw.calls"
    return path.read_text(encoding="utf-8").splitlines() if path.exists() else []


def applied(tmp_path) -> dict[str, str]:
    return config.parse_conf((tmp_path / "run" / "tvgw" / "settings.applied").read_text(encoding="utf-8"))


def apply_with(tmp_path, monkeypatch, conf: str, tvgw: str | None = None, nft: str | None = None, text=None):
    """The apply with `tvgw` (a stub's body) in place of /usr/local/bin/tvgw, and `nft` in place of the
    stub nft; `text` is a copy of the script."""
    script = (text or APPLY).replace("/usr/local/bin/tvgw", f"{tmp_path}/bin/tvgw")
    monkeypatch.setattr(test_apply, "APPLY", script)
    stubs = {**({"tvgw": tvgw} if tvgw else {}), **({"nft": nft} if nft else {})}
    return run_apply(tmp_path, conf=conf, stubs=stubs)


def supported(text: str = APPLY) -> str:
    assert text.count("\nCLOCK_RESOLVED_SUPPORTED=no\n") == 1
    return text.replace("\nCLOCK_RESOLVED_SUPPORTED=no\n", "\nCLOCK_RESOLVED_SUPPORTED=yes\n")


# ---- the defaults change nothing -------------------------------------------------------------------------


def test_without_the_key_the_port_is_open_and_the_record_says_why(tmp_path):
    out = run_apply(tmp_path)
    assert out.returncode == 0, out.stderr
    tv_out = chain(ruleset(tmp_path), "tv_out")
    assert [line for line in tv_out if "dport 123" in line] == [OPEN]  # (decision 146) let through, counted
    assert tv_out[tv_out.index(OPEN) + 1].startswith(ODD_LOG)
    assert "clock port" not in ruleset(tmp_path)
    got = applied(tmp_path)
    assert (got["CLOCK_PORT"], got["CLOCK_PORT_PROFILE"], got["CLOCK_PORT_USED"]) == (
        "profile",
        "unread",
        "any",
    )
    # no tvgw to ask: the apply says so, and leaves the port as it was before the key existed
    assert "the profile's clock port rule could not be read" in out.stderr


def test_any_and_a_profile_that_says_any_render_byte_for_byte_what_no_key_renders(tmp_path, monkeypatch):
    assert run_apply(tmp_path / "none").returncode == 0
    assert run_apply(tmp_path / "any", conf=CONF + "CLOCK_PORT=any\n").returncode == 0
    out = apply_with(tmp_path / "profile", monkeypatch, CONF, tvgw=tvgw_says("ntp=any\n"))
    assert out.returncode == 0 and "could not be read" not in out.stderr
    scripts = [test_apply.scripts(tmp_path / side) for side in ("none", "any", "profile")]
    assert scripts[0] == scripts[1] == scripts[2]
    assert applied(tmp_path / "profile")["CLOCK_PORT_PROFILE"] == "any"


# ---- none ------------------------------------------------------------------------------------------------


def test_none_closes_the_port_ahead_of_the_odd_port_rules_with_a_count_and_a_sample(tmp_path, monkeypatch):
    out = apply_with(tmp_path, monkeypatch, CONF + "CLOCK_PORT=none\n", tvgw=tvgw_says(""))
    assert out.returncode == 0, out.stderr
    tv_out = chain(ruleset(tmp_path), "tv_out")
    at = tv_out.index(CLOSE)
    assert tv_out[at - 1] == CLOSE_LOG and tv_out[at + 1].startswith(ODD_LOG)
    assert tv_out.index('ip daddr 156.147.69.32 tcp dport 8080 counter log prefix "tvgw-lg8080: " accept '
                        'comment "LG firmware fallback path"') < at  # fmt: skip
    got = applied(tmp_path)
    assert (got["CLOCK_PORT"], got["CLOCK_PORT_PROFILE"], got["CLOCK_PORT_USED"]) == ("none", "", "none")
    # the live counter was asked first, and the retired count's set where an older version left it
    assert {"list chain inet tvgw tv_out", "list set inet tvgw_ntp ntp4"} <= set(nft_calls(tmp_path))
    assert calls(tmp_path) == ["ports --ntp-seen"]  # and the record, which a reboot keeps
    assert verify.apply_settings(CONF + "CLOCK_PORT=none\n")["CLOCK_PORT"] == "none"


def test_none_is_decided_before_the_confirmation_arms_its_timer():
    """The Python a narrowing starts (the profile, the record) costs the restore timer none of its margin."""
    confirm = APPLY.index("# ---- (probe) begin: APPLY_CONFIRM")
    assert APPLY.index("clock_said=$(tvgw_says ntp profile --firewall)") < confirm
    assert APPLY.index("clock_stored=$(tvgw_says ntp_requests ports --ntp-seen)") < confirm
    assert confirm < APPLY.index("confirm_arm || echo")


@pytest.mark.parametrize(
    ("nft", "said"),
    [
        (live(3), "the TV sent 3 NTP request(s) since the last apply"),
        (COUNTED, "the TV sent NTP to 2 server(s) in the last 10 days"),
    ],
    ids=["the open rule's counter", "the retired count's set"],
)
def test_none_stays_open_while_the_kernel_shows_the_tvs_ntp(tmp_path, monkeypatch, nft, said):
    """The TV sent NTP since the last apply, which only the open rule's counter shows until the next
    record (design decision 146), or within the ten days of the retired count's set, which a kernel an
    older version loaded keeps until this apply takes the table away: closing the port would cut the TV's
    clock off, so the apply builds it open, says so, and records that it did."""
    out = apply_with(tmp_path, monkeypatch, CONF + "CLOCK_PORT=none\n", tvgw=tvgw_says(""), nft=nft)
    assert out.returncode == 0, out.stderr
    assert "clock port" not in ruleset(tmp_path) and OPEN in ruleset(tmp_path)
    assert "the clock port stays open" in out.stderr and said in out.stderr
    assert applied(tmp_path)["CLOCK_PORT_USED"] == "any"


def test_none_closes_the_port_when_the_open_rules_counter_shows_no_ntp(tmp_path, monkeypatch):
    out = apply_with(tmp_path, monkeypatch, CONF + "CLOCK_PORT=none\n", tvgw=tvgw_says(""), nft=live(0))
    assert out.returncode == 0, out.stderr
    assert CLOSE in ruleset(tmp_path) and OPEN not in ruleset(tmp_path) and "stays open" not in out.stderr


@pytest.mark.parametrize(
    ("seen", "seen_rc", "said"),
    [
        # the kernel's count was emptied by a reboot; the store still holds the TV's NTP of yesterday
        ("ntp_requests=3\nntp_record=counted\n", 0, "the gateway's record holds 3 NTP request(s)"),
        ("cannot open /var/lib/tvgw/tvgw.db\n", 1, "could not be read"),  # a store that would not open
        ("ntp_requests=many\n", 0, "could not be read"),
        (None, 0, "could not be read"),  # no tvgw at all
    ],
)
def test_none_stays_open_while_the_record_holds_ntp_or_cannot_be_read(
    tmp_path, monkeypatch, seen, seen_rc, said
):
    tvgw = tvgw_says("", seen=seen, seen_rc=seen_rc) if seen is not None else None
    out = apply_with(tmp_path, monkeypatch, CONF + "CLOCK_PORT=none\n", tvgw=tvgw)
    assert out.returncode == 0, out.stderr
    assert "clock port" not in ruleset(tmp_path)
    assert "the clock port stays open" in out.stderr and said in out.stderr
    assert applied(tmp_path)["CLOCK_PORT_USED"] == "any"


@pytest.mark.parametrize(("port", "twinned"), [("none", ["udp dport 123 reject"]), ("any", [])])
def test_the_probes_twin_carries_the_clock_port_and_not_its_count(tmp_path, monkeypatch, port, twinned):
    """The closed port's refusal has its twin; (decision 146) the open port's rule only counts, so the twin
    has no copy of it, and the probe's NTP meets the rules it met before the count existed."""
    conf = CONF + f"CLOCK_PORT={port}\nTV_PROBE=on\n"
    out = apply_with(tmp_path, monkeypatch, conf, tvgw=tvgw_says(""))
    assert out.returncode == 0, out.stderr
    loaded = test_apply.scripts(tmp_path)[0]
    assert re.findall(r"^add rule inet tvgw probe_out (udp dport 123 .*)$", loaded, re.M) == twinned
    twin = "".join(ln for ln in loaded.splitlines(True) if " probe_" in ln)
    assert "tvgw-ntp" not in twin and "NTP from the TV" not in twin


def test_the_check_renders_none_without_asking_the_live_count(tmp_path):
    out = run_check(tmp_path, conf=CONF + "CLOCK_PORT=none\n")  # and no tvgw here to read a record with
    assert out.returncode == 0, out.stderr
    assert CLOSE in checked(tmp_path)[0] and "stays open" not in out.stderr
    assert not [c for c in nft_calls(tmp_path) if c.startswith(("list set", "list chain"))]


# ---- the profile -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("said", "rc", "profile", "used"),
    [
        ("ntp=none\n", 0, "none", "none"),
        ("ntp=any\n", 0, "any", "any"),
        ("ntp=resolved\n", 0, "resolved", "any"),  # held back on a live gateway
        ("ntp=sideways\n", 0, "unread", "any"),
        ("", 0, "unread", "any"),
        ("ntp=none\n", 1, "unread", "any"),  # a tvgw that fails is no answer, whatever it printed
        ("tvgw: settings file refused\n", 1, "unread", "any"),
    ],
)
def test_profile_builds_what_the_profile_says_and_any_when_it_cannot_be_read(
    tmp_path, monkeypatch, said, rc, profile, used
):
    out = apply_with(tmp_path, monkeypatch, CONF, tvgw=tvgw_says(said, rc))
    assert out.returncode == 0, out.stderr
    got = applied(tmp_path)
    assert (got["CLOCK_PORT_PROFILE"], got["CLOCK_PORT_USED"]) == (profile, used)
    assert (CLOSE in ruleset(tmp_path)) == (used == "none")
    assert ("could not be read" in out.stderr) == (profile == "unread")
    # the record is asked only when the profile closes the port
    assert calls(tmp_path) == ["profile --firewall", *(["ports --ntp-seen"] if profile == "none" else [])]


def test_a_key_that_says_otherwise_never_asks_the_profile(tmp_path, monkeypatch):
    out = apply_with(tmp_path, monkeypatch, CONF + "CLOCK_PORT=any\n", tvgw=tvgw_says("ntp=none\n"))
    assert out.returncode == 0 and not (tmp_path / "stub" / "tvgw.calls").exists()
    assert "clock port" not in ruleset(tmp_path)


# ---- resolved --------------------------------------------------------------------------------------------


def test_resolved_is_held_back_on_a_live_gateway(tmp_path):
    out = run_apply(tmp_path, conf=CONF + "CLOCK_PORT=resolved\nDNSGATE_FILL=inpath\n")
    assert out.returncode == 0, out.stderr
    assert "not supported on a live gateway yet" in out.stderr
    assert (
        RESOLVED not in "".join(test_apply.scripts(tmp_path))
        and applied(tmp_path)["CLOCK_PORT_USED"] == "any"
    )


def test_where_resolved_is_supported_it_reads_both_sets_and_keeps_a_server_while_it_is_asked(
    tmp_path, monkeypatch
):
    out = apply_with(
        tmp_path, monkeypatch, CONF + "CLOCK_PORT=resolved\nDNSGATE_FILL=inpath\n", text=supported()
    )
    assert out.returncode == 0, out.stderr
    last = test_apply.scripts(tmp_path)[-1]  # the last load: after the in-path block that makes its set
    # it stands on its own, as --check hands it to nft -c alone: the table and both sets named again,
    # exactly as the gate's load and the in-path load write them, so the add changes nothing that is there
    gate_set = "add set inet tvgw_gate resolved4 { type ipv4_addr; flags timeout; size 65536; }"
    inpath_set = "add set inet tvgw_gate resolved4_inpath { type ipv4_addr; flags timeout; size 65536; }"
    assert last.startswith(f"add table inet tvgw_gate\n{gate_set}\n{inpath_set}\n")
    assert APPLY.count(gate_set) == APPLY.count(inpath_set) == 2  # the load that makes each, and this one
    assert "add set inet tvgw_gate ntp_ok4 { type ipv4_addr; flags dynamic, timeout; timeout 10d;" in last
    assert (
        "add chain inet tvgw_gate clock { type filter hook forward priority filter - 3; policy accept; }"
        in last
    )
    rules = [ln for ln in last.splitlines() if ln.startswith("add rule inet tvgw_gate clock ")]
    assert len(rules) == 5 and all('iifname "eth0" ip saddr 10.10.10.0/24 udp dport 123 ' in r for r in rules)
    assert rules[-1].endswith(
        f'ip daddr != @ntp_ok4 ip daddr != @resolved4 ip daddr != @resolved4_inpath counter reject comment "{RESOLVED}"'
    )
    assert "update @ntp_ok4 { ip daddr }" in rules[2] and "@ntp_ok4" in rules[2].split("update")[0]
    assert "clock port" not in ruleset(tmp_path)  # nothing in tv_out: the probe's port does not see it
    assert applied(tmp_path)["CLOCK_PORT_USED"] == "resolved"


@pytest.mark.parametrize("conf", ["DNSGATE_FILL=passive\n", "DNSGATE=off\nDNSGATE_FILL=inpath\n"])
def test_resolved_without_the_in_path_set_falls_back_to_any(tmp_path, monkeypatch, conf):
    out = apply_with(tmp_path, monkeypatch, CONF + "CLOCK_PORT=resolved\n" + conf, text=supported())
    assert out.returncode == 0, out.stderr
    assert "needs DNSGATE=count and DNSGATE_FILL=inpath" in out.stderr
    assert (
        RESOLVED not in "".join(test_apply.scripts(tmp_path))
        and applied(tmp_path)["CLOCK_PORT_USED"] == "any"
    )


def test_leaving_resolved_takes_its_chain_and_its_set_while_the_queue_is_quiet(tmp_path, monkeypatch):
    """The stub says an earlier apply left the in-path half and the clock chain: an apply that no longer
    builds resolved takes the chain (a hook) once the queue is quiet, flushed and deleted in one
    transaction, and its set. (inplace) One that builds resolved again keeps both, its servers admitted,
    and the clock load replaces the chain's rules in place, so the queue stays live (decision 110)."""
    run_apply(tmp_path / "any", conf=CONF + "DNSGATE_FILL=inpath\n")
    calls = nft_calls(tmp_path / "any")
    gone = calls.index("flush chain inet tvgw_gate clock; delete chain inet tvgw_gate clock")
    # the set is listed, and deleted where it stands, as the stub says it does
    assert calls[gone + 1 : gone + 3] == [
        "-t list set inet tvgw_gate ntp_ok4",
        "delete set inet tvgw_gate ntp_ok4",
    ] and gone > calls.index("delete chain inet tvgw_gate answers")
    assert gone < calls.index("-f -")
    apply_with(
        tmp_path / "again", monkeypatch, CONF + "CLOCK_PORT=resolved\nDNSGATE_FILL=inpath\n", text=supported()
    )
    again = nft_calls(tmp_path / "again")
    assert not [c for c in again if c.startswith("flush chain inet tvgw_gate") or c.startswith("delete ")]


def test_a_set_that_is_not_there_is_not_asked_to_go(tmp_path):
    """Only a narrowed clock port makes ntp_ok4, so where the in-path half stands every apply asked the kernel
    to delete a set it did not hold, and a delete the kernel refuses holds nf_tables' lock while it is undone,
    the in-path filler's additions waiting. The set is listed first, and nothing is asked where it is not."""
    absent = STUBS["nft"].replace(
        'case "$*" in\n', 'case "$*" in\n"-t list set inet tvgw_gate ntp_ok4") exit 1 ;;\n', 1
    )
    assert run_apply(tmp_path, conf=CONF + "DNSGATE_FILL=inpath\n", stubs={"nft": absent}).returncode == 0
    calls = nft_calls(tmp_path)
    assert "-t list set inet tvgw_gate ntp_ok4" in calls and "delete set inet tvgw_gate ntp_ok4" not in calls


# ---- the switch itself -----------------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["None", "closed", "yes", "PROFILE"])
def test_a_near_miss_stops_the_apply_before_anything_is_loaded(tmp_path, value):
    out = run_apply(tmp_path, conf=CONF + f"CLOCK_PORT={value}\n")
    assert out.returncode == 1 and "CLOCK_PORT must be profile, any, resolved or none" in out.stderr
    assert test_apply.scripts(tmp_path) == []
    with pytest.raises(ValueError, match="CLOCK_PORT"):
        config.check_conf(CONF + f"CLOCK_PORT={value}\n")


def test_the_key_is_one_verify_compares_and_its_records_are_not():
    assert "CLOCK_PORT" in verify.APPLY_KEYS
    assert "CLOCK_PORT_USED" not in verify.APPLY_KEYS and "CLOCK_PORT_PROFILE" not in verify.APPLY_KEYS
    assert config.CHOICES["CLOCK_PORT"][0] == config.Settings().clock_port == "profile"


def test_settings_applied_holds_the_keys_verify_compares_and_the_records_it_declares(tmp_path):
    """(review) A record tvgw-apply writes beside the keys is declared in verify.APPLY_RECORDS, where every
    test that holds the file to the settings leaves it out: an undeclared one would read as a key nobody
    compares, and break every such test."""
    assert run_apply(tmp_path).returncode == 0
    written = config.parse_conf((tmp_path / "run" / "tvgw" / "settings.applied").read_text(encoding="utf-8"))
    assert set(written) == set(verify.APPLY_KEYS) | set(verify.APPLY_RECORDS)
    assert not set(verify.APPLY_KEYS) & set(verify.APPLY_RECORDS)
