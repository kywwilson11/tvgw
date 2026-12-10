"""(cast) The cast door's announcement (design decision 126): the TV's AirPlay record read within bounds,
written as avahi's static service, kept only when it changed; `tvgw cast`'s lines; and verify's check.

The fixture is the shape of the reference TV's answer, with every value made up: an instance name with
brackets and spaces, sixteen TXT strings, one with a comma inside its value."""

import json
import os
import struct
from dataclasses import replace

import pytest

from tvgw import cast, cli, config, dnsmsg, dnsq, verify
from tvgw.config import Settings

TV = "10.10.10.50"
NAME = "[Den] Example TV (2)"
TXT = (
    "acl=0",
    "deviceid=example-0001",
    "features=0x11111111,0x22222",  # a comma inside the value, as the TV's own has
    "flags=0x4",
    "gid=00000000-0000-0000-0000-000000000001",
    "igl=1",
    "gcgl=1",
    "model=ExampleTV,1",
    "protovers=1.1",
    "pi=00000000-0000-0000-0000-000000000002",
    "psi=00000000-0000-0000-0000-000000000003",
    "pk=" + "ab" * 32,
    "srcvers=100.1.0",
    "osvers=1.0",
    "vv=2",
    "fv=p1.0",
)
SERVICE = cast.SERVICE


def labels(*parts: bytes) -> bytes:
    return b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"


def rr(owner: bytes, rtype: int, rdata: bytes) -> bytes:
    return owner + struct.pack(">HHIH", rtype, 0x8001, 4500, len(rdata)) + rdata


def txt_rdata(strings) -> bytes:
    return b"".join(bytes([len(s)]) + s for s in (x.encode() if isinstance(x, str) else x for x in strings))


def srv_rdata(port: int) -> bytes:
    return struct.pack(">HHH", 0, 0, port) + labels(b"example-host", b"local")


def answer(
    name: bytes = NAME.encode(),
    port: int | None = 7000,
    txt=TXT,
    qid: int = 0,
    qtype: int = dnsmsg.TYPE_PTR,
    asked: tuple[bytes, ...] = SERVICE,
) -> bytes:
    """The TV's answer to `asked`: a PTR to the instance (compressed to the question's name), then its SRV
    and TXT in the additional section, each owned by a pointer to the instance in the PTR's data."""
    question = labels(*asked) + struct.pack(">HH", qtype, 1)
    head_len = 12 + len(question)
    records = []
    if qtype == dnsmsg.TYPE_PTR:
        ptr_data = bytes([len(name)]) + name + struct.pack(">H", 0xC000 | 12)
        ptr = rr(struct.pack(">H", 0xC000 | 12), dnsmsg.TYPE_PTR, ptr_data)
        records.append(ptr)
        instance = struct.pack(">H", 0xC000 | (head_len + 2 + 10))
    else:
        instance = struct.pack(">H", 0xC000 | 12)
    if port is not None and qtype in (dnsmsg.TYPE_PTR, dnsmsg.TYPE_SRV):
        records.append(rr(instance, dnsmsg.TYPE_SRV, srv_rdata(port)))
    if txt is not None and qtype in (dnsmsg.TYPE_PTR, dnsmsg.TYPE_TXT):
        records.append(rr(instance, dnsmsg.TYPE_TXT, txt_rdata(txt)))
    an = 1 if qtype == dnsmsg.TYPE_PTR else len(records)
    ar = len(records) - an
    return struct.pack(">HHHHHH", qid, 0x8400, 1, an, 0, ar) + question + b"".join(records)


def replies(*answers):
    """A dnsq.query that hands out `answers` in turn and records what it was asked."""
    asked, left = [], list(answers)

    def query(name, server, timeout, port, qtype, size):
        asked.append((name, server, timeout, port, qtype, size))
        return left.pop(0) if left else None

    query.asked = asked
    return query


RECORD = cast.Record(NAME, 7000, TXT)


# ---- the TV's record ---------------------------------------------------------------------------------
def test_the_tvs_answer_reads_as_its_name_port_and_sixteen_strings_in_order_from_one_question():
    query = replies(answer())
    assert cast.ask(TV, query) == RECORD
    assert query.asked == [(SERVICE, TV, 2.0, 5353, dnsmsg.TYPE_PTR, 9000)]


def test_what_the_first_answer_lacks_is_asked_for_twice_at_most_and_only_of_the_tv():
    instance = (NAME.encode(), *SERVICE)
    query = replies(
        answer(port=None, txt=None),
        answer(qtype=dnsmsg.TYPE_TXT, asked=instance, port=None),
        answer(qtype=dnsmsg.TYPE_SRV, asked=instance, txt=None),
    )
    assert cast.ask(TV, query) == RECORD
    assert [(a[0], a[1], a[4]) for a in query.asked] == [
        (SERVICE, TV, dnsmsg.TYPE_PTR),
        (instance, TV, dnsmsg.TYPE_TXT),
        (instance, TV, dnsmsg.TYPE_SRV),
    ]
    silent = replies(answer(port=None, txt=None))
    assert cast.ask(TV, silent) is None and len(silent.asked) == 2  # the TXT question went unanswered


def test_a_question_by_labels_carries_them_as_they_are():
    asked = dnsq.question((b"[Den] a.b", b"_airplay", b"_tcp", b"local"), dnsmsg.TYPE_TXT, qid=7)
    assert asked[12:] == b"\x09[Den] a.b\x08_airplay\x04_tcp\x05local\x00\x00\x10\x00\x01"
    assert dnsq.question("_airplay._tcp.local", 12, qid=7)[12:] == labels(*SERVICE) + b"\x00\x0c\x00\x01"


@pytest.mark.parametrize(
    ("why", "msg"),
    [
        ("an instance name of 64 bytes", answer(name=b"x" * 64)),
        ("a control character in the name", answer(name=b"Example\x07TV")),
        ("a name that is not UTF-8", answer(name=b"Example \xff TV")),
        ("33 TXT strings", answer(txt=[f"k{i}=v" for i in range(33)])),
        ("more than 1,300 bytes of TXT", answer(txt=["a=" + "x" * 250] * 6)),
        ("a control character in a TXT string", answer(txt=(*TXT[:3], "model=Example\x1bTV"))),
        ("a TXT string that runs past its record", answer().replace(b"\x05acl=0", b"\x30acl=0")),
        ("an SRV port of 0", answer(port=0)),
    ],
)
def test_an_answer_outside_the_bounds_is_no_record(why, msg):
    assert cast.ask(TV, replies(msg, msg, msg)) is None, why


def test_the_bounds_hold_at_their_edges():
    assert cast.ask(TV, replies(answer(name=b"x" * 63))) == replace(RECORD, name="x" * 63)
    many = [f"k{i:02d}=v" for i in range(32)]
    assert cast.ask(TV, replies(answer(txt=many))).txt == tuple(many)
    full = ["a=" + "x" * 253] * 5 + ["b=" + "x" * 23]  # 1,275 + 25 = 1,300 bytes of strings
    assert sum(len(s) for s in full) == 1300
    assert cast.ask(TV, replies(answer(txt=full))).txt == tuple(full)


def test_a_pointer_is_followed_sixteen_times_and_never_forward():
    msg = answer()
    ptr_at = msg.index(struct.pack(">H", 0xC000 | 12), 12 + len(labels(*SERVICE)) + 4 + 2)
    forward = bytearray(msg)
    struct.pack_into(">H", forward, ptr_at, 0xC000 | (len(msg) - 2))  # the PTR's target, pointed forward
    assert cast.ask(TV, replies(bytes(forward))) is None
    loop = bytearray(msg)
    struct.pack_into(">H", loop, ptr_at, 0xC000 | ptr_at)  # to itself
    assert cast.ask(TV, replies(bytes(loop))) is None


@pytest.mark.parametrize("hops", [16, 17])
def test_a_name_reached_through_more_than_sixteen_pointers_is_no_name(hops):
    """A chain of pointers, each to the one before it, then the labels: sixteen are read, seventeen not."""
    msg = bytearray(b"\x00" * 12) + labels(b"a")
    at = 12
    for _ in range(hops):
        msg += struct.pack(">H", 0xC000 | at)
        at = len(msg) - 2
    if hops <= 16:  # the bound itself, not the constant: a larger one fails here
        assert dnsmsg.read_labels(bytes(msg), at, cast.HOPS)[0] == (b"a",)
    else:
        with pytest.raises(dnsmsg.DnsFormatError):
            dnsmsg.read_labels(bytes(msg), at, cast.HOPS)


# ---- the announcement --------------------------------------------------------------------------------
def test_the_announcement_is_avahis_static_service_for_airplay_alone_with_every_value_escaped():
    text = cast.service_file(cast.Record('A & B <"TV">', 7000, ('note=a&b<c>"d"', "x=1,2")))
    assert "<name>A &amp; B &lt;&quot;TV&quot;&gt;</name>" in text
    assert (
        "<txt-record>note=a&amp;b&lt;c&gt;&quot;d&quot;</txt-record>\n    <txt-record>x=1,2</txt-record>"
        in text
    )
    assert text.count("<service ") == 1 and '<service protocol="ipv4">' in text
    assert "<type>_airplay._tcp</type>" in text and "<port>7000</port>" in text
    assert "host-name" not in text and "_hap" not in text and "_display" not in text
    full = cast.service_file(RECORD)
    assert [line.strip()[12:-13] for line in full.splitlines() if "<txt-record>" in line] == list(TXT)


def paths(tmp_path):
    return str(tmp_path / "cast" / "record.json"), str(tmp_path / "services" / "tvgw-cast.service")


def test_a_refresh_keeps_the_record_and_writes_the_announcement_then_writes_nothing_for_the_same(
    tmp_path, monkeypatch
):
    record, announcement = paths(tmp_path)
    for d in ("cast", "services"):
        (tmp_path / d).mkdir()
    done = cast.refresh(TV, record, announcement, ask=lambda ip: RECORD, now=lambda: 1000.0)
    assert done.wrote and done.line() == f'The TV answered as "{NAME}". Your home network can see it now.'
    assert json.loads((tmp_path / "cast" / "record.json").read_text(encoding="utf-8")) == {
        "name": NAME,
        "port": 7000,
        "txt": list(TXT),
        "read": 1000.0,
    }
    assert os.stat(record).st_mode & 0o777 == 0o600 and os.stat(announcement).st_mode & 0o777 == 0o644
    assert (tmp_path / "services" / "tvgw-cast.service").read_text(encoding="utf-8") == cast.service_file(
        RECORD
    )
    writes = []
    monkeypatch.setattr(cast.durable, "replace", lambda *a, **k: writes.append(a))
    again = cast.refresh(TV, record, announcement, ask=lambda ip: RECORD, now=lambda: 5000.0)
    assert not again.wrote and writes == [] and again.line() == done.line()
    other = cast.refresh(
        TV, record, announcement, ask=lambda ip: replace(RECORD, name="Other"), now=lambda: 9.0
    )
    assert other.wrote and len(writes) == 2


@pytest.mark.parametrize(
    ("found", "line"),
    [
        (None, "The TV did not answer. Is it on, and is AirPlay switched on in its settings?"),
        (replace(RECORD, port=7100), "The TV's AirPlay port is 7100, not 7000: nothing is announced."),
    ],
)
def test_no_answer_or_another_port_keeps_what_is_there(tmp_path, found, line):
    record, announcement = paths(tmp_path)
    done = cast.refresh(TV, record, announcement, ask=lambda ip: found)
    assert not done.wrote and done.line() == line
    assert not (tmp_path / "cast").exists() and not (tmp_path / "services").exists()


def test_the_three_lines_of_tvgw_cast(tmp_path):
    record, _ = paths(tmp_path)
    assert cast.status_line(False, record) == (
        "Casting is off: nothing on your home network can reach the TV. To switch it on, set CAST=airplay"
        " in /etc/tvgw/tvgw.conf and run the installer again."
    )
    assert cast.status_line(True, record) == (
        "Casting is on, but the TV has not given its AirPlay record yet. It is asked every hour; with the"
        " TV on, run: sudo tvgw cast --refresh"
    )
    (tmp_path / "cast").mkdir()
    (tmp_path / "cast" / "record.json").write_text(
        json.dumps({"name": NAME, "port": 7000, "txt": list(TXT), "read": 1_700_000_000.0}), encoding="utf-8"
    )
    assert cast.status_line(True, record) == (
        f'Casting is on. Your home network sees the TV as "{NAME}". Its AirPlay record was read from the TV'
        " on 2023-11-14 at 16:13."  # the suite's fixed zone, America/Chicago
    )


def test_the_command_is_roots_and_refreshes_only_where_the_door_is_open(monkeypatch, capsys):
    asked = []
    monkeypatch.setattr(cast, "refresh", lambda ip: asked.append(ip) or cast.Refreshed(None, False))
    args = cli.build_parser().parse_args(["cast", "--refresh"])
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert cli.cmd_cast(args, Settings(cast="airplay", tv_ip=TV), None) == 2
    assert "run it with sudo" in capsys.readouterr().out and asked == []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert cli.cmd_cast(args, Settings(cast="off", tv_ip=TV), None) == 0
    assert capsys.readouterr().out.startswith("Casting is off:") and asked == []
    assert cli.cmd_cast(args, Settings(cast="airplay", tv_ip=TV), None) == 0
    assert (
        capsys.readouterr().out
        == "The TV did not answer. Is it on, and is AirPlay switched on in its settings?\n"
    )
    assert asked == [TV]


# ---- the setting ------------------------------------------------------------------------------------
def test_the_setting_is_off_unless_said_and_never_over_the_tunnel(tmp_path):
    conf = tmp_path / "tvgw.conf"
    conf.write_text("", encoding="utf-8")
    assert config.load(conf).cast == "off" and config.CHOICES["CAST"][0] == "off"
    conf.write_text("CAST=airplay\n", encoding="utf-8")
    assert config.load(conf).cast == "airplay"
    conf.write_text("CAST=airplay\nUPLINK=vpn\n", encoding="utf-8")
    with pytest.raises(
        ValueError, match="CAST=airplay needs UPLINK=direct: with the TV's traffic in the tunnel"
    ):
        config.load(conf)
    conf.write_text("CAST=yes\n", encoding="utf-8")
    with pytest.raises(ValueError, match="CAST='yes'"):
        config.load(conf)


# ---- verify -----------------------------------------------------------------------------------------
def states(avahi: str = "active"):
    return lambda cmd: avahi if cmd == ["systemctl", "is-active", verify.CAST_UNIT] else ""


def kept(tmp_path, read: float = 1000.0, announced: str | None = None):
    record, announcement = paths(tmp_path)
    for d in ("cast", "services"):
        (tmp_path / d).mkdir(exist_ok=True)
    doc = {"name": NAME, "port": 7000, "txt": list(TXT), "read": read}
    (tmp_path / "cast" / "record.json").write_text(json.dumps(doc), encoding="utf-8")
    (tmp_path / "services" / "tvgw-cast.service").write_text(
        cast.service_file(RECORD) if announced is None else announced, encoding="utf-8"
    )
    return record, announcement


def test_the_check_says_what_is_announced_and_when_the_record_was_read(tmp_path):
    record, announcement = kept(tmp_path)
    c = verify.cast_check(states(), 1000.0 + 3 * 3600, record, announcement)
    assert (c.ok, c.warn, c.detail) == (
        True,
        False,
        f'announcing "{NAME}"; the TV\'s record read 3 hours ago',
    )


@pytest.mark.parametrize(
    ("setup", "avahi", "detail"),
    [
        (
            "none",
            "active",
            "the TV has not given its AirPlay record yet (with the TV on: sudo tvgw cast --refresh)",
        ),
        ("kept", "inactive", "avahi-daemon is not running, so nothing announces the TV on the home network"),
        ("stale", "active", "the announcement is not the TV's last record (sudo tvgw cast --refresh)"),
    ],
)
def test_each_finding_is_held_at_a_warning_while_the_check_is_new(tmp_path, setup, avahi, detail):
    record, announcement = paths(tmp_path)
    if setup != "none":
        record, announcement = kept(tmp_path, announced=None if setup == "kept" else "<service-group/>\n")
    c = verify.cast_check(states(avahi), 2000.0, record, announcement)
    assert (c.ok, c.warn, c.detail) == (True, True, detail + verify.HELD) and c.held
    assert verify.FAIL_AFTER["cast"] == verify.FAIL and "cast" not in verify.PROMOTED


def test_only_a_gateway_with_the_door_open_has_the_check_and_the_rest_reads_the_same(lg, monkeypatch):
    monkeypatch.setattr(verify, "cast_check", lambda run, now: verify.Check("cast", True, "stub"))
    runs = {}
    for value in ("off", "airplay"):
        r = verify.check(
            Settings(cast=value),
            lg,
            run=lambda c: "",
            read=lambda p: "",
            mtime=lambda p: None,
            resolve=lambda n: None,
        )
        runs[value] = [(c.name, c.ok, c.detail, c.warn) for c in r.checks]
    assert "cast" not in [name for name, *_ in runs["off"]]
    assert [row for row in runs["airplay"] if row[0] != "cast"] == runs["off"]
    assert ("cast", True, "stub", False) in runs["airplay"]


def test_the_listings_verify_compares_leave_out_the_devices_casting_now():
    listing = (
        "table inet tvgw_guard {\n\tset cast_peers {\n\t\ttype ipv4_addr\n\t\tflags dynamic,timeout\n"
        "\t\telements = { 192.0.2.7 timeout 1m expires 30s }\n\t}\n\tchain forward {\n\t}\n}\n"
    )
    assert cast.without_peers(listing) == listing.replace(
        "\t\telements = { 192.0.2.7 timeout 1m expires 30s }\n", ""
    )
    other = (
        "table inet tvgw {\n\tset lan4 {\n\t\telements = { 10.0.0.0/8,\n\t\t\t     172.16.0.0/12 }\n\t}\n}\n"
    )
    assert cast.without_peers(other) == other
