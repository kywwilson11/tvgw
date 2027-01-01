"""(namebound) The live name count, stage 2 of design decision 70, without a kernel: the NFLOG messages, what it
reads out of a copied answer and a copied hello, the memory and its bounds, each class counted once per
connection, the losses it cannot see past, its first memory from the query log, the loop, the brief's line
and verify's check. The property under all of them: no bytes make it raise, and nothing it does can hold or
change a packet, since it only ever reads copies.

The kernel's half (the table's rules, the copies, their order on one socket) is tests/virtual's."""

import dataclasses
import errno
import io
import json
import random
import re
import shutil
import socket
import struct
import subprocess
import sys

import pytest
import test_apply
from conftest import NOW, ROOT, UNITS
from corpus import build
from test_apply import CONF, STUBS, listing, nft_changes, run_apply
from test_apply import scripts as nft_scripts
from test_apply_check import checked
from test_apply_check import run_check as apply_check
from test_nfnl import ack_bytes

from tvgw import cli, config, db, nametap, nfnl, queries, verify
from tvgw.namebound import WINDOW

little_endian = pytest.mark.skipif(sys.byteorder != "little", reason="the fixtures are little-endian")
TV, GW = "10.10.10.17", "10.10.10.1"


def h(text: str) -> bytes:
    return bytes.fromhex(text.replace(" ", ""))


def ip4(text: str) -> bytes:
    return bytes(int(x) for x in text.split("."))


def name(text: str) -> bytes:
    return b"".join(bytes([len(x)]) + x.encode("ascii") for x in text.split(".")) + b"\x00"


def dns(answers=(), flags=0x8180, qname="cdn.example", qd=1, an=None) -> bytes:
    """A DNS response: one question, then (type, rdata) answers, each owned by a pointer to the question."""
    msg = struct.pack(">HHHHHH", 0x1234, flags, qd, len(answers) if an is None else an, 0, 0)
    msg += (name(qname) + struct.pack(">HH", 1, 1)) * qd
    for rtype, rdata in answers:
        msg += b"\xc0\x0c" + struct.pack(">HHIH", rtype, 1, 300, len(rdata)) + rdata
    return msg


def a(text: str) -> tuple[int, bytes]:
    return 1, ip4(text)


def framed(*messages: bytes) -> bytes:
    """DNS over TCP: each message after its two-byte length."""
    return b"".join(struct.pack(">H", len(m)) + m for m in messages)


def cname(target: str) -> tuple[int, bytes]:
    return 5, name(target)


def ipv4(src: str, dst: str, proto: int, payload: bytes, frag: int = 0x4000) -> bytes:
    return (
        struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, frag, 64, proto, 0, ip4(src), ip4(dst))
        + payload
    )


def answer_udp(msg: bytes) -> bytes:
    return ipv4(GW, TV, 17, struct.pack(">HHHH", 53, 40000, 8 + len(msg), 0) + msg)


def answer_tcp(data: bytes) -> bytes:
    return ipv4(GW, TV, 6, struct.pack(">HHIIBBHHH", 53, 40001, 1, 1, 5 << 4, 0x18, 1000, 0, 0) + data)


def segment(dst: str, data: bytes, sport: int = 50000, seq: int = 1000, flags: int = 0x18) -> bytes:
    return ipv4(TV, dst, 6, struct.pack(">HHIIBBHHH", sport, 443, seq, 1, 5 << 4, flags, 1000, 0, 0) + data)


def spec(sni: str, late: bool = False):
    """A Chromium-style hello without the GREASE ECH extension: the CX's engine predates ECH, and a hello
    carrying the extension for a name never answered counts as ECH, as the store's check counts it."""
    s = build.chrome_pq("t", sni, late_sni=late)
    return dataclasses.replace(s, extensions=[e for e in s.extensions if e[0] != 0xFE0D])


def hello(sni: str, late: bool = False) -> bytes:
    return spec(sni, late).record()


class Clock:
    def __init__(self, t: float = NOW):
        self.t = t

    def __call__(self) -> float:
        return self.t


def tap(assessed_from: float = NOW - WINDOW, clock: Clock | None = None, **kw) -> nametap.Tap:
    return nametap.Tap(GW, clock or Clock(), assessed_from, **kw)


def reasons(t: nametap.Tap) -> dict[str, int]:
    found = {k: getattr(t.stats, k) for k in nametap.UNASSESSED_REASONS if getattr(t.stats, k)}
    assert sum(found.values()) == t.stats.unassessed  # every connection not assessed has its one reason
    return found


def counts(t: nametap.Tap) -> dict[str, int]:
    st = t.stats
    return {
        k: getattr(st, k)
        for k in ("bound", "shared", "never", "noname", "ech", "unassessed")
        if getattr(st, k)
    }


# ---- a packet's DNS messages -----------------------------------------------------------------------------
ANSWER, OTHER = dns([a("203.0.113.5"), a("203.0.113.6")]), dns([a("198.51.100.1")])


def udp(payload: bytes, frag: int = 0, total: int | None = None, ihl: int = 5) -> bytes:
    """An IPv4/UDP packet from the gateway's port 53 to the TV, its header's fields as asked."""
    datagram = struct.pack(">HHHH", 53, 40000, 8 + len(payload), 0) + payload
    length = ihl * 4 + len(datagram) if total is None else total
    head = struct.pack(">BBHHHBBH4s4s", 0x40 | ihl, 0, length, 1, frag, 64, 17, 0, ip4(GW), ip4(TV))
    return head + b"\x01" * ((ihl - 5) * 4) + datagram


def tcp(data: bytes, doff: int = 5, options: int = 0) -> bytes:
    """An IPv4/TCP segment from the same port: a header that says `doff` words, and `options` bytes of them."""
    head = struct.pack(">HHIIBBHHH", 53, 40000, 1, 1, doff << 4, 0x18, 1000, 0, 0) + b"\x01" * options
    return ipv4(GW, TV, 6, head + data)


PAST = struct.pack(">H", len(ANSWER) + 1) + ANSWER  # one byte promised that never comes
WHOLE = {
    "UDP": (udp(ANSWER), [ANSWER]),
    "UDP after IP options": (udp(ANSWER, ihl=7), [ANSWER]),
    "a datagram padded past its length": (udp(ANSWER) + bytes(6), [ANSWER]),
    "TCP, one message": (tcp(framed(ANSWER)), [ANSWER]),
    "TCP, two messages after TCP options": (
        tcp(framed(ANSWER, OTHER), doff=8, options=12),
        [ANSWER, OTHER],
    ),
    "TCP, a bare acknowledgement": (tcp(b""), []),
    "TCP, the most messages": (tcp(framed(*[OTHER] * nametap.TCP_MESSAGES)), [OTHER] * nametap.TCP_MESSAGES),
    "TCP, the byte that was promised": (tcp(PAST + b"\x00"), [ANSWER + b"\x00"]),
}
NOT_WHOLE = {
    "no packet": b"",
    "shorter than an IP header": udp(ANSWER)[:19],
    "not IPv4": b"\x65" + udp(ANSWER)[1:],
    "an IP header of four words": b"\x44" + udp(ANSWER)[1:],
    "neither UDP nor TCP": ipv4(GW, TV, 1, framed(ANSWER)),
    "more fragments follow": udp(ANSWER, frag=0x2000),
    "a later fragment": udp(ANSWER, frag=0x0010),
    "a total length shorter than the header": udp(ANSWER, total=10),
    "a total length longer than the packet": udp(ANSWER, total=4000),
    "a UDP header cut": udp(ANSWER, total=27),
    "a TCP header cut": ipv4(GW, TV, 6, tcp(framed(ANSWER))[20:39]),
    "TCP data at four words": tcp(framed(ANSWER), doff=4),
    "TCP data past the end": ipv4(GW, TV, 6, tcp(b"", doff=15)[20:]),
    "the message goes on in the next segment": tcp(framed(ANSWER)[:-1]),
    "the rest of a message that began earlier": tcp(framed(ANSWER)[5:]),
    "one byte of the next length": tcp(framed(ANSWER) + b"\x00"),
    "a message of no bytes": tcp(framed(ANSWER) + b"\x00\x00"),
    "one byte promised that never comes": tcp(PAST),
    "one message too many": tcp(framed(*[OTHER] * (nametap.TCP_MESSAGES + 1))),
}


@pytest.mark.parametrize(("packet", "messages"), WHOLE.values(), ids=WHOLE)
def test_a_whole_packet_gives_each_dns_message_it_carries(packet, messages):
    assert nametap.read_dns(packet, bytes) == messages


@pytest.mark.parametrize("packet", NOT_WHOLE.values(), ids=NOT_WHOLE)
def test_a_packet_that_is_not_whole_messages_gives_none(packet):
    """Each check holds where the bytes past it would read as an answer."""
    assert nametap.read_dns(packet, bytes) is None


def test_a_message_the_caller_cannot_read_makes_the_packet_unread():
    assert nametap.read_dns(udp(ANSWER), lambda m: None) is None
    assert nametap.read_dns(tcp(framed(ANSWER, OTHER)), lambda m: m if m == ANSWER else None) is None


# ---- netlink ---------------------------------------------------------------------------------------------
BIND = h("28000000 0104 0500 01000000 00000000 00 00 0008 0500 0100 01 000000 0a00 0200 00001000 02 00 0000")


@little_endian
def test_the_bind_is_one_message_naming_the_group_and_whole_packets():
    assert nfnl.log_bind(8, 1, 4096) == BIND
    unbind = nfnl.log_unbind(8, 2)
    assert struct.unpack_from("=IHHI", unbind)[1:4] == ((4 << 8) | 1, 0x0005, 2) and unbind[16:20] == h(
        "00000008"
    )
    assert unbind[20:28] == h("0500 0100 02 000000")


def log_message(packet: bytes | None, group: int = 8) -> bytes:
    attrs = nfnl.attr(nfnl.NFULA_PACKET_HDR, struct.pack(">HBB", 0x0800, 3, 0))
    if packet is not None:
        attrs += nfnl.attr(nfnl.NFULA_PAYLOAD, packet)
    return nfnl.message((nfnl.NFNL_SUBSYS_ULOG << 8) | nfnl.NFULNL_MSG_PACKET, 0, 0, 2, group, attrs)


def test_a_copy_is_read_out_of_its_message_and_nothing_else_is():
    pkt = answer_udp(dns([a("203.0.113.5")]))
    (msg,) = nfnl.messages(log_message(pkt))
    assert nfnl.log_packet(msg) == pkt
    (bare,) = nfnl.messages(log_message(None))
    assert nfnl.log_packet(bare) is None
    (other,) = nfnl.messages(ack_bytes(1))
    assert nfnl.log_packet(other) is None
    with pytest.raises(nfnl.NlError):
        nfnl.log_packet(nfnl.Msg((nfnl.NFNL_SUBSYS_ULOG << 8) | nfnl.NFULNL_MSG_PACKET, 0, 0, b"\x02"))


# ---- reading a copy --------------------------------------------------------------------------------------
def test_an_answer_binds_its_question_and_its_chain_to_its_public_addresses():
    msg = dns(
        [cname("edge.cdn.example"), a("203.0.113.5"), a("10.10.10.1"), a("0.0.0.0"), a("203.0.113.5")],
        qname="App.Example",
    )
    assert nametap.read_answer(answer_udp(msg)) == [(["app.example", "edge.cdn.example"], ["203.0.113.5"])]
    two = framed(dns([a("203.0.113.6")], qname="a.example"), dns([a("203.0.113.7")], qname="b.example"))
    assert nametap.read_answer(answer_tcp(two)) == [
        (["a.example"], ["203.0.113.6"]),
        (["b.example"], ["203.0.113.7"]),
    ]
    assert nametap.read_answer(answer_udp(dns([a("203.0.113.5")], flags=0x0100))) == [([], [])]  # a question
    assert nametap.read_answer(answer_udp(dns([a("203.0.113.5")], flags=0x8380))) == [([], [])]  # truncated
    assert nametap.read_answer(answer_udp(dns(an=3))) is None  # counts that do not fit
    assert nametap.read_answer(answer_udp(b"\x00" * 5000)) is None  # longer than the reader reads
    assert nametap.read_answer(answer_tcp(framed(dns([a("203.0.113.6")]))[:-3])) is None  # cut mid-message
    assert nametap.read_answer(ipv4(GW, TV, 17, b"\x00\x35", frag=0x2000)) is None  # a fragment


def test_no_bytes_make_the_tap_raise():
    rng = random.Random(70)
    t = tap()
    seeds = [
        answer_udp(dns([cname("x.example"), a("203.0.113.5")])),
        segment("203.0.113.5", hello("x.example")),
    ]
    for _ in range(3000):
        base = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 8)):
            base[rng.randrange(len(base))] = rng.randrange(256)
        t.copy(bytes(base[: rng.randint(0, len(base))]))
        t.copy(bytes(rng.randrange(256) for _ in range(rng.randint(0, 64))))
    t.copy(None)
    assert t.stats.copies == 6001 and t.stats.errors == 0


# ---- the memory ------------------------------------------------------------------------------------------
def test_the_memory_binds_for_a_day_and_lets_the_oldest_go_first():
    m = nametap.Memory(max_addresses=2, max_names=2)
    m.remember(["a.example"], ["203.0.113.1"], NOW)
    assert m.judge("a.example", "203.0.113.1", NOW + WINDOW) == "bound"
    assert m.judge("a.example", "203.0.113.1", NOW + WINDOW + 1) == "never"
    assert m.judge("b.example", "203.0.113.1", NOW + 5) == "shared"
    m.remember(["b.example", "c.example"], ["203.0.113.1"], NOW + 1)  # three names: the soonest to go goes
    assert set(m.by_addr["203.0.113.1"]) == {"b.example", "c.example"} and "203.0.113.1" in m.crowded
    m.remember(["d.example"], ["203.0.113.2"], NOW)
    m.remember(["e.example"], ["203.0.113.3"], NOW)  # a third address: the oldest answered goes
    assert list(m.by_addr) == ["203.0.113.2", "203.0.113.3"] and not m.crowded


# ---- the count -------------------------------------------------------------------------------------------
def test_each_connection_is_counted_once_in_its_class():
    clock = Clock()
    t = tap(clock=clock)
    t.copy(answer_udp(dns([cname("app.cdn.example"), a("203.0.113.10")], qname="app.example")))
    clock.t += 0.01
    t.copy(segment("203.0.113.10", hello("app.example"), sport=50001))
    t.copy(segment("203.0.113.10", hello("app.example"), sport=50001))  # retransmitted: once
    t.copy(segment("203.0.113.10", b"", sport=50001, flags=0x10))  # a bare ACK: nothing
    t.copy(segment("203.0.113.10", hello("app.cdn.example"), sport=50002))  # a CNAME target
    t.copy(segment("203.0.113.10", hello("tracker.example"), sport=50003))  # another name on the address
    t.copy(segment("198.51.100.20", hello("app.example"), sport=50004))  # an address never answered
    t.copy(segment("198.51.100.21", build.no_sni().record(), sport=50005))
    t.copy(segment("198.51.100.22", build.ech_cloudflare().record(), sport=50006))
    t.copy(segment("198.51.100.23", b"GET / HTTP/1.1\r\n\r\n", sport=50007))  # not TLS
    t.copy(segment(GW, hello("gw.example"), sport=50008))  # the gateway: not counted
    t.copy(segment("192.168.1.4", hello("nas.example"), sport=50009))  # a LAN address: not counted
    assert counts(t) == {"bound": 2, "shared": 1, "never": 1, "noname": 1, "ech": 1}
    assert (t.stats.answers, t.stats.not_tls, t.stats.errors) == (1, 1, 0)
    doc = t.status(NOW - 60)
    assert [(s["name"], s["dst"], s["cls"]) for s in doc["samples"]] == [
        ("tracker.example", "203.0.113.10", "shared"),
        ("app.example", "198.51.100.20", "never"),
    ]
    assert doc["addresses"] == 1 and doc["stats"]["bound"] == 2 and json.dumps(doc)


def test_a_blocked_answer_binds_nothing():
    t = tap()
    t.copy(answer_udp(dns([a("0.0.0.0")], qname="tracker.example")))
    t.copy(segment("198.51.100.40", hello("tracker.example")))  # reached by an address of its own
    assert counts(t) == {"never": 1} and t.stats.answers == 1 and not t.memory.by_addr
    assert not t.memory.answered("tracker.example", NOW)


def test_a_hello_split_over_segments_is_read_when_its_name_arrives():
    t = tap()
    t.copy(answer_udp(dns([a("203.0.113.10")], qname="late.example")))
    record = hello("late.example", late=True)
    spans = {typ: (start, end) for typ, start, end in spec("late.example", late=True).ext_spans()}
    cut = spans[0][0] - 1  # just before the server name
    t.copy(segment("203.0.113.10", record[:cut], seq=1000))
    assert counts(t) == {} and len(t.pending) == 1
    t.copy(segment("203.0.113.10", record[:cut], seq=1000))  # the first again: still waiting
    ((_next, held, segments),) = t.pending.values()
    assert (counts(t), len(held), segments) == ({}, cut, 1)  # a retransmission is not read twice
    t.copy(segment("203.0.113.10", record[cut:], seq=1000 + cut))
    assert counts(t) == {"bound": 1} and not t.pending


def test_a_connection_the_memory_cannot_vouch_for_is_not_assessed_by_its_reason():
    clock = Clock()
    young = tap(assessed_from=NOW - 60, clock=clock)  # the memory holds a minute of answers
    young.copy(segment("198.51.100.30", hello("cached.example")))
    young.copy(answer_udp(dns([a("198.51.100.31")], qname="fresh.example")))
    young.copy(segment("198.51.100.31", hello("fresh.example"), sport=50001))  # bound needs no history
    assert counts(young) == {"unassessed": 1, "bound": 1} and reasons(young) == {"unassessed_start": 1}
    lossy = tap(clock=clock)
    lossy.lost()
    clock.t += 30
    lossy.copy(segment("198.51.100.32", hello("x.example")))
    clock.t += nametap.LOSS_PROTECT
    lossy.copy(segment("198.51.100.33", hello("y.example"), sport=50001))
    assert counts(lossy) == {"unassessed": 1, "never": 1} and lossy.stats.lost == 1
    assert reasons(lossy) == {"unassessed_loss": 1}
    crowded = tap(clock=clock)
    crowded.memory = nametap.Memory(max_names=1)
    crowded.copy(answer_udp(dns([a("198.51.100.34")], qname="a.example")))
    crowded.copy(answer_udp(dns([a("198.51.100.34")], qname="b.example")))
    crowded.copy(segment("198.51.100.34", hello("a.example")))  # let go to make room: cannot say
    assert counts(crowded) == {"unassessed": 1} and reasons(crowded) == {"unassessed_crowded": 1}


def test_names_whose_day_is_over_go_first_and_crowd_no_address():
    """The review's case: an address answered for 64 names over 64 days, then one more. Every earlier name's
    day is over, so none is let go early, the address is not crowded, and a mismatch there is `shared`."""
    clock = Clock()
    t = tap(clock=clock)
    for day in range(64):
        clock.t = NOW + day * WINDOW
        t.copy(answer_udp(dns([a("203.0.113.70")], qname=f"n{day}.example")))
    clock.t = NOW + 64 * WINDOW
    t.copy(answer_udp(dns([a("203.0.113.70")], qname="n64.example")))
    # only the day before is still in its day (a day binds through its last second)
    assert not t.memory.is_crowded("203.0.113.70", clock.t) and len(t.memory.by_addr["203.0.113.70"]) == 2
    clock.t += 1
    t.copy(segment("203.0.113.70", hello("tracker.example")))
    assert counts(t) == {"shared": 1}
    # sixty-five names inside one day: the soonest to expire goes, and the address is crowded for its day
    m = nametap.Memory(max_names=64)
    for i in range(65):
        m.remember([f"m{i}.example"], ["203.0.113.71"], NOW + i)
    assert m.is_crowded("203.0.113.71", NOW + 100) and not m.is_crowded("203.0.113.71", NOW + WINDOW + 1)


def test_an_answer_that_cannot_be_read_protects_the_hour_after_it():
    clock = Clock()
    t = tap(clock=clock)
    t.copy(answer_tcp(framed(dns([a("203.0.113.80")], qname="split.example"))[:-3]))  # across segments
    assert t.stats.answers_unread == 1 and t.stats.unparsed == 0
    clock.t += 600
    t.copy(segment("203.0.113.80", hello("split.example")))  # its answer was the one not read
    clock.t += nametap.LOSS_PROTECT
    t.copy(segment("203.0.113.81", hello("other.example"), sport=50001))
    assert counts(t) == {"unassessed": 1, "never": 1} and reasons(t) == {"unassessed_loss": 1}


def test_the_minutes_after_start_vouch_only_for_addresses_a_live_answer_showed():
    """AdGuard Home writes its query log in batches, so the newest lookups are missing from the memory
    read at start: until STARTUP_GRACE has passed, a mismatch at an address no live copy showed is not
    assessed; one at an address a live answer showed, or after the grace, is counted."""
    clock = Clock()
    t = tap(clock=clock, started=NOW)
    t.copy(segment("203.0.113.90", hello("unwritten.example")))
    t.copy(answer_udp(dns([a("203.0.113.91")], qname="live.example")))
    t.copy(segment("203.0.113.91", hello("other.example"), sport=50001))
    clock.t += nametap.STARTUP_GRACE
    t.copy(segment("203.0.113.92", hello("later.example"), sport=50002))
    assert counts(t) == {"unassessed": 1, "shared": 1, "never": 1} and reasons(t) == {"unassessed_start": 1}
    assert not t.live_seen  # let go once the grace is over


def test_the_samples_names_are_tagged_as_the_store_tags_them():
    t = tap(tag=lambda name, at: "t-1-0123456789.example" if name.endswith("show.example") else name)
    t.copy(segment("203.0.113.95", hello("a.show.example")))
    t.copy(segment("203.0.113.96", hello("plain.example"), sport=50001))
    assert [x["name"] for x in t.samples] == ["t-1-0123456789.example", "plain.example"]

    def unreadable(name, at):
        raise PermissionError("the name keys are root's")

    t = tap(tag=unreadable)
    t.copy(segment("203.0.113.95", hello("a.show.example")))
    assert t.samples[0]["name"] is None and t.stats.never == 1


def test_the_first_memory_comes_from_the_query_log(tmp_path):
    from conftest import DNS_ALLOWED

    log = tmp_path / "querylog.json"
    log.write_text(DNS_ALLOWED, encoding="utf-8")
    t = tap(assessed_from=NOW)
    record_t = json.loads(DNS_ALLOWED)["T"]
    from tvgw import adguard

    at = adguard.parse_time(record_t)
    n, since = nametap.seed(t, str(log), TV, at + 60)
    assert n == 1 and since == at + 60 - WINDOW  # the read reached past the window: all of it known
    assert t.memory.judge("us.lgtvsdp.com", "35.166.189.68", at + 120) == "bound"
    assert t.memory.judge("us-lgtvsdp-com.aws-prd.net", "35.166.189.68", at + 120) == "bound"
    assert nametap.seed(tap(), str(tmp_path / "missing.json"), TV, NOW) == (0, NOW)  # no log, no proof


# ---- the loop --------------------------------------------------------------------------------------------
class FakeSock:
    def __init__(self, items):
        self.items = list(items)

    def recv(self, wait, also=()):
        if not self.items:
            return None
        item = self.items.pop(0)
        if isinstance(item, OSError):
            raise item
        return item


def test_the_loop_reads_every_copy_counts_losses_and_publishes():
    published = []
    pkt_answer = answer_udp(dns([a("203.0.113.10")], qname="app.example"))
    pkt_hello = segment("203.0.113.10", hello("app.example"))
    sock = FakeSock(
        [
            log_message(pkt_answer) + log_message(pkt_hello),  # one datagram, two copies, in order
            OSError(errno.ENOBUFS, "full"),
            ack_bytes(1),  # an acknowledgement: no copy
            b"\x01\x00",  # bytes that are no message
        ]
    )
    t = tap()
    ticks = iter(range(100))
    nametap.run(
        sock, t, lambda: not sock.items, published.append, NOW - 10, clock=lambda: next(ticks) * 0.001
    )
    assert counts(t) == {"bound": 1} and t.stats.lost == 1 and t.stats.copies == 2
    assert published and published[-1]["stats"]["lost"] == 1
    with pytest.raises(OSError):
        nametap.run(FakeSock([OSError(errno.EBADF, "bad")]), tap(), lambda: False, published.append, NOW)


def test_the_bind_reads_the_kernels_answer():
    class Sock:
        def __init__(self, reply):
            self.reply, self.sent = reply, []

        def send(self, data):
            self.sent.append(data)

        def recv(self, n):
            return self.reply

        def fileno(self):
            return 0

    import select

    ok = nametap.LogSocket(sock=Sock(ack_bytes(1)))
    real = select.select
    try:
        select.select = lambda r, w, x, t: (r, [], [])
        assert ok.bind() == 0 and ok.sock.sent[0][:4] == nfnl.log_bind(8, 1, 4096)[:4]
        busy = nametap.LogSocket(sock=Sock(ack_bytes(1, errno.EBUSY)))
        assert busy.bind() == errno.EBUSY
    finally:
        select.select = real


def test_the_command_does_nothing_unless_the_settings_ask(tmp_path, capsys):
    conf = tmp_path / "tvgw.conf"
    conf.write_text("TV_IP=10.10.10.17\n", encoding="utf-8")
    assert cli.main(["--conf", str(conf), "names-tap"]) == 0
    assert "NAME_BINDING=off, nothing to count" in capsys.readouterr().out
    assert config.Settings().name_binding == "off" and config.CHOICES["NAME_BINDING"] == ("off", "count")


# ---- (byname) admission by name, counted (design decision 116) ------------------------------------------
class Resolver:
    """The gateway's resolver as `probe.ask` reads it: each name's A records ([] for none, None for no
    reply; a name it was not given has none), or an exception it raises; and every name asked, in order."""

    def __init__(self, replies: dict):
        self.replies, self.asked = replies, []

    def __call__(self, name: str):
        self.asked.append(name)
        reply = self.replies.get(name, [])
        if isinstance(reply, Exception):
            raise reply
        return reply


def asking(replies: dict, clock: Clock | None = None, **kw) -> tuple[nametap.Tap, Resolver]:
    """A tap whose asker has a stub resolver, the tap's clock and no thread."""
    clock = clock or Clock()
    resolver = Resolver(replies)
    return tap(clock=clock, asker=nametap.Asker(resolver, clock), **kw), resolver


def answered(t: nametap.Tap) -> None:
    """The worker answers every question waiting, then the read loop's next turn settles them."""
    while t.asker.work(block=False):
        pass
    t.settle()


def byname(t: nametap.Tap) -> dict[str, int]:
    return {k: getattr(t.stats, k) for k in nametap.BYNAME if getattr(t.stats, k)}


REPLIES = {
    "two.example": ["198.51.100.1", "198.51.100.2"],
    "elsewhere.example": ["203.0.113.200"],
    "blocked.example": ["0.0.0.0"],
    "nxdomain.example": [],
    "silent.example": None,
    "broken.example": RuntimeError("the resolver's own fault"),
}


def test_the_asker_puts_each_name_once_and_keeps_only_a_verdict_for_its_time():
    clock = Clock()
    resolver = Resolver(REPLIES)
    asker = nametap.Asker(resolver, clock)
    assert all(asker.ask(name) for name in [*REPLIES, "two.example"])  # the second "two" waits already
    while asker.work(block=False):
        pass
    assert {name: (said, addrs) for name, said, addrs in asker.results()} == {
        "two.example": ("answered", ("198.51.100.1", "198.51.100.2")),
        "elsewhere.example": ("answered", ("203.0.113.200",)),
        "blocked.example": ("blocked", ()),
        "nxdomain.example": ("unknown", ()),
        "silent.example": ("no_reply", ()),
        "broken.example": ("failed", ()),
    }
    assert resolver.asked == list(REPLIES) and asker.ask("two.example") and not asker.work(block=False)
    assert asker.known("silent.example") is None and asker.known("broken.example") is None
    assert asker.ask("silent.example") and asker.work(block=False)  # no verdict: asked again
    clock.t += nametap.VERDICT_TTL - 0.001
    assert asker.known("blocked.example") == ("blocked", ())
    clock.t += 0.001
    assert asker.known("blocked.example") is None
    asker.results()
    assert not asker.verdicts and not asker.pending  # every verdict's time is over: let go


def test_the_asker_puts_at_most_ask_per_minute_questions_in_any_minute():
    clock = Clock()
    asker = nametap.Asker(Resolver({}), clock)
    for i in range(nametap.ASK_PER_MINUTE):
        assert asker.ask(f"n{i}.example")
        asker.work(block=False)
        asker.results()  # answered at once: no name waits
        clock.t += 0.5
    clock.t = NOW + 60 - 0.001
    assert not asker.ask("late.example") and not asker.work(block=False)
    clock.t = NOW + 60  # the first question is a minute old
    assert asker.ask("late.example") and asker.work(block=False)


@pytest.mark.parametrize("limit", ["ASK_PENDING", "ASK_PER_MINUTE", "MAX_WAITING"])
def test_past_each_limit_a_connection_counts_as_not_asked_and_nothing_is_asked(monkeypatch, limit):
    monkeypatch.setattr(nametap, limit, 2)
    t, resolver = asking({})
    for i in range(3):
        t.copy(segment(f"198.51.100.{50 + i}", hello(f"n{i}.example"), sport=50000 + i))
    assert (len(t.waiting), byname(t)) == (2, {"byname_unasked": 1})
    answered(t)
    assert resolver.asked == ["n0.example", "n1.example"]
    assert byname(t) == {"byname_unknown": 2, "byname_unasked": 1}


@pytest.mark.parametrize(
    "sni",
    [
        "printer.local",
        "nas.lan",
        "9.113.0.203.in-addr.arpa",
        "localhost",
        "203.0.113.9",
        ".".join(["a" * 63] * 4),
    ],
    ids=["local", "lan", "arpa", "localhost", "an address", "254 bytes and more"],
)
def test_a_name_that_is_no_public_host_name_is_never_asked(sni):
    t, resolver = asking({})
    t.copy(segment("198.51.100.90", hello(sni)))
    answered(t)
    assert (counts(t), byname(t), resolver.asked) == ({"never": 1}, {"byname_unasked": 1}, [])


def test_a_never_connection_is_asked_about_once_and_settled_by_its_names_verdict():
    clock = Clock()
    t, resolver = asking({"app.example": ["198.51.100.70"], "late.example": ["198.51.100.72"]}, clock)
    t.copy(segment("198.51.100.70", hello("app.example")))
    t.copy(segment("198.51.100.70", hello("app.example")))  # its hello again: the same connection
    t.copy(segment("198.51.100.71", hello("app.example"), sport=50001))  # another, while the name waits
    t.settle()
    assert (counts(t), byname(t), len(t.waiting)) == ({"never": 2}, {}, 2)  # no verdict yet: both wait
    answered(t)
    assert byname(t) == {"byname_same": 1, "byname_named": 1} and not t.waiting
    assert resolver.asked == ["app.example"] and t.stats.asked == 1
    t.copy(segment("198.51.100.72", hello("late.example"), sport=50002))
    clock.t += nametap.ASK_WAIT
    t.settle()
    assert len(t.waiting) == 1  # it waits ASK_WAIT, to the second
    clock.t += 0.001
    t.settle()  # no verdict by then: not asked
    answered(t)  # the verdict that comes after is kept for the next connection to the name
    assert byname(t) == {"byname_same": 1, "byname_named": 1, "byname_unasked": 1} and not t.waiting
    assert t.asker.known("late.example") == ("answered", ("198.51.100.72",))


def test_each_verdict_counts_its_class_and_what_a_wall_would_refuse_is_sampled_under_its_own_key():
    gone = [f"gone{i}.example" for i in range(6)]  # six more names with no address
    t, _resolver = asking(REPLIES, tag=lambda name, at: f"t-{name}")
    for i, sni in enumerate([*REPLIES, *gone]):
        t.copy(segment(f"198.51.100.{i + 1}", hello(sni), sport=50000 + i))
    answered(t)
    want = {
        "byname_same": 1,
        "byname_named": 1,
        "byname_blocked": 1,
        "byname_unknown": 7,
        "byname_unasked": 2,
    }
    assert byname(t) == want and (t.stats.asked, t.stats.ask_errors, t.stats.errors) == (12, 1, 0)
    doc = t.status(NOW)
    assert {cls: [s["name"] for s in kept] for cls, kept in doc["byname_samples"].items()} == {
        "byname_blocked": ["t-blocked.example"],
        "byname_unknown": [f"t-{name}" for name in gone[1:]],  # the last SAMPLES
        "byname_noname": [],
    }
    assert doc["byname_samples"]["byname_blocked"] == [
        {"t": NOW, "name": "t-blocked.example", "dst": "198.51.100.3", "dport": 443, "cls": "byname_blocked"}
    ]
    assert [s["cls"] for s in doc["samples"]] == ["never"] * nametap.SAMPLES and json.dumps(doc)


def test_bound_and_shared_are_never_asked_about_and_a_nameless_hello_counts_where_no_answer_gave_its_address():
    t, resolver = asking({})
    t.copy(answer_udp(dns([a("203.0.113.10")], qname="app.example")))
    t.copy(segment("203.0.113.10", hello("app.example")))  # bound
    t.copy(segment("203.0.113.10", hello("tracker.example"), sport=50001))  # shared
    t.copy(segment("203.0.113.10", build.no_sni().record(), sport=50002))  # nameless, to an answered address
    t.copy(segment("198.51.100.80", build.no_sni().record(), sport=50003))  # nameless, never answered
    answered(t)
    assert counts(t) == {"bound": 1, "shared": 1, "noname": 2} and byname(t) == {"byname_noname": 1}
    assert resolver.asked == [] and t.status(NOW)["byname_samples"]["byname_noname"] == [
        {"t": NOW, "name": None, "dst": "198.51.100.80", "dport": 443, "cls": "byname_noname"}
    ]
    young, _resolver = asking({}, assessed_from=NOW - 60)  # a memory that cannot vouch for the address
    young.copy(segment("198.51.100.81", build.no_sni().record()))
    assert (counts(young), byname(young)) == ({"noname": 1}, {})


def test_the_reference_evening_is_admitted_by_name_whole():
    """The evening of design decision 116, with made-up names: an app's live stream reached 26 servers whose
    addresses it never looked up, 109 connections over three hours, each hello naming its server."""
    clock = Clock()
    servers = {f"edge{i}.live.example": f"198.51.100.{100 + i}" for i in range(26)}
    t, _resolver = asking({name: [addr] for name, addr in servers.items()}, clock)
    for k in range(109):
        host = list(servers)[k % 26]
        t.copy(segment(servers[host], hello(host), sport=40000 + k))
        clock.t += 97
        answered(t)
    assert (counts(t), byname(t)) == ({"never": 109}, {"byname_same": 109})
    assert sum(getattr(t.stats, k) for k in nametap.BYNAME_REFUSED) == 0  # its events: none


def test_the_full_brief_lists_what_a_wall_admitting_by_name_would_refuse_from_the_status_file(
    tmp_path, lg, monkeypatch
):
    """(byname) Nothing showed the refused connections, and the words pointed to a command this version does
    not have: `sudo tvgw brief --full` now lists the status file's last ones in its window, one line each."""
    t, _resolver = asking(REPLIES)
    for i, sni in enumerate(REPLIES):
        t.copy(segment(f"198.51.100.{i + 1}", hello(sni), sport=50000 + i))
    t.copy(segment("198.51.100.80", build.no_sni().record(), sport=50010))
    answered(t)
    status = tmp_path / "status.json"
    status.write_text(json.dumps(t.status(NOW)), encoding="utf-8")
    monkeypatch.setattr(nametap, "STATUS", str(status))
    conn = db.connect(str(tmp_path / "n.db"))
    rows = [(NOW - 600, rule, 0, 0) for _key, rule in nametap.SERIES]
    conn.executemany("INSERT INTO fw_counters(t, rule, packets, bytes) VALUES (?,?,?,?)", rows)
    conn.commit()
    buf = io.StringIO()
    cli.render_brief(queries.window_report(conn, NOW - 3600, NOW + 1, lg, now=NOW + 1), buf)
    said = "    a wall admitting by name would refuse: "
    assert [line for line in buf.getvalue().splitlines() if line.startswith(said)] == [
        f"{said}blocked.example, 198.51.100.3 port 443 (its name is refused by the filter)",
        f"{said}nxdomain.example, 198.51.100.4 port 443 (its name gets no answer)",
        f"{said}(no name), 198.51.100.80 port 443 (a hello without a name)",
    ]
    assert nametap.refused(NOW + 1, NOW + 2) == []  # none in another window
    assert nametap.refused(NOW, NOW + 1, str(tmp_path / "root-only.json")) == []  # a reader that may not
    status.write_text("[]", encoding="utf-8")
    assert nametap.refused(NOW, NOW + 1) == []


class Turns(FakeSock):
    """A socket whose every wait is the worker thread's turn to answer a question."""

    def __init__(self, items, asker):
        super().__init__(items)
        self.asker = asker

    def recv(self, wait, also=()):
        self.asker.work(block=False)
        return super().recv(wait, also)


def test_a_resolver_that_raises_costs_one_question_and_the_loop_reads_on():
    t, _resolver = asking(
        {"broken.example": RuntimeError("the resolver's own fault"), "app.example": ["198.51.100.61"]}
    )
    hellos = [
        segment("198.51.100.60", hello("broken.example")),
        segment("198.51.100.61", hello("app.example"), sport=50001),
    ]
    sock = Turns([log_message(h) for h in hellos], t.asker)
    published = []
    nametap.run(sock, t, lambda: not sock.items and not t.waiting, published.append, NOW, clock=lambda: 0.0)
    assert byname(t) == {"byname_unasked": 1, "byname_same": 1}
    assert (t.stats.asked, t.stats.ask_errors, t.stats.errors) == (2, 1, 0)
    assert published[-1]["stats"]["ask_errors"] == 1


# ---- the store and the brief ------------------------------------------------------------------------------
def test_the_names_the_store_the_script_and_the_tap_share():
    from conftest import ROOT

    apply = (ROOT / "deploy" / "nftables" / "tvgw-apply").read_text(encoding="utf-8")
    assert queries.NAMES_RULE == nametap.RULE_PREFIX
    comments = set(re.findall(r'comment "(names: [^"]+)"', apply))
    assert comments == set(nametap.COPY_RULES)
    assert all(rule.startswith(nametap.RULE_PREFIX) and rule not in comments for _k, rule in nametap.SERIES)
    assert {k for k, _r in nametap.SERIES} <= set(nametap.Stats.__dataclass_fields__)
    assert not any(c.startswith(p) for c in comments for p, _ in queries.FW_LINES)
    (group,) = re.findall(r"^NAMES_GROUP=(\d+)", apply, re.M)
    assert int(group) == nametap.GROUP and "log group $NAMES_GROUP snaplen $NAMES_SNAPLEN" in apply
    assert "NAMES_SNAPLEN=4096" in apply and nametap.COPY_RANGE == 4096 == nametap.MAX_DNS


def test_the_brief_shows_the_live_count_and_keeps_it_out_of_firewall_held(tmp_path, lg):
    conn = db.connect(str(tmp_path / "n.db"))
    rows = []
    for t, k in ((NOW - 7200, 0), (NOW - 600, 1)):
        rows += [(t, rule, 10 * k + i, 0) for i, (_key, rule) in enumerate(nametap.SERIES)]
        rows += [(t, rule, 100 * k, 0) for rule in nametap.COPY_RULES]
    conn.executemany("INSERT INTO fw_counters(t, rule, packets, bytes) VALUES (?,?,?,?)", rows)
    conn.commit()
    a, b = NOW - 3600, NOW
    live = nametap.window(conn, a, b)
    assert live["bound"] == 10 and live["shared"] == 10 and live["copied"] == 300
    assert nametap.window(conn, NOW - 99999, NOW - 90000) is None
    o = queries.window_report(conn, a, b, lg, now=NOW)
    assert o["names"]["live"] == live
    assert not [x for x in o["firewall"]["activity"] if x["rule"].startswith("names:")]
    buf = io.StringIO()
    cli.render_brief(o, buf)
    assert "live count (stage 2, from the firewall's copies as they happened):" in buf.getvalue()


# ---- what the unit tells systemd, and the status file ---------------------------------------------------
def test_the_status_file_is_replaced_whole_and_kept_from_the_other_accounts(tmp_path):
    path, doc = tmp_path / "status.json", {"stats": {"bound": 2}, "t": NOW}
    path.write_text("older", encoding="utf-8")
    assert nametap.write_status(str(path), doc) and json.loads(path.read_text(encoding="utf-8")) == doc
    assert [p.name for p in tmp_path.iterdir()] == ["status.json"]  # nothing left of the way it was written
    assert oct(path.stat().st_mode & 0o777) == "0o640"  # its counts say how much the TV looked up
    assert nametap.write_status(str(tmp_path / "no" / "such" / "status.json"), doc) is False


def test_notify_writes_one_datagram_to_the_socket_systemd_named(tmp_path):
    path = str(tmp_path / "notify")
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
        try:
            server.bind(path)
        except OSError:
            pytest.skip("the temporary path is too long for a unix socket")
        assert nametap.notify("READY=1", {"NOTIFY_SOCKET": path}) is True
        assert server.recv(64) == b"READY=1"
        kept = nametap._notify_sock
        assert nametap.notify("STOPPING=1", {"NOTIFY_SOCKET": path}) is True
        assert server.recv(64) == b"STOPPING=1"
        assert kept is not None and nametap._notify_sock is kept  # one socket for every message
    assert nametap.notify("READY=1", {}) is False
    assert nametap.notify("READY=1", {"NOTIFY_SOCKET": "relative"}) is False
    assert nametap.notify("READY=1", {"NOTIFY_SOCKET": str(tmp_path / "nobody")}) is False


# ---- verify ----------------------------------------------------------------------------------------------
TABLE = "\n".join(f'\t\t... comment "{c}"' for c in nametap.COPY_RULES)
PROC = "    8   4242     0 2  4096    100  1\n"


def status(t: float, **stats) -> str:
    return json.dumps({"t": t, "started": t - 3600, "stats": {"bound": 5, "lost": 0, **stats}})


def names_check(settings, table=TABLE, proc=PROC, doc=None):
    files = {verify.PROC_LOG: proc, nametap.STATUS: doc if doc is not None else status(NOW - 5)}
    return verify.names_check(settings, lambda argv: table, lambda p: files.get(p, ""), NOW)


def test_verify_says_not_in_use_when_off_and_stores_nothing():
    check, series = names_check(config.Settings())
    assert check.ok and not check.warn and "not in use (NAME_BINDING=off)" in check.detail and series == []


def test_verify_reads_the_table_the_group_and_the_status_and_stores_the_counts():
    on = config.Settings(name_binding="count")
    check, series = names_check(on)
    assert check.ok and not check.warn and "bound and counting" in check.detail
    assert ("names: TLS connections name-bound", 5, 0) in series and len(series) == len(nametap.SERIES)
    assert "5" not in check.detail.split(";")[0]  # no count where others may read it
    for kw, says in (
        ({"table": ""}, "missing: the UDP answers' rule"),
        ({"proc": "    7   4242     0 2  4096    100  1\n"}, "no process holds NFLOG group 8"),
        ({"doc": status(NOW - 120)}, "status file is 2 minutes old"),
        ({"doc": "not json"}, "status file is missing"),
    ):
        check, series = names_check(on, **kw)
        assert check.ok and check.warn and says in check.detail and series == [], kw
    assert verify.FAIL_AFTER["names_tap"] == verify.WARN and "names_tap" in verify.PLAIN
    assert verify.log_groups("garbage\n 12 1 0 2 1 1 1\n") == {12}


def test_an_older_status_file_stores_the_by_name_counts_as_zeros():
    """(byname) A status the count wrote before admission by name, as on the first record after an
    upgrade: its series are stored all the same, each 0."""
    check, series = names_check(config.Settings(name_binding="count"))  # `status()` has none of them
    stored, rule = {r: n for r, n, _bytes in series}, dict(nametap.SERIES)
    assert check.ok and [stored[rule[k]] for k in (*nametap.BYNAME, "asked", "ask_errors")] == [0] * 8


# ---- the deploy tree: tvgw-apply, the unit, the installer ------------------------------------------------
APPLY = (ROOT / "deploy" / "nftables" / "tvgw-apply").read_text(encoding="utf-8")
INSTALL = (ROOT / "deploy" / "install.sh").read_text(encoding="utf-8")
UNIT = (UNITS / "tvgw-names.service").read_text(encoding="utf-8")
BLOCKS = re.compile(r"# ---- \(namebound\) begin.*?# ---- \(namebound\) end ----\n", re.S)
APPLIED_LINE = re.compile(r"^\tprintf '%s=%s\\n' NAME_BINDING .*\n", re.M)
DELETE = "delete table inet tvgw_names"
needs_bash = pytest.mark.skipif(shutil.which("bash") is None, reason="tvgw-apply is a bash script")


def calls(tmp_path) -> list[str]:
    return (tmp_path / "stub" / "nft.calls").read_text(encoding="utf-8").splitlines()


@needs_bash
def test_off_is_the_script_without_the_blocks_but_one_settings_line(tmp_path, monkeypatch):
    """NAME_BINDING=off, said or not, on a gateway whose last apply did not load the count: every nft
    command, and every script handed to nft, is what the script with the (namebound) blocks and the
    settings line cut out runs. The only difference is NAME_BINDING=off in settings.applied."""
    cut = APPLIED_LINE.sub("", BLOCKS.sub("", APPLY))
    assert len(BLOCKS.findall(APPLY)) == 2 and "NAME_BINDING" not in cut and "tvgw_names" not in cut
    for n, conf in enumerate((CONF, CONF + "NAME_BINDING=off\n", CONF + "CAPTURE_MODE=headers\n")):
        now, before = tmp_path / f"now{n}", tmp_path / f"cut{n}"
        assert run_apply(now, conf=conf).returncode == 0
        with monkeypatch.context() as m:
            m.setattr(test_apply, "APPLY", cut)
            assert run_apply(before, conf=conf).returncode == 0
        assert nft_scripts(now) == nft_scripts(before)
        assert calls(now) == calls(before)
        used = (now / "run" / "tvgw" / "settings.applied").read_text(encoding="utf-8")
        old = (before / "run" / "tvgw" / "settings.applied").read_text(encoding="utf-8")
        assert used.replace("NAME_BINDING=off\n", "") == old and used.count("NAME_BINDING=off\n") == 1


@needs_bash
def test_off_after_count_takes_the_table_away_once(tmp_path):
    stood = listing("inet tvgw_names")  # (inplace) only a table that stands is taken away (decision 110)
    assert run_apply(tmp_path, conf=CONF + "NAME_BINDING=count\n", stubs={"nft": stood}).returncode == 0
    assert DELETE not in calls(tmp_path)  # the load deletes and makes it inside its own script
    assert run_apply(tmp_path, conf=CONF, stubs={"nft": stood}).returncode == 0  # the key taken out: off
    assert calls(tmp_path).count(DELETE) == 1
    assert run_apply(tmp_path, conf=CONF, stubs={"nft": stood}).returncode == 0  # off again: nothing to take
    assert calls(tmp_path).count(DELETE) == 1


@needs_bash
def test_count_loads_the_table_last_after_the_capture(tmp_path):
    conf = CONF + "NAME_BINDING=count\nCAPTURE_MODE=headers\n"
    out = run_apply(tmp_path, conf=conf)
    assert out.returncode == 0, out.stderr
    loaded = nft_scripts(tmp_path)
    table = loaded[-1]
    assert "table inet tvgw_names {" in table and "tvgw_capture" in loaded[-2]
    assert table.splitlines()[:2] == ["table inet tvgw_names", DELETE]
    assert table.count("log group 8 snaplen 4096 queue-threshold 1") == 3
    assert "type filter hook output priority filter + 6; policy accept;" in table
    assert "type filter hook forward priority filter + 25; policy accept;" in table
    assert 'iifname "eth0" ip saddr 10.10.10.0/24 ip saddr != 10.10.10.1 tcp dport 443' in table
    verdicts = table.replace("policy accept;", "").replace("queue-threshold", "")
    assert not re.search(
        r"\b(drop|reject|accept|queue|dnat|snat|masquerade|redirect|jump|goto)\b|mark set", verdicts
    )
    used = config.parse_conf((tmp_path / "run" / "tvgw" / "settings.applied").read_text(encoding="utf-8"))
    used.pop("WAN_GW_USED")
    for record in ("STRICT_PORTS_USED", "CLOCK_PORT_USED", "CLOCK_PORT_PROFILE"):  # (ports) not settings
        used.pop(record)
    assert used["NAME_BINDING"] == "count" and used == verify.apply_settings(conf)
    assert DELETE not in calls(tmp_path)  # the load's own delete is inside the script, never a command


@needs_bash
def test_a_refused_table_only_warns_and_a_bad_value_stops_before_anything(tmp_path):
    keep = 'cat >"$STUB_DIR/nft-script.$n" ;;'
    refuses = STUBS["nft"].replace(
        keep, 'cat >"$STUB_DIR/nft-script.$n"; ! grep -q tvgw_names "$STUB_DIR/nft-script.$n" || exit 1 ;;'
    )
    out = run_apply(tmp_path / "refused", conf=CONF + "NAME_BINDING=count\n", stubs={"nft": refuses})
    assert out.returncode == 0, out.stderr
    assert "tvgw: names table not loaded; the live name count reads nothing" in out.stderr
    forwarding = tmp_path / "refused" / "proc" / "sys" / "net" / "ipv4" / "conf" / "eth0" / "forwarding"
    assert forwarding.read_text(encoding="utf-8") == "1\n"  # the TV is online all the same
    bad = run_apply(tmp_path / "bad", conf=CONF + "NAME_BINDING=enforce\n")
    assert bad.returncode == 1 and "NAME_BINDING must be off or count" in bad.stderr
    assert nft_changes(tmp_path / "bad") == []


@needs_bash
def test_the_check_renders_the_table_only_for_count(tmp_path):
    on = apply_check(tmp_path / "on", conf=CONF + "NAME_BINDING=count\n")
    assert on.returncode == 0, on.stderr
    rendered = checked(tmp_path / "on")
    assert rendered[-1].startswith("table inet tvgw_names\n") and on.stdout == "".join(rendered)
    off = apply_check(tmp_path / "off")
    assert off.returncode == 0 and "tvgw_names" not in off.stdout and "names:" not in off.stdout
    assert on.stdout.startswith(off.stdout)


def unit_value(key: str) -> str:
    (value,) = re.findall(rf"^{key}=(.*)$", UNIT, re.M)
    return value


def test_the_unit_holds_nothing_back_and_is_sandboxed():
    assert (unit_value("Type"), unit_value("NotifyAccess")) == ("notify", "main")
    assert "WatchdogSec" not in UNIT  # nothing waits for it, so nothing needs killing in a hurry
    assert (
        unit_value("ExecStart") == "/usr/local/bin/tvgw names-tap" and unit_value("Restart") == "on-failure"
    )
    assert f"/run/{unit_value('RuntimeDirectory')}/status.json" == nametap.STATUS
    mine = UNIT.splitlines()
    for line in (
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectControlGroups=yes",
        "PrivateTmp=yes",
        "SystemCallArchitectures=native",
        "RestrictRealtime=yes",
        "MemoryMax=128M",
        "CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_READ_SEARCH",  # the second: the query log is AdGuard Home's user's
        "AmbientCapabilities=CAP_NET_ADMIN",
        "RuntimeDirectoryMode=0750",
    ):
        assert line in mine, line
    assert not [line for line in mine if line.startswith(("Requires=", "BindsTo=", "Requisite="))]


def test_the_unit_may_speak_to_the_gateways_own_resolver_and_to_nothing_else():
    """(byname) Beside its netlink and systemd sockets, exactly one UDP socket's family and loopback."""
    assert unit_value("RestrictAddressFamilies") == "AF_INET AF_NETLINK AF_UNIX"
    assert (unit_value("IPAddressDeny"), unit_value("IPAddressAllow")) == ("any", "localhost")
    assert "PrivateNetwork" not in UNIT and nametap.RESOLVER == "127.0.0.1"


@pytest.mark.parametrize(
    ("conf", "status"),
    [
        (None, 1),
        ("", 1),
        ("NAME_BINDING=off\n", 1),
        ("NAME_BINDING=count\n", 0),
        ("NAME_BINDING=count # live\n", 0),
        ("NAME_BINDING=\n", 1),
        ("NAME_BINDING=Count\n", 255),
        ("NAME_BINDING=enforce\n", 255),
    ],
)
def test_the_units_condition_runs_it_only_when_the_settings_ask(tmp_path, conf, status):
    sh = shutil.which("sh")
    if sh is None:
        pytest.skip("needs sh")
    line = unit_value("ExecCondition")
    script = line[len("/bin/sh -c '") : -1].replace("$$", "$")
    path = tmp_path / "tvgw.conf"
    if conf is not None:
        path.write_text(conf, encoding="utf-8")
    out = subprocess.run(
        [sh, "-c", script.replace("/etc/tvgw/tvgw.conf", str(path))], capture_output=True, text=True
    )
    assert out.returncode == status, out.stderr


def installer_block(tmp_path, settings: str, enable_fails: bool = False) -> tuple[int, list[str], str]:
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("install.sh is a bash script")
    (block,) = re.findall(r"# \(namebound\) The live name count runs only.*?\nfi\n", INSTALL, re.S)
    fake = tmp_path / "systemctl"
    fails = "enable" if enable_fails else "never"
    fake.write_text(f'#!/bin/sh\necho "$*" >>{tmp_path}/calls\n[ "$1" != {fails} ]\n', encoding="utf-8")
    fake.chmod(0o755)
    (tmp_path / "calls").write_text("", encoding="utf-8")
    script = (
        f"set -euo pipefail\nPATH={tmp_path}:$PATH\n{settings}\n"
        f'restart_changed() {{ echo "restart_changed $*" >>{tmp_path}/calls; }}\n{block}echo done\n'
    )
    out = subprocess.run([bash, "-c", script], capture_output=True, text=True, encoding="utf-8")
    return (
        out.returncode,
        (tmp_path / "calls").read_text(encoding="utf-8").splitlines(),
        out.stdout + out.stderr,
    )


@pytest.mark.parametrize("settings", ["", "NAME_BINDING=off", "NAME_BINDING="])
def test_the_installer_leaves_the_unit_disabled_unless_the_settings_ask(tmp_path, settings):
    rc, got, out = installer_block(tmp_path, settings)
    assert rc == 0 and got == ["disable --now tvgw-names.service"] and out.strip() == "done"


def test_the_installer_enables_the_unit_for_count_never_fails_on_it_and_the_package_removes_it(tmp_path):
    (tmp_path / "ok").mkdir()
    rc, got, _ = installer_block(tmp_path / "ok", "NAME_BINDING=count")
    assert rc == 0 and got == ["enable --now tvgw-names.service", "restart_changed tvgw-names"]
    (tmp_path / "bad").mkdir()
    rc, got, out = installer_block(tmp_path / "bad", "NAME_BINDING=count", enable_fails=True)
    assert (
        rc == 0 and got == ["enable --now tvgw-names.service"] and "WARNING: tvgw-names did not start" in out
    )
    assert INSTALL.count("tvgw-names.service") == 2
    case = next(ln for ln in INSTALL.splitlines() if ln.strip().startswith("tvgw-dnsgate |"))
    assert "tvgw-names" in case.split(")")[0].split(" | ")
    prerm = (ROOT / "packaging" / "scripts" / "prerm").read_text(encoding="utf-8")
    assert "systemctl disable --now tvgw-names.service >/dev/null 2>&1 || true" in prerm
    example = (ROOT / "deploy" / "tvgw.conf.example").read_text(encoding="utf-8")
    assert re.search(r"^NAME_BINDING=off$", example, re.M)
