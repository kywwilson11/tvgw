"""(cast) The cast door's announcement (design decision 126). With CAST=airplay the firewall hands a home
device's AirPlay connections to the gateway's own address on to the TV; this module tells the home
network that the TV is there. It asks the TV for its AirPlay record (one DNS-SD question, the way a phone
asks, but sent to the TV alone), keeps what it read, and writes it as one of avahi's static services, so
avahi announces the TV's name, port and record from the gateway's address.

The TV's answer is read as its neighbours read untrusted bytes: within fixed bounds, and anything outside
them is no record at all. Only `_airplay._tcp` is announced, and only on port 7000, the one the firewall
hands on.
"""

from __future__ import annotations

import json
import struct
import time
from dataclasses import dataclass
from xml.sax.saxutils import escape

from tvgw import dnsmsg, dnsq, durable

SERVICE = (b"_airplay", b"_tcp", b"local")  # what is asked for: the TV's AirPlay service
PORT = 7000  # the one port tvgw-apply hands on to the TV (CAST_PORT in deploy/nftables/apply/cast.sh)
MDNS_PORT = 5353  # the TV's own responder, asked from an unbound port: it answers that port alone
TIMEOUT = 2.0  # seconds for each question
READ_MAX = 9000  # bytes of an answer read: an mDNS message may be up to 9,000 bytes (RFC 6762 section 17)
FOLLOW_UPS = 2  # questions after the first, only for what the first answer lacked: TXT, then SRV
HOPS = 16  # compression pointers followed in one name, each to bytes before it
RECORDS_MAX = 64  # resource records read in one answer
TXT_MAX = 32  # strings in the record
TXT_BYTES = 1300  # bytes of the record's strings in all
NAME_MAX = 63  # bytes of the instance name, its one label
RECORD = "/var/lib/tvgw/cast/record.json"  # what the TV gave last, 0600 (tvgw-cast.service's StateDirectory)
ANNOUNCEMENT = "/etc/avahi/services/tvgw-cast.service"  # avahi reads its directory, and needs no signal


@dataclass(frozen=True)
class Record:
    """What the TV says of its AirPlay service: its name on the home network, its port, and the strings
    of its TXT record in the TV's order."""

    name: str
    port: int
    txt: tuple[str, ...]


def _text(raw: bytes) -> str | None:
    """`raw` as UTF-8 text without a control character, or None."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return None if any(ord(ch) < 0x20 or 0x7F <= ord(ch) < 0xA0 for ch in text) else text


def _same(a: tuple[bytes, ...], b: tuple[bytes, ...]) -> bool:
    """Two names compared as DNS compares them: ASCII letters in any case, every other byte as it is."""
    return len(a) == len(b) and all(x.lower() == y.lower() for x, y in zip(a, b, strict=True))


def _txt(rdata: bytes) -> tuple[str, ...] | None:
    """A TXT record's strings, or None outside the bounds."""
    strings, off = [], 0
    while off < len(rdata):
        n = rdata[off]
        raw = rdata[off + 1 : off + 1 + n]
        if len(raw) != n or len(strings) == TXT_MAX:
            return None
        text = _text(raw)
        if text is None:
            return None
        strings.append(text)
        off += 1 + n
    if sum(len(s.encode("utf-8")) for s in strings) > TXT_BYTES:
        return None
    return tuple(strings)


@dataclass
class _Read:
    """What the answers read so far hold of the record."""

    instance: tuple[bytes, ...] | None = None
    port: int | None = None
    txt: tuple[str, ...] | None = None


def read_answer(msg: bytes, found: _Read) -> bool:
    """Add what one answer holds to `found`: the instance its first PTR for SERVICE names, and that
    instance's SRV port and TXT strings. False for an answer outside the bounds, which adds nothing."""
    try:
        rows = dnsmsg.records(msg, RECORDS_MAX, HOPS)
        instance = found.instance
        for r in rows:
            if r.rtype == dnsmsg.TYPE_PTR and instance is None and _same(r.owner, SERVICE):
                target, end = dnsmsg.read_labels(msg, r.start, HOPS)
                if end != r.start + r.length or len(target) != 4 or not _same(target[1:], SERVICE):
                    return False
                if not 1 <= len(target[0]) <= NAME_MAX or _text(target[0]) is None:
                    return False
                instance = target
        port, txt = found.port, found.txt
        for r in rows:
            if instance is None or not _same(r.owner, instance):
                continue
            data = msg[r.start : r.start + r.length]
            if r.rtype == dnsmsg.TYPE_SRV and port is None:
                if r.length < 7:
                    return False
                port = struct.unpack_from(">H", data, 4)[0]
                if port == 0:
                    return False
            elif r.rtype == dnsmsg.TYPE_TXT and txt is None:
                txt = _txt(data)
                if txt is None:
                    return False
    except (dnsmsg.DnsFormatError, struct.error, IndexError):
        return False
    found.instance, found.port, found.txt = instance, port, txt
    return True


def ask(tv_ip: str, query=dnsq.query) -> Record | None:
    """The TV's AirPlay record: one question for SERVICE's pointers to the TV's own responder, and at most
    FOLLOW_UPS more, TXT then SRV of the instance, only for what the first answer's sections lacked. None
    when the TV did not answer, or answered outside the bounds."""
    found = _Read()

    def asked(name, qtype: int) -> bool:
        data = query(name, tv_ip, TIMEOUT, MDNS_PORT, qtype, READ_MAX)
        return data is not None and read_answer(data, found)

    if not asked(SERVICE, dnsmsg.TYPE_PTR) or found.instance is None:
        return None
    if found.txt is None and not asked(found.instance, dnsmsg.TYPE_TXT):
        return None
    if found.port is None and not asked(found.instance, dnsmsg.TYPE_SRV):
        return None
    if found.port is None or found.txt is None:
        return None
    name = _text(found.instance[0])
    return None if name is None else Record(name, found.port, found.txt)


def _x(text: str) -> str:
    return escape(text, {'"': "&quot;"})


def service_file(record: Record) -> str:
    """avahi's static service for `record`: the TV's name and its TXT strings, on PORT, with no host name,
    so avahi announces it at the gateway's own address, where the firewall hands it on."""
    txt = "".join(f"    <txt-record>{_x(s)}</txt-record>\n" for s in record.txt)
    return (
        '<?xml version="1.0" standalone="no"?>\n'
        '<!DOCTYPE service-group SYSTEM "avahi-service.dtd">\n'
        "<!-- tvgw: the TV's AirPlay record, announced from the gateway"
        " (CAST=airplay, design decision 126).\n"
        "     Written by tvgw cast; taken away when CAST=off. -->\n"
        "<service-group>\n"
        f"  <name>{_x(record.name)}</name>\n"
        '  <service protocol="ipv4">\n'
        "    <type>_airplay._tcp</type>\n"
        f"    <port>{PORT}</port>\n"
        f"{txt}"
        "  </service>\n"
        "</service-group>\n"
    )


def stored(path: str = RECORD) -> tuple[Record, float] | None:
    """The record the TV gave last and when it was read, or None for none, or one that does not read."""
    try:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
        record = Record(str(doc["name"]), int(doc["port"]), tuple(str(s) for s in doc["txt"]))
        read = float(doc["read"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return record, read


@dataclass(frozen=True)
class Refreshed:
    """What a refresh found: the TV's record, or None when it did not answer; and whether it wrote."""

    record: Record | None
    wrote: bool

    def line(self) -> str:
        if self.record is None:
            return "The TV did not answer. Is it on, and is AirPlay switched on in its settings?"
        if self.record.port != PORT:
            return f"The TV's AirPlay port is {self.record.port}, not {PORT}: nothing is announced."
        return f'The TV answered as "{self.record.name}". Your home network can see it now.'


def refresh(
    tv_ip: str, record_path: str = RECORD, announcement: str = ANNOUNCEMENT, ask=ask, now=time.time
) -> Refreshed:
    """Ask the TV; when it answers on PORT with a record other than the stored one, keep the record and
    write the announcement, each whole. No answer, or another port, keeps what is there."""
    record = ask(tv_ip)
    if record is None or record.port != PORT:
        return Refreshed(record, False)
    last = stored(record_path)
    if last is not None and last[0] == record and announced(announcement) == service_file(record):
        return Refreshed(record, False)
    doc = {"name": record.name, "port": record.port, "txt": list(record.txt), "read": now()}
    durable.replace(record_path, json.dumps(doc, ensure_ascii=False) + "\n", mode=0o600)
    durable.replace(announcement, service_file(record), mode=0o644)
    return Refreshed(record, True)


def announced(path: str = ANNOUNCEMENT) -> str | None:
    """The announcement as it stands, or None. (verify) The cast check compares it with the record's."""
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except (OSError, UnicodeDecodeError):
        return None


def status_line(on: bool, record_path: str = RECORD, now: float | None = None) -> str:
    """`tvgw cast`'s one line."""
    if not on:
        return (
            "Casting is off: nothing on your home network can reach the TV. To switch it on, set"
            " CAST=airplay in /etc/tvgw/tvgw.conf and run the installer again."
        )
    last = stored(record_path)
    if last is None:
        return (
            "Casting is on, but the TV has not given its AirPlay record yet. It is asked every hour;"
            " with the TV on, run: sudo tvgw cast --refresh"
        )
    record, read = last
    when = time.strftime("on %Y-%m-%d at %H:%M", time.localtime(read))
    return (
        f'Casting is on. Your home network sees the TV as "{record.name}". Its AirPlay record was read'
        f" from the TV {when}."
    )


def without_peers(listing: str) -> str:
    """A stateless listing without the elements of the cast door's set, `cast_peers`: the devices casting
    now, which come and go with the traffic. Any other listing comes back as it is. tvgw-apply's
    cast_listing and install.sh's without_casts read the same lines the same way, so verify compares what
    the apply and the guard's unit kept with the live tables as they do."""
    out, in_set, skip = [], False, False
    for line in listing.splitlines(keepends=True):
        words = line.split()
        if words[:3] == ["set", "cast_peers", "{"]:
            in_set = True
        if in_set and words[:1] == ["elements"]:
            skip = True
        if skip:
            skip = "}" not in line
            continue
        if in_set and words[:1] == ["}"]:
            in_set = False
        out.append(line)
    return "".join(out)
