"""Decode the answer section of a raw DNS message (RFC 1035), as AdGuard stores it base64-encoded.

Only what the gateway needs: A, AAAA and CNAME records, with name compression handled, and the
response code. Names come back in master-file form (RFC 1035 section 5.1): a byte outside letters,
digits, `-` and `_` is written `\\DDD`, so a label can neither forge the `A:1.2.3.4,CNAME:x` grammar
of `answers_text` nor pass for a dot in the name it sits in.

`a_rdata` is the second reader, for the in-path gate filler (design decision 64), which holds a DNS
answer while it reads it: it takes the A records and decodes no name, so its work is linear in the
message's length whatever an upstream server wrote into it.
"""

from __future__ import annotations

import base64
import struct
from dataclasses import dataclass

TYPE_A, TYPE_CNAME, TYPE_AAAA = 1, 5, 28
TYPE_PTR, TYPE_TXT, TYPE_SRV = 12, 16, 33  # (cast) what a DNS-SD answer holds (RFC 6763)
MAX_LABEL = 63  # a length byte above this is a label type never assigned (0x40, 0x80)
MAX_NAME = 255  # octets on the wire, root label included (RFC 1035 section 2.3.4)
_LDH = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


@dataclass(frozen=True)
class Answer:
    rtype: str
    value: str
    ttl: int


class DnsFormatError(ValueError):
    pass


def _label(raw: bytes) -> str:
    return "".join(chr(b) if b in _LDH else f"\\{b:03d}" for b in raw)


def read_name(msg: bytes, off: int) -> tuple[str, int]:
    """Return (dotted name, offset after the name as it appears at `off`)."""
    labels, end = read_labels(msg, off)
    return ".".join(_label(raw) for raw in labels), end


def read_labels(msg: bytes, off: int, hops: int = 64) -> tuple[tuple[bytes, ...], int]:
    """(cast) The name at `off` as its labels, each the bytes the message holds, and the offset after the
    name as it appears there: for a name whose labels are text (a DNS-SD instance name holds spaces, dots
    and UTF-8), which `read_name` would escape. A compression pointer is followed `hops` times at most and
    only backward, to bytes before it, so no message makes the reading loop."""
    labels: list[bytes] = []
    end = None
    taken = octets = 0
    while True:
        if off >= len(msg):
            raise DnsFormatError("truncated name")
        n = msg[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(msg):
                raise DnsFormatError("truncated pointer")
            ptr = struct.unpack(">H", msg[off : off + 2])[0] & 0x3FFF
            if end is None:
                end = off + 2
            taken += 1
            if taken > hops or ptr >= off:
                raise DnsFormatError("pointer loop")
            off = ptr
            continue
        if n > MAX_LABEL:
            raise DnsFormatError("reserved label type")
        octets += n + 1
        if octets >= MAX_NAME:  # the root label has to fit too
            raise DnsFormatError("name too long")
        labels.append(msg[off + 1 : off + 1 + n])
        off += 1 + n
    return tuple(labels), (end if end is not None else off)


@dataclass(frozen=True)
class Record:
    """(cast) One resource record as the message holds it: its owner's labels, its type, and where its data
    sits in the message (a PTR's or an SRV's name may point anywhere before it)."""

    owner: tuple[bytes, ...]
    rtype: int
    start: int
    length: int


def records(msg: bytes, limit: int, hops: int = 64) -> list[Record]:
    """(cast) The answer, authority and additional records of a message, of any type, in order: at most
    `limit` of them, and nothing after those. Raises DnsFormatError where a count, a name or a length
    does not fit, as `decode_answers` does."""
    if len(msg) < 12:
        raise DnsFormatError("short header")
    qd, an, ns, ar = struct.unpack_from(">HHHH", msg, 4)
    off = 12
    for _ in range(qd):
        _, off = read_labels(msg, off, hops)
        off += 4
    if off > len(msg):
        raise DnsFormatError("truncated question")
    out: list[Record] = []
    for _ in range(min(an + ns + ar, limit)):
        owner, off = read_labels(msg, off, hops)
        if off + 10 > len(msg):
            raise DnsFormatError("truncated record")
        rtype, _, _, rdlen = struct.unpack_from(">HHIH", msg, off)
        off += 10
        if off + rdlen > len(msg):
            raise DnsFormatError("truncated rdata")
        out.append(Record(owner, rtype, off, rdlen))
        off += rdlen
    return out


def rcode(msg: bytes) -> int:
    """The response code (0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN, 5 REFUSED), -1 for less than a header."""
    return msg[3] & 0x0F if len(msg) >= 4 else -1


def decode_answers(message: bytes | str, limit: int | None = None) -> list[Answer]:
    """A/AAAA/CNAME answers of a DNS message (bytes or base64 text). Other types are skipped. (bounds)
    With `limit`, only the first `limit` records of the answer section are read, of any type, and
    nothing after them: a 64 KB answer to a name an app controls holds thousands of records, each of
    which can name a 253-character name through one pointer."""
    msg = base64.b64decode(message) if isinstance(message, str) else message
    if len(msg) < 12:
        raise DnsFormatError("short header")
    qd, an = struct.unpack(">HH", msg[4:8])
    off = 12
    for _ in range(qd):
        _, off = read_name(msg, off)
        off += 4
    if off > len(msg):
        raise DnsFormatError("truncated question")
    out: list[Answer] = []
    for _ in range(an if limit is None else min(an, limit)):
        _, off = read_name(msg, off)
        if off + 10 > len(msg):
            raise DnsFormatError("truncated record")
        rtype, _, ttl, rdlen = struct.unpack(">HHIH", msg[off : off + 10])
        off += 10
        rd = msg[off : off + rdlen]
        if len(rd) != rdlen:
            raise DnsFormatError("truncated rdata")
        if rtype == TYPE_A and rdlen == 4:
            out.append(Answer("A", ".".join(str(b) for b in rd), ttl))
        elif rtype == TYPE_AAAA and rdlen == 16:
            out.append(
                Answer("AAAA", ":".join(f"{(rd[i] << 8) | rd[i + 1]:x}" for i in range(0, 16, 2)), ttl)
            )
        elif rtype == TYPE_CNAME:
            name, end = read_name(msg, off)
            if end > off + rdlen:
                raise DnsFormatError("rdata overrun")
            out.append(Answer("CNAME", name, ttl))
        off += rdlen
    return out


def skip_name(msg: bytes, off: int) -> int:
    """The offset after the name that sits at `off`: its labels up to the root, or up to a compression
    pointer, which ends a name where it stands. The pointer is not followed, so each byte of the
    message is looked at once however the pointers are arranged."""
    start = off
    while True:
        if off >= len(msg):
            raise DnsFormatError("truncated name")
        n = msg[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(msg):
                raise DnsFormatError("truncated pointer")
            return off + 2
        if n > MAX_LABEL:
            raise DnsFormatError("reserved label type")
        off += 1 + n
        if off - start >= MAX_NAME:  # the root label has to fit too
            raise DnsFormatError("name too long")


def qname(msg: bytes) -> str | None:
    """(attention) The name the first question asks for, or None for a message without one that reads:
    what the TV looked up, which is the name it will connect to whatever CNAMEs the answer follows. The
    first name of a message sits right after the header, so its reading is bounded as `read_name`'s is."""
    if len(msg) < 12 or not struct.unpack_from(">H", msg, 4)[0]:
        return None
    try:
        return read_name(msg, 12)[0]
    except DnsFormatError:
        return None


def a_rdata(msg: bytes) -> list[bytes]:
    """The four address bytes of every A record in the answer section, in order, repeats included.
    The same records `decode_answers` returns as A, read without decoding a name: no pointer is
    followed and no string is built, so the work is bounded by the message's length. A message whose
    counts, names or record lengths do not fit raises DnsFormatError and yields nothing, as there."""
    if len(msg) < 12:
        raise DnsFormatError("short header")
    qd, an = struct.unpack_from(">HH", msg, 4)
    off = 12
    for _ in range(qd):
        off = skip_name(msg, off) + 4
    if off > len(msg):
        raise DnsFormatError("truncated question")
    out: list[bytes] = []
    for _ in range(an):
        off = skip_name(msg, off)
        if off + 10 > len(msg):
            raise DnsFormatError("truncated record")
        rtype, _, _, rdlen = struct.unpack_from(">HHIH", msg, off)
        off += 10
        if off + rdlen > len(msg):
            raise DnsFormatError("truncated rdata")
        if rtype == TYPE_A and rdlen == 4:
            out.append(msg[off : off + 4])
        off += rdlen
    return out


def answers_text(message: bytes | str) -> str | None:
    """'A:1.2.3.4,CNAME:x.y' for storage; None when the message can't be decoded."""
    try:
        return ",".join(f"{a.rtype}:{a.value}" for a in decode_answers(message))
    except (DnsFormatError, struct.error, ValueError):
        return None


def is_blocked_answer(answers: list[Answer]) -> bool:
    """AdGuard answers blocked names with 0.0.0.0 / :: in its default blocking mode."""
    addrs = [a for a in answers if a.rtype in ("A", "AAAA")]
    return bool(addrs) and all(a.value in ("0.0.0.0", "0:0:0:0:0:0:0:0") for a in addrs)
