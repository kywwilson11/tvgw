"""nfnetlink, the few messages the live name count speaks (design decision 70): the kernel's log groups
(nfnetlink_log: bind, the copies it hands over), encoded and decoded by hand on the standard library.

Everything here is a pure function over bytes, so every message is tested against fixed bytes on any machine;
the socket that carries them is opened in `tvgw.nametap`. The layouts are the kernel's
(`include/uapi/linux/netlink.h`, `netfilter/nfnetlink.h`, `netfilter/nfnetlink_log.h`, read at v6.18): a
netlink header in the machine's byte order, then `nfgenmsg` (family, version, a 16-bit resource id in network
order), then attributes, each a 16-bit length and a 16-bit type in the machine's order with its payload
padded to four bytes. The values inside the attributes are in network order.

The decoders read what the kernel sent, and still trust nothing: a length that does not fit ends the
walk with `NlError`, an attribute walk is bounded, and no input can make them raise anything else.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator
from dataclasses import dataclass

NETLINK_NETFILTER = 12
# socket-level names Python's socket module does not carry on every platform (linux/socket.h, netlink.h)
AF_NETLINK = 16
SO_RCVBUFFORCE = 33

NLMSG_ERROR = 2
NLM_F_REQUEST = 0x001
NLM_F_ACK = 0x004
NLA_F_NESTED = 0x8000
NLA_TYPE_MASK = 0x3FFF  # without NLA_F_NESTED and NLA_F_NET_BYTEORDER
NLMSG_HDR = struct.Struct("=IHHII")  # length, type, flags, sequence, port id
NLA_HDR = struct.Struct("=HH")  # length (header included, padding not), type
NFGENMSG = struct.Struct(">BBH")  # family, version, resource id (a log group)
NFGENMSG_LEN = 4
MAX_ATTRS = 64  # one message's attributes: a copy carries about ten, an error none

# (namebound) nfnetlink_log: the copies `log group N` hands over (netfilter/nfnetlink_log.h at v6.18)
NFNL_SUBSYS_ULOG = 4
NFULNL_MSG_PACKET = 0
NFULNL_MSG_CONFIG = 1
NFULA_PACKET_HDR = 1
NFULA_PAYLOAD = 9
NFULA_PREFIX = 10
NFULA_CFG_CMD = 1
NFULA_CFG_MODE = 2
NFULNL_CFG_CMD_BIND = 1
NFULNL_CFG_CMD_UNBIND = 2
NFULNL_COPY_PACKET = 2


class NlError(ValueError):
    """A netlink message that does not parse."""


# --- encoding ----------------------------------------------------------------------------------------


def _pad(data: bytes) -> bytes:
    return data + b"\x00" * (-len(data) % 4)


def attr(kind: int, payload: bytes, nested: bool = False) -> bytes:
    """One attribute: the length counts the header and the payload, not the padding after it."""
    if len(payload) > 0xFFFF - NLA_HDR.size:
        raise ValueError(f"attribute payload of {len(payload)} bytes does not fit a 16-bit length")
    head = NLA_HDR.pack(NLA_HDR.size + len(payload), kind | (NLA_F_NESTED if nested else 0))
    return _pad(head + payload)


def message(kind: int, flags: int, seq: int, family: int, res_id: int, attrs: bytes = b"") -> bytes:
    """One nfnetlink message: the netlink header, nfgenmsg, the attributes. The port id is 0: the
    kernel fills in the sender's."""
    body = NFGENMSG.pack(family, 0, res_id) + attrs
    return _pad(NLMSG_HDR.pack(NLMSG_HDR.size + len(body), kind, flags | NLM_F_REQUEST, seq, 0) + body)


def log_bind(group: int, seq: int, copy_range: int) -> bytes:
    """(namebound) Bind NFLOG group `group` to the sending socket, whole packets copied up to
    `copy_range` bytes (the rule's own snaplen cuts first). A group takes one socket: a second bind is
    refused with EBUSY. Nothing waits on a log group: the kernel copies the packet and the packet goes on,
    so a socket bound here, slow or gone, holds back no packet of anyone's."""
    attrs = attr(NFULA_CFG_CMD, struct.pack(">B", NFULNL_CFG_CMD_BIND)) + attr(
        NFULA_CFG_MODE, struct.pack(">IBB", copy_range, NFULNL_COPY_PACKET, 0)
    )
    return message((NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG, NLM_F_ACK, seq, 0, group, attrs)


def log_unbind(group: int, seq: int) -> bytes:
    """(namebound) Let go of NFLOG group `group`."""
    attrs = attr(NFULA_CFG_CMD, struct.pack(">B", NFULNL_CFG_CMD_UNBIND))
    return message((NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG, NLM_F_ACK, seq, 0, group, attrs)


# --- decoding ----------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Msg:
    kind: int
    flags: int
    seq: int
    body: bytes  # after the netlink header: nfgenmsg and attributes, or an error's payload


def messages(data: bytes) -> Iterator[Msg]:
    """The netlink messages of one datagram. A header whose length does not fit what is left raises
    NlError; trailing bytes shorter than a header are padding and end the walk."""
    off = 0
    while len(data) - off >= NLMSG_HDR.size:
        length, kind, flags, seq, _pid = NLMSG_HDR.unpack_from(data, off)
        if length < NLMSG_HDR.size or length > len(data) - off:
            raise NlError(f"message length {length} at offset {off} of {len(data)}")
        yield Msg(kind, flags, seq, data[off + NLMSG_HDR.size : off + length])
        off += (length + 3) & ~3


def attrs(data: bytes, limit: int = MAX_ATTRS) -> dict[int, bytes]:
    """type -> payload for one level of attributes (the first of a repeated type wins). The walk stops
    with NlError at a length that does not fit, and after `limit` attributes."""
    out: dict[int, bytes] = {}
    off = n = 0
    while len(data) - off >= NLA_HDR.size:
        length, kind = NLA_HDR.unpack_from(data, off)
        if length < NLA_HDR.size or length > len(data) - off:
            raise NlError(f"attribute length {length} at offset {off} of {len(data)}")
        n += 1
        if n > limit:
            raise NlError(f"more than {limit} attributes")
        out.setdefault(kind & NLA_TYPE_MASK, data[off + NLA_HDR.size : off + length])
        off += (length + 3) & ~3
    return out


def log_packet(msg: Msg) -> bytes | None:
    """(namebound) The packet, from its IP header on, of an NFULNL_MSG_PACKET message; None for any other
    message and for a copy that carries no payload."""
    if msg.kind != (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET:
        return None
    if len(msg.body) < NFGENMSG_LEN:
        raise NlError("log message shorter than nfgenmsg")
    return attrs(msg.body[NFGENMSG_LEN:]).get(NFULA_PAYLOAD)


def ack(msg: Msg) -> tuple[int, int] | None:
    """(the sequence number it answers, errno) for an NLMSG_ERROR message, errno 0 being a plain
    acknowledgement; None for any other message. The kernel's error is negative; the errno returned is
    positive."""
    if msg.kind != NLMSG_ERROR:
        return None
    if len(msg.body) < 4 + NLMSG_HDR.size:
        raise NlError("error message shorter than its header")
    (error,) = struct.unpack_from("=i", msg.body)
    _length, _kind, _flags, seq, _pid = NLMSG_HDR.unpack_from(msg.body, 4)
    return seq, -error
