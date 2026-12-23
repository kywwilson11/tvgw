"""(namebound) tvgw.nfnl against fixed bytes, written out here by hand from the kernel's headers (Linux 6.18:
netlink.h, nfnetlink.h, nfnetlink_log.h): what the live name count reads; the messages it sends are
test_nametap.py's. The decoders are then fed cut, flipped and random bytes: whatever arrives, they return or
raise NlError, and nothing else.

The fixtures are little-endian, as every machine tvgw runs on is (netlink headers are in the machine's
byte order); on a big-endian machine the fixed-byte tests skip and the round trips still run."""

import contextlib
import random
import struct
import sys

import pytest

from tvgw import nfnl

little_endian = pytest.mark.skipif(sys.byteorder != "little", reason="the fixtures are little-endian")


def h(text: str) -> bytes:
    """Bytes from hex with spaces and line breaks, so a fixture reads field by field."""
    return bytes.fromhex(text)


PAYLOAD = h("4500001c 00010000 4011 0000 0a0a0a01 0a0a0a11 0035 9c40 0008 0000")  # an empty UDP datagram
COPY = (
    h(
        "44000000 0004 0000 00000000 00000000"  # 68 bytes, NFNL_SUBSYS_ULOG<<8 | PACKET, from the kernel
        "02 00 0008"  # nfgenmsg: AF_INET, log group 8 in network order
        "0800 0100 0800 03 00"  # NFULA_PACKET_HDR: ETH_P_IP, hook 3 (output), padding
        "0500 0a00 00 000000"  # NFULA_PREFIX: an empty one, padding
        "2000 0900"  # NFULA_PAYLOAD, 28 bytes
    )
    + PAYLOAD
)
ENOENT_FOR_11 = h(
    "24000000 0200 0000 0b000000 39300000"  # NLMSG_ERROR, to seq 11
    "feffffff"  # -2
    "68000000 0c0a 0104 0b000000 00000000"  # the header of the message it answers
)


def ack_bytes(seq: int, error: int = 0) -> bytes:
    """An NLMSG_ERROR datagram as the kernel builds it: the error and the header it answers."""
    inner = nfnl.NLMSG_HDR.pack(20, 0, 0, seq, 0)
    return nfnl.NLMSG_HDR.pack(16 + 4 + 16, nfnl.NLMSG_ERROR, 0, seq, 0) + struct.pack("=i", -error) + inner


def test_an_attribute_that_cannot_carry_its_length_is_refused():
    with pytest.raises(ValueError):
        nfnl.attr(1, bytes(0x10000))


@little_endian
def test_a_copied_packet_is_read_out_of_the_kernels_message():
    (msg,) = nfnl.messages(COPY)
    assert nfnl.log_packet(msg) == PAYLOAD
    assert nfnl.ack(msg) is None


@little_endian
def test_an_error_names_the_message_it_answers():
    (msg,) = nfnl.messages(ENOENT_FOR_11)
    assert nfnl.ack(msg) == (11, 2)
    assert nfnl.log_packet(msg) is None
    assert nfnl.ack(next(nfnl.messages(ack_bytes(12)))) == (12, 0)


def test_messages_stops_at_a_length_that_does_not_fit():
    two = COPY + ack_bytes(3)
    assert [m.kind for m in nfnl.messages(two)] == [0x0400, nfnl.NLMSG_ERROR]
    assert list(nfnl.messages(b"")) == [] and list(nfnl.messages(b"\x00" * 15)) == []
    for bad in (
        struct.pack("=IHHII", 8, 0, 0, 0, 0),  # shorter than its own header
        struct.pack("=IHHII", 64, 0, 0, 0, 0) + b"\x00" * 8,  # longer than the datagram
    ):
        with pytest.raises(nfnl.NlError):
            list(nfnl.messages(bad))


def test_attrs_is_bounded_and_strict_about_lengths():
    one = nfnl.attr(7, b"abc")
    assert nfnl.attrs(one) == {7: b"abc"}
    assert nfnl.attrs(nfnl.attr(7, b"abc", nested=True)) == {7: b"abc"}  # the nested flag is not the type
    assert nfnl.attrs(nfnl.attr(7, b"first") + nfnl.attr(7, b"second")) == {7: b"first"}
    assert nfnl.attrs(one + b"\x00\x00") == {7: b"abc"}  # less than a header left: padding
    with pytest.raises(nfnl.NlError):
        nfnl.attrs(struct.pack("=HH", 3, 1))  # shorter than its header
    with pytest.raises(nfnl.NlError):
        nfnl.attrs(struct.pack("=HH", 40, 1) + b"abcd")  # longer than what is left
    with pytest.raises(nfnl.NlError):
        nfnl.attrs(nfnl.attr(1, b"") * (nfnl.MAX_ATTRS + 1))
    assert (
        len(nfnl.attrs(b"".join(nfnl.attr(n, b"") for n in range(1, nfnl.MAX_ATTRS + 1)))) == nfnl.MAX_ATTRS
    )


def decode(data: bytes) -> None:
    """Everything the name count does with a datagram from the kernel."""
    for msg in nfnl.messages(data):
        with contextlib.suppress(nfnl.NlError):
            nfnl.log_packet(msg)
        with contextlib.suppress(nfnl.NlError):
            nfnl.ack(msg)


def test_no_bytes_make_the_decoders_raise_anything_but_nlerror():
    """Truncations and single-byte changes of every real message, and random noise: fuzzing with a
    fixed seed, so a failure names its input."""
    rng = random.Random(64)
    seeds = [COPY, ENOENT_FOR_11, nfnl.log_bind(8, 1, 4096), COPY + ack_bytes(1) + COPY]
    cases = [s[:n] for s in seeds for n in range(len(s) + 1)]
    for s in seeds:
        for _ in range(400):
            b = bytearray(s)
            for _ in range(rng.randint(1, 3)):
                b[rng.randrange(len(b))] = rng.randrange(256)
            cases.append(bytes(b))
    cases += [rng.randbytes(rng.randrange(0, 200)) for _ in range(2000)]
    for data in cases:
        with contextlib.suppress(nfnl.NlError):
            decode(data)
