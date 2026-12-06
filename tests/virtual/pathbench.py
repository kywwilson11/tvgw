"""The packets of one open connection, timed: the two ends test_virtual_path.py runs. One stdlib-only script.

    pathbench.py serve ADDRESS PORT
    pathbench.py run ADDRESS PORT PACKETS ECHOES

Both ends use one UDP socket each, so the whole run is one connection: once the far end has answered the
first datagram, every packet either way is of a connection already open, which is what nearly all of a
TV's traffic is. `serve` prints `ready` once it is bound and answers until it is killed. `run` prints one
JSON line:

    {"rtt_us": {"n": answered, "p50": ..., "p99": ...},
     "up":   {"sent": PACKETS, "ns_per_packet": ..., "delivered": ...},
     "down": {"sent": PACKETS, "ns_per_packet": ..., "delivered": ...}}

`ns_per_packet` is the sender's own time for its loop of sends, divided by their number. Between network
namespaces a datagram is carried to the far socket inside the send call that made it (a veth pair hands it
to the receive path on the sender's processor), so the figure holds the whole path through the gateway
namespace: its routing, its connection tracking and every rule the packet crosses. `delivered` is what the
other end counted; a run in which it falls far short of `sent` timed sends whose packets were dropped on
the way, and is not a measure of the path.

It is a separate script for the reason agent.py is one: each end runs inside a namespace (`ip netns exec
NS python3 -I pathbench.py ...`), and it imports nothing outside the standard library."""

from __future__ import annotations

import json
import socket
import sys
import time

SIZE = 64  # bytes of UDP payload in a timed datagram: a small packet, so the per-packet work is what shows
BUFFER = 8 << 20  # asked of the kernel for the receiving socket, so a burst waits there and is not dropped
WAIT = 2.0  # seconds an end waits for the other before it gives the exchange up
HELLO, ECHO, UP, UP_END, DOWN, DOWN_DATA, DOWN_END = b"H", b"E", b"U", b"u", b"D", b"d", b"x"


def bound(address: str | None = None, port: int = 0) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    force = getattr(socket, "SO_RCVBUFFORCE", None)  # Linux, as root: past net.core.rmem_max
    for option in (force, socket.SO_RCVBUF):
        try:
            if option is not None:
                sock.setsockopt(socket.SOL_SOCKET, option, BUFFER)
                break
        except OSError:
            continue
    if address is not None:
        sock.bind((address, port))
    return sock


def flood(send, packets: int, kind: bytes) -> int:
    """`packets` datagrams of SIZE bytes, one after another; the nanoseconds the loop took."""
    datagram = kind + bytes(SIZE - 1)
    began = time.perf_counter_ns()
    for _ in range(packets):
        try:
            send(datagram)
        except OSError:  # a full queue on the way: the datagram is lost, and `delivered` says so
            continue
    return time.perf_counter_ns() - began


def serve(address: str, port: int) -> int:
    sock = bound(address, port)
    print("ready", flush=True)
    got = 0
    while True:
        data, peer = sock.recvfrom(2048)
        kind = data[:1]
        if kind == UP:
            got += 1
        elif kind == HELLO:  # a run begins
            got = 0
            sock.sendto(data, peer)
        elif kind == ECHO:
            sock.sendto(data, peer)
        elif kind == UP_END:  # asked again when the answer was lost: the count stands until the next run
            sock.sendto(UP_END + json.dumps({"got": got}).encode(), peer)
        elif kind == DOWN:
            packets = int(data[1:])
            took = flood(lambda datagram, peer=peer: sock.sendto(datagram, peer), packets, DOWN_DATA)
            for _ in range(5):  # the end, said more than once: one of them may be lost behind the burst
                sock.sendto(DOWN_END + json.dumps({"sent": packets, "ns": took}).encode(), peer)
                time.sleep(0.02)


def asked(sock: socket.socket, question: bytes, answer: bytes, tries: int = 20) -> bytes:
    """The other end's answer to `question`, asked again until it comes: what follows `answer`'s byte."""
    for _ in range(tries):
        sock.send(question)
        deadline = time.monotonic() + WAIT / 4
        while time.monotonic() < deadline:
            try:
                data = sock.recv(2048)
            except TimeoutError:
                break
            if data[:1] == answer:
                return data[1:]
    raise TimeoutError(f"no answer to {question[:1]!r} from the far end")


def percentile(values: list[int], share: float) -> int:
    return sorted(values)[min(len(values) - 1, int(len(values) * share))] if values else 0


def run(address: str, port: int, packets: int, echoes: int) -> dict:
    sock = bound()
    sock.connect((address, port))
    sock.settimeout(WAIT / 4)
    asked(sock, HELLO, HELLO)  # the connection is open from here on
    trips: list[int] = []
    for n in range(echoes):
        probe = ECHO + n.to_bytes(8, "big")
        began = time.perf_counter_ns()
        sock.send(probe)
        try:
            while sock.recv(2048) != probe:
                pass
        except TimeoutError:
            continue
        trips.append((time.perf_counter_ns() - began) // 1000)
    sock.settimeout(None)  # a timeout would add a wait for the socket to every send, which `down` has not
    took = flood(sock.send, packets, UP)
    sock.settimeout(WAIT / 4)
    delivered = json.loads(asked(sock, UP_END, UP_END))["got"]
    up = {"sent": packets, "ns_per_packet": round(took / max(packets, 1)), "delivered": delivered}
    sock.send(DOWN + str(packets).encode())
    sock.settimeout(WAIT)
    arrived, report = 0, None
    try:
        while report is None:
            data = sock.recv(2048)
            if data[:1] == DOWN_DATA:
                arrived += 1
            elif data[:1] == DOWN_END:
                report = json.loads(data[1:])
    except TimeoutError:
        report = {"sent": packets, "ns": 0}  # every word of the end was lost: no time for this direction
    down = {
        "sent": report["sent"],
        "ns_per_packet": round(report["ns"] / max(report["sent"], 1)),
        "delivered": arrived,
    }
    rtt = {"n": len(trips), "p50": percentile(trips, 0.5), "p99": percentile(trips, 0.99)}
    return {"rtt_us": rtt, "up": up, "down": down}


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[0] == "serve":
        return serve(argv[1], int(argv[2]))
    if len(argv) == 5 and argv[0] == "run":
        print(json.dumps(run(argv[1], int(argv[2]), int(argv[3]), int(argv[4]))))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
