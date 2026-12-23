"""A stand-in for the analyst's API on loopback: every request gets one streamed answer, with one proposal that
asks for nothing (stdlib only).

Run inside the container as `python3 -I api.py <port>`. It lets the analyst's run go past its request, to the
verdicts it stores and the files it writes, with no key of anyone's and nothing sent outside."""

from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

ANSWER = {
    "summary": "One name to watch.",
    "nothing_to_do": False,
    "proposals": [
        {
            "kind": "watch",
            "name": "example.com",
            "rule": "",
            "reason": "A name of the test's.",
            "evidence": [],
            "risk": "low",
            "rollback": "",
        }
    ],
}
MESSAGE = {"id": "msg_test", "type": "message", "role": "assistant", "model": "test", "content": []}
EVENTS = (
    {
        "type": "message_start",
        "message": {
            **MESSAGE,
            "stop_reason": None,
            "stop_sequence": None,
            "usage": {"input_tokens": 1, "output_tokens": 1},
        },
    },
    {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
    {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": json.dumps(ANSWER)}},
    {"type": "content_block_stop", "index": 0},
    {
        "type": "message_delta",
        "delta": {"stop_reason": "end_turn", "stop_sequence": None},
        "usage": {"output_tokens": 1},
    },
    {"type": "message_stop"},
)


class Api(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        self.rfile.read(int(self.headers.get("content-length", 0)))
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()
        for event in EVENTS:
            self.wfile.write(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode())


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", int(sys.argv[1])), Api).serve_forever()
