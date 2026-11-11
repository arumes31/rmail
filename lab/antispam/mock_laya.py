#!/usr/bin/env python3
"""Tiny Laya-compatible HTTP fixture for the TLS lab.

It is not a model and is never used outside the isolated lab. It validates the
method/path/model/state shape, optionally requires the bearer token, and returns
the fixed five-answer response used by the real /v1/systemone contract.
"""

from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("MOCK_LAYA_PORT", "8000"))
BEARER = os.environ.get("MOCK_LAYA_BEARER")

ANSWERS = {
    "is_spam": {"type": "noul", "noul": 0.50},
    "is_phishing": {"type": "noul", "noul": 0.0},
    "is_bulk": {"type": "noul", "noul": 0.0},
    "is_auto_reply": {"type": "noul", "noul": 0.0},
    "risk": {
        "type": "score",
        "score": 2.5,
        "confidence": 0.9,
        "probabilities": {"0": 0.1, "1": 0.2, "2": 0.6, "3": 0.1},
        "legend": {"0": "benign", "1": "low", "2": "elevated", "3": "high"},
    },
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, _format: str, *_args: object) -> None:
        return

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        if self.path == "/health":
            self._send(200, {"status": "ok"})
            return
        self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802 - http.server API
        if self.path != "/v1/systemone":
            self._send(404, {"error": "not found"})
            return
        if BEARER:
            if self.headers.get("Authorization") != f"Bearer {BEARER}":
                self._send(401, {"error": "unauthorized"})
                return
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 1024 * 1024:
            self._send(413, {"error": "bad length"})
            return
        try:
            request = json.loads(self.rfile.read(length))
        except (ValueError, UnicodeDecodeError):
            self._send(400, {"error": "bad json"})
            return
        if request.get("model") != "multilingual" or not isinstance(
            request.get("state"), str
        ):
            self._send(400, {"error": "bad request shape"})
            return
        self._send(
            200,
            {
                "model": "laya-rl-agent",
                "answers": ANSWERS,
                "usage": {"input_tokens": 42, "output_tokens": 0},
            },
        )


if __name__ == "__main__":
    if not 1 <= PORT <= 65_535:
        sys.exit("invalid MOCK_LAYA_PORT")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
