#!/usr/bin/env python3
"""Tiny llama.cpp-compatible completion fixture for the TLS lab."""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("MOCK_LLAMA_PORT", "8080"))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, _format: str, *_args: object) -> None:
        return

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        if self.path == "/health":
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_error(404)

    def do_POST(self) -> None:  # noqa: N802 - http.server API
        if self.path != "/completion":
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 1024 * 1024:
            self.send_error(413)
            return
        try:
            request = json.loads(self.rfile.read(length))
        except (ValueError, UnicodeDecodeError):
            self.send_error(400)
            return
        if not isinstance(request.get("prompt"), str):
            self.send_error(400)
            return
        payload = json.dumps(
            {
                "content": '{"is_spam":false,"is_phishing":false,"risk":0,"reason":"none"}',
                "tokens_predicted": 2,
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)


if __name__ == "__main__":
    if not 1 <= PORT <= 65_535:
        raise SystemExit("invalid MOCK_LLAMA_PORT")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
