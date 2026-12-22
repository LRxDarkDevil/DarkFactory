"""Serve the reference model over HTTP, to try the suite itself: python serve_model.py PORT [STAGE].

State is in memory, so the restart checks do not apply to it.
"""
from __future__ import annotations

import base64
import json
import pickle
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

import rules
from model import Model

LOCK, STATE = threading.Lock(), {"model": Model()}
STATE["model"].stage = STAGE = int(sys.argv[2]) if len(sys.argv) > 2 else 3


class Handler(BaseHTTPRequestHandler):
    """One request at a time against the model."""
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, *args):  # pylint: disable=arguments-differ
        """Quiet."""

    def reply(self, status: int, body=None) -> None:
        data = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def handle_any(self) -> None:
        url = urlsplit(self.path)
        path = unquote(url.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            body = json.loads(raw)
        except ValueError:
            body = None
        with LOCK:
            if path == "/health":
                return self.reply(200, {})
            if path.startswith("/_test/"):
                return self.control(path, body)
            scheme, _, token = (self.headers.get("Authorization") or "").partition(" ")
            token = token if scheme == "Bearer" else None
            if self.command == "GET":
                body = dict(parse_qsl(url.query, keep_blank_values=True))
            return self.reply(*STATE["model"].answer(
                self.command, path, token, body, self.headers.get("Idempotency-Key")))

    def control(self, path: str, body) -> None:
        refused = 422, {"error": {"code": "validation_failed", "message": ""}}
        if path == "/_test/export":
            packed = base64.b64encode(pickle.dumps(STATE["model"])).decode()
            return self.reply(200, {"model": packed})
        try:
            if path == "/_test/import":
                STATE["model"] = pickle.loads(base64.b64decode(body["model"], validate=True))
                if STATE["model"].stage < STAGE:
                    STATE["model"].upgraded()
                    STATE["model"].stage = STAGE
            else:
                rules.reset(body)
                STATE["model"].reset(body)
        except Exception:  # pylint: disable=broad-exception-caught
            return self.reply(*refused)
        return self.reply(204)

    do_GET = do_POST = handle_any


if __name__ == "__main__":
    ThreadingHTTPServer.request_queue_size = 128
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
