"""HTTP entry point for the Stage 1 service."""

import os
import socket
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from service import Service
from storage import encode


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.connection.settimeout(30)

    def request_body(self):
        length = self.headers.get("Content-Length")
        if length is None:
            if self.headers.get("Transfer-Encoding") == "chunked":
                return self.read_chunks()
            return b""
        if not length.isascii() or not length.isdecimal():
            self.close_connection = True
            return b""
        return self.rfile.read(int(length))

    def read_chunks(self):
        chunks = []
        try:
            while True:
                line = self.rfile.readline(65536)
                length = int(line.split(b";", 1)[0].strip(), 16)
                if length < 0:
                    break
                if length == 0:
                    while (line := self.rfile.readline(65536)) not in (b"\r\n", b""):
                        continue
                    return b"".join(chunks)
                chunks.append(self.rfile.read(length))
                if self.rfile.read(2) != b"\r\n":
                    break
        except (ValueError, OverflowError):
            pass
        self.close_connection = True
        return b""

    def handle_request(self):
        raw = self.request_body()
        status, body = self.server.service.request(self.command, self.path, self.headers, raw)
        payload = b"" if body is None else encode(body).encode("utf-8")
        self.send_response(status)
        if body is not None:
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD" and payload:
            self.wfile.write(payload)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = handle_request

    def log_message(self, fmt, *args):
        # Request paths may contain sensitive identifiers. Keep routine requests out of logs.
        pass


class Server(ThreadingHTTPServer):
    request_queue_size = 128

    def __init__(self, address, service):
        self.service = service
        super().__init__(address, Handler)


def main():
    sys.set_int_max_str_digits(0)
    database = os.environ.get("EXPOSURE_DATABASE", "exposure.sqlite3")
    port = int(os.environ.get("PORT", "8080"))
    service = Service(database)
    try:
        with Server(("", port), service) as server:
            server.serve_forever()
    finally:
        service.close()


if __name__ == "__main__":
    main()
