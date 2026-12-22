"""ASGI entry point for the Stage 1 service."""

import asyncio
import os
import sys
from concurrent.futures import Future

import uvicorn

from service import Service
from storage import encode


REQUEST_HEADERS = {
    b"authorization": "Authorization",
    b"idempotency-key": "Idempotency-Key",
}
JSON_HEADER = (b"content-type", b"application/json")


def encode_reply(reply):
    status, body = reply
    if body is None:
        return status, [], b""
    payload = encode(body).encode("utf-8")
    return status, [JSON_HEADER, (b"content-length", str(len(payload)).encode())], payload


class Application:
    def __init__(self, service):
        self.service = service

    async def __call__(self, scope, receive, send):
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body.extend(message["body"])
            if not message.get("more_body", False):
                break

        method = scope["method"]
        path = scope["raw_path"].decode("latin-1")
        query = scope["query_string"].decode("latin-1")
        url = f"{path}?{query}" if query else path
        headers = {}
        for name, value in scope["headers"]:
            if name in REQUEST_HEADERS:
                headers.setdefault(REQUEST_HEADERS[name], value.decode("latin-1"))

        args = (method, url, headers, body)
        if path.startswith("/_test/"):
            # Transferring a full fleet can require substantial JSON and disk work.
            status, response_headers, payload = await asyncio.to_thread(self.transfer, args)
        else:
            reply = self.service.dispatch(*args)
            if isinstance(reply, Future):
                # A disconnected client must not cancel an operation already in the journal queue.
                reply = await asyncio.shield(asyncio.wrap_future(reply))
            status, response_headers, payload = encode_reply(reply)

        await send({"type": "http.response.start", "status": status, "headers": response_headers})
        await send({"type": "http.response.body", "body": payload})

    def transfer(self, args):
        return encode_reply(self.service.request(*args))


def main():
    sys.set_int_max_str_digits(0)
    database = os.environ.get("EXPOSURE_DATABASE", "exposure.sqlite3")
    port = int(os.environ.get("PORT", "8080"))
    service = Service(database)
    try:
        uvicorn.run(Application(service), host="0.0.0.0", port=port, interface="asgi3",
                    http="h11", loop="asyncio", lifespan="off", proxy_headers=False,
                    access_log=False, backlog=256, timeout_keep_alive=30)
    finally:
        service.close()


if __name__ == "__main__":
    main()
