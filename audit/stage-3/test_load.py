"""Ledger item 3: every request under 1 s at the largest data volume, 50 in flight.

`spread` puts the 600 advisories over all packages; `dense` puts them on the 30 packages that
every deployment runs, which is inside spec §2 and opens up to 180,000 exposures.
"""
import asyncio
import json
import random
import time
from urllib.parse import urlencode, urlsplit

import pytest

from versions import ECOSYSTEMS

from kit import FEED, OPS, SCANNER

LIMIT = 1.0


def request(method, path, token, body=None, key=None, **params):
    """A request as bytes, prepared before any clock starts, and the name of its kind."""
    content = b"" if body is None else json.dumps(body).encode()
    head = [f"{method} {path}{'?' + urlencode(params) if params else ''} HTTP/1.1", "Host: audit",
            f"Authorization: Bearer {token}", f"Content-Length: {len(content)}"]
    head += ["Content-Type: application/json"] if content else []
    head += [f"Idempotency-Key: {key}"] if key else []
    parts = path.strip("/").split("/")
    kind = f"{method} {parts[0] if len(parts) < 3 else parts[2]}" + " by id" * (len(parts) == 2)
    return "\r\n".join(head).encode() + b"\r\n\r\n" + content, kind


def flood(s, requests, width=50, plans=None):
    """Send `requests` over `width` kept connections, one in flight on each, with raw sockets:
    a client this light adds almost nothing to the times. Returns [(seconds, kind)], and puts
    the plans it is given into `plans`."""
    todo, took = iter(requests), []
    at = urlsplit(s.url)

    async def lane():
        reader, writer = await asyncio.open_connection(at.hostname, at.port, limit=2 ** 24)
        for raw, kind in todo:
            began = time.perf_counter()
            writer.write(raw)
            head = await reader.readuntil(b"\r\n\r\n")
            size = next(int(line.split(b":")[1]) for line in head.split(b"\r\n")
                        if line.lower().startswith(b"content-length:"))
            answer = await reader.readexactly(size)
            took.append((time.perf_counter() - began, kind))
            assert head[9:12] in (b"200", b"201"), (kind, head[:60], answer[:200])
            if plans is not None and kind == "POST plans":
                plans.append(json.loads(answer)["plan"])
        writer.close()

    async def all_lanes():
        await asyncio.gather(*(lane() for _ in range(width)))
    asyncio.run(all_lanes())
    return took


def named(i: int) -> dict:
    """How requests name the package `i`: the four ecosystems in turn."""
    return {"ecosystem": ECOSYSTEMS[i % 4], "package": f"lib{i:03}"}


def largest(s, dense: bool):
    """Fill the service to the limits of spec §2 with 50 requests in flight."""
    rng, count = random.Random(7), iter(range(10 ** 9))
    days = [[0], [0, 3], [0, 1, 2, 3, 4, 5, 6]]
    s.reset({"teams": [{"team_id": f"t{i}", "token": f"tok-{i}"} for i in range(20)],
             "deployments": [{"deployment_id": f"d{i:03}", "team_id": f"t{i % 20}",
                              "criticality": 1 + i % 5, "windows": days[i % 3]}
                             for i in range(300)],
             "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS})
    names = [named(i) for i in range(100)]
    releases = [{**p, "version": f"1.{v}.0", "day": 0} for p in names for v in range(29)]
    scans = [(f"/deployments/d{i:03}/scans", {"day": 0, "packages": [
        {**p, "version": f"1.{rng.randrange(4)}.0"}
        for p in (names[:30] if dense else rng.sample(names, 30))]}) for i in range(300)]
    advisories = [{"advisory_id": f"ADV-{i:04}", **names[i % (30 if dense else 100)],
                   "ranges": [{"introduced": None, "fixed": f"1.{rng.randrange(4, 29)}.0"}],
                   "severity": rng.randint(5, 100), "likelihood": rng.randint(0, 900), "day": 0}
                  for i in range(600)]
    took = flood(s, [request("GET", "/health", "")] * 1000)          # what the client itself costs
    for path, token, bodies in (("/releases", FEED, releases), (None, SCANNER, scans),
                                ("/advisories", FEED, advisories)):
        took += flood(s, [request("POST", path or b[0], token, b if path else b[1],
                                  f"fill-{next(count)}") for b in bodies])
    return took


def report(what, took):
    """Print the worst of each kind of request, and return those over the limit."""
    worst = {}
    for seconds, kind in took:
        worst.setdefault(kind, []).append(seconds)
    for kind, all_of in sorted(worst.items()):
        all_of.sort()
        print(f"{what:8} {kind:22} n {len(all_of):5}  median {all_of[len(all_of) // 2]:.3f}"
              f"  worst {all_of[-1]:.3f}")
    return [(k, round(v[-1], 3)) for k, v in worst.items() if v[-1] >= LIMIT]


@pytest.mark.parametrize("shape", ["spread", "dense"])
def test_largest(connection, shape):
    s = connection
    late = report("filling", largest(s, shape == "dense"))
    status, total = s.get("/summary")
    print(shape, "open exposures", total["open_exposures"])
    late += report("alone", flood(s, [request("POST", "/plans", OPS, {"day": day, "slots": slots},
                                            f"p{day}")
                                    for day, slots in ((1, 36), (2, 0), (7, 1000), (8, 1000))], 1))

    page = s.http.get("/dashboard").status_code == 200           # it comes after the API

    def mixed(i):
        kind = i % 10
        if kind == 0:
            return request("GET", "/summary", OPS)
        if kind in (1, 2):
            return request("GET", "/exposures", OPS, limit=500, after=f"d{i % 300:03}/A")
        if kind == 3:
            return request("GET", "/exposures", f"tok-{i % 20}", limit=500)
        if kind in (4, 5):
            return request("POST", f"/deployments/d{i % 300:03}/scans", SCANNER, {
                "day": 9, "packages": [{**named(p), "version": f"1.{i % 25}.0"}
                                       for p in range(30)]}, f"m{i}")
        if page and i % 50 == 6:
            return request("GET", "/dashboard", "")
        if kind == 6:
            return request("GET", f"/deployments/d{i % 300:03}", OPS)
        if kind == 7:
            return request("POST", "/releases", FEED, {
                **named(i % 100), "version": f"2.{i}.0", "day": 9}, f"m{i}")
        if kind == 8:
            return request("POST", f"/deployments/d{i % 300:03}/changes", OPS,
                         {"day": 9, "criticality": 1 + i % 5}, f"m{i}")
        if i < 600:
            return request("POST", f"/advisories/ADV-{i:04}/exploited", FEED, {"day": 9}, f"m{i}")
        return request("GET", f"/advisories/ADV-{i % 600:04}", OPS)

    assert s.release("2.0.0", 9, "lib000")[0] == 201
    assert s.freeze("d001", 9, 12, 9)[0] == 201 and s.yank("1.28.0", 9, "lib000")[0] == 200
    requests = [mixed(i) for i in range(1000)]
    requests.insert(500, request("POST", "/plans", OPS, {"day": 9, "slots": 36}, "p9"))
    late += report("mixed", flood(s, requests))
    began = time.perf_counter()
    status, document = s.call("GET", "/_test/export", None)
    print(f"export {time.perf_counter() - began:.2f} s")
    before = s.summary()
    began = time.perf_counter()
    assert status == 200 and s.call("POST", "/_test/import", None, document)[0] == 204
    took = time.perf_counter() - began
    print(f"import {took:.2f} s")
    assert took < 10 and s.summary() == before
    if s.container:
        began = time.perf_counter()
        s.kill()
        print(f"kill to healthy {time.perf_counter() - began:.1f} s")
        assert s.summary() == before
    assert not late, f"over {LIMIT} s: {late}"
