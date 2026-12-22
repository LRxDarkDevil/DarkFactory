"""Ledger item 3: every request under 1 s at the largest data volume, 50 in flight.

`spread` puts the 600 advisories over all packages; `dense` puts them on the 30 packages that
every deployment runs, which is inside spec §2 and opens up to 180,000 exposures.
"""
import random
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from kit import FEED, OPS, SCANNER

LIMIT = 1.0


def timed(s, method, path, token, body=None, key=None, **params):
    began = time.perf_counter()
    status, answer = s.call(method, path, token, body, key, **params)
    took = time.perf_counter() - began
    assert status in (200, 201, 204), (path, status, answer)
    parts = path.strip("/").split("/")
    return took, f"{method} {parts[0] if len(parts) < 3 else parts[2]}" + \
        (" by id" if len(parts) == 2 else ""), answer


def largest(s, dense: bool):
    """Fill the service to the limits of spec §2 with 50 requests in flight."""
    rng, count = random.Random(7), iter(range(10 ** 9))
    days = [[0], [0, 3], [0, 1, 2, 3, 4, 5, 6]]
    s.reset({"teams": [{"team_id": f"t{i}", "token": f"tok-{i}"} for i in range(20)],
             "deployments": [{"deployment_id": f"d{i:03}", "team_id": f"t{i % 20}",
                              "criticality": 1 + i % 5, "windows": days[i % 3]}
                             for i in range(300)],
             "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS})
    names = [f"lib{i:03}" for i in range(100)]
    releases = [{"package": p, "version": f"1.{v}.0", "day": 0} for p in names for v in range(29)]
    scans = [(f"/deployments/d{i:03}/scans", {"day": 0, "packages": [
        {"package": p, "version": f"1.{rng.randrange(4)}.0"}
        for p in (names[:30] if dense else rng.sample(names, 30))]}) for i in range(300)]
    advisories = [{"advisory_id": f"ADV-{i:04}", "package": names[i % (30 if dense else 100)],
                   "ranges": [{"introduced": None, "fixed": f"1.{rng.randrange(4, 29)}.0"}],
                   "severity": rng.randint(5, 100), "likelihood": rng.randint(0, 900), "day": 0}
                  for i in range(600)]
    took = []
    with ThreadPoolExecutor(50) as pool:
        for path, token, bodies in (("/releases", FEED, releases), (None, SCANNER, scans),
                                    ("/advisories", FEED, advisories)):
            took += pool.map(lambda b, p=path, t=token: timed(
                s, "POST", p or b[0], t, b if p else b[1], f"fill-{next(count)}"), bodies)
    return took


def report(what, took):
    """Print the worst of each kind of request, and return those over the limit."""
    worst = {}
    for seconds, kind, _ in took:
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
    late += report("alone", [timed(s, "POST", "/plans", OPS, {"day": day, "slots": slots},
                                   f"p{day}")
                             for day, slots in ((1, 36), (2, 0), (7, 1000), (8, 1000))])

    def mixed(i):
        kind = i % 10
        if kind == 0:
            return timed(s, "GET", "/summary", OPS)
        if kind in (1, 2):
            return timed(s, "GET", "/exposures", OPS, limit=500, after=f"d{i % 300:03}/A")
        if kind == 3:
            return timed(s, "GET", "/exposures", f"tok-{i % 20}", limit=500)
        if kind in (4, 5):
            return timed(s, "POST", f"/deployments/d{i % 300:03}/scans", SCANNER, {
                "day": 9, "packages": [{"package": f"lib{p:03}", "version": f"1.{i % 25}.0"}
                                       for p in range(30)]}, f"m{i}")
        if kind == 6:
            return timed(s, "GET", f"/deployments/d{i % 300:03}", OPS)
        if kind == 7:
            return timed(s, "POST", "/releases", FEED, {
                "package": f"lib{i % 100:03}", "version": f"2.{i}.0", "day": 9}, f"m{i}")
        if kind == 8:
            return timed(s, "POST", f"/deployments/d{i % 300:03}/changes", OPS,
                         {"day": 9, "criticality": 1 + i % 5}, f"m{i}")
        if i < 600:
            return timed(s, "POST", f"/advisories/ADV-{i:04}/exploited", FEED, {"day": 9}, f"m{i}")
        return timed(s, "GET", f"/advisories/ADV-{i % 600:04}", OPS)

    assert s.release("2.0.0", 9, "lib000")[0] == 201
    with ThreadPoolExecutor(50) as pool:
        plan = pool.submit(timed, s, "POST", "/plans", OPS, {"day": 9, "slots": 36}, "p9")
        late += report("mixed", [*pool.map(mixed, range(1000)), plan.result()])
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
