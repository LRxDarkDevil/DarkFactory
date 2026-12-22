"""How long one plan takes for one deployment with one pinned chain: probe_chain.py URL.
Package i requires package i-1 within one major version; the last has one release; the
advisory on the first closes from 20.0.0 on, which no chain here can reach."""
import sys
import time

import httpx

http = httpx.Client(base_url=sys.argv[1], timeout=40)


def post(path, token, body, key):
    got = http.post(path, json=body, headers={"Authorization": f"Bearer {token}",
                                              "Idempotency-Key": key})
    assert got.status_code in (200, 201), got.text
    return got.json()


for length in range(4, 16):
    http.post("/_test/reset", json={
        "teams": [{"team_id": "t", "token": "t"}], "deployments": [
            {"deployment_id": "d", "team_id": "t", "criticality": 1, "windows": [0]}],
        "feed_token": "f", "scanner_token": "s", "ops_token": "o"})
    for i in range(length):
        for major in range(1, 2 if i == length - 1 else 31):
            post("/releases", "f", {
                "ecosystem": "wren", "package": f"p{i}", "version": f"{major}.0.0", "day": 0,
                "requires": [{"package": f"p{i - 1}", "range": {
                    "introduced": f"{max(1, major - 1)}.0.0", "fixed": f"{major + 2}.0.0"}}]
                if i else []}, f"{i}-{major}")
    post("/deployments/d/scans", "s", {"day": 0, "packages": [
        {"ecosystem": "wren", "package": f"p{i}", "version": "1.0.0"}
        for i in range(length)]}, "scan")
    post("/advisories", "f", {"advisory_id": "A", "ecosystem": "wren", "package": "p0",
                              "ranges": [{"introduced": None, "fixed": "20.0.0"}],
                              "severity": 50, "likelihood": 1, "day": 0}, "adv")
    began = time.perf_counter()
    try:
        ups = post("/plans", "o", {"day": 0, "slots": 1000}, "plan")["plan"]["upgrades"]
    except httpx.TimeoutException:
        print(f"{length} packages: no answer in 40 s", flush=True)
        break
    took = time.perf_counter() - began
    print(f"{length} packages: {len(ups)} upgrades, {took:.3f} s", flush=True)
    if took > 8:
        break
