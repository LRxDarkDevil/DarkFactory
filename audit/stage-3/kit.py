"""What every check uses: a client, a small fleet, and short forms of each request."""
from __future__ import annotations

import subprocess
import sys
import time
import uuid

import httpx

FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"
DOCKER = ["docker"] if sys.platform == "linux" else ["wsl", "-d", "Ubuntu", "--", "docker"]


def fleet(**changes) -> dict:
    """Three deployments: d1 (t1, crit 3, day 0), d2 (t2, 5, days 0 and 3), d3 (t1, 1, daily)."""
    return {"teams": [{"team_id": "t1", "token": "tok-1"}, {"team_id": "t2", "token": "tok-2"}],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 3]},
                {"deployment_id": "d3", "team_id": "t1", "criticality": 1,
                 "windows": [0, 1, 2, 3, 4, 5, 6]}],
            "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS, **changes}


def named(got, want):
    """The parts of `got` that `want` names: a response may carry more fields."""
    if isinstance(want, dict) and isinstance(got, dict):
        return {k: named(got.get(k, "(missing)"), v) for k, v in want.items()}
    if isinstance(want, list) and isinstance(got, list) and len(got) == len(want):
        return [named(g, w) for g, w in zip(got, want)]
    return got


def unplain(value):
    """`value` as stage 1 wrote it, after checking that each record naming a package says that
    it is in `plain` (item 39), and that nothing requires anything (items 66, 68)."""
    if isinstance(value, list):
        return [unplain(one) for one in value]
    if not isinstance(value, dict):
        return value
    if "package" in value:
        assert value.get("ecosystem") == "plain", value
        assert value.get("requires", []) == [], value
        assert "fix_by" not in value or value.get("via") == [value["package"]], value
    if set(value) == {"release"}:
        assert "requires" in value["release"], value
    return {k: unplain(v) for k, v in value.items() if k not in ("ecosystem", "requires", "via")}


class Service:
    """The service under test. Every call returns (status, parsed body or None)."""

    def __init__(self, url: str, container: str | None = None):
        self.url, self.container = url.rstrip("/"), container
        self.http = httpx.Client(base_url=self.url, timeout=10, limits=httpx.Limits(
            max_connections=60, max_keepalive_connections=60))
        self.slowest = (0.0, "")
        self.stage_1_view = False       # drop what stages 2 and 3 added to answers

    def call(self, method, path, token=OPS, body=None, key=None, raw=None, headers=None, **params):  # pylint: disable=too-many-arguments,too-many-positional-arguments
        head = {**({"Authorization": f"Bearer {token}"} if token is not None else {}),
                **({"Idempotency-Key": key} if key is not None else {}), **(headers or {})}
        content = {"content": raw, "headers": {"Content-Type": "application/json", **head}} \
            if raw is not None else {"json": body, "headers": head} if method == "POST" \
            else {"headers": head}
        began = time.perf_counter()
        got = self.http.request(method, path, params=params or None, **content)
        took = time.perf_counter() - began
        if not path.startswith("/_test") and took > self.slowest[0]:
            self.slowest = took, f"{method} {path}"
        if not got.content:
            return got.status_code, None
        answer = got.json()
        if got.status_code >= 400:
            assert set(answer) >= {"error"} and isinstance(answer["error"]["code"], str) \
                and isinstance(answer["error"]["message"], str), answer
        if self.stage_1_view and not path.startswith("/_test"):
            answer = unplain(answer)
        return got.status_code, answer

    def get(self, path, token=OPS, **params):
        return self.call("GET", path, token, **params)

    def post(self, path, token, body, key=None):
        return self.call("POST", path, token, body, uuid.uuid4().hex if key is None else key)

    def reset(self, body=None) -> None:
        got = self.call("POST", "/_test/reset", None, fleet() if body is None else body)
        assert got[0] == 204, got

    # ---- short forms ---------------------------------------------------------------------

    def release(self, version, day=0, package="libz", key=None, **more):
        return self.post("/releases", FEED, {"package": package, "version": version,
                                             "day": day, **more}, key)

    def advise(self, advisory_id="A1", day=0, key=None, **changes):
        return self.post("/advisories", FEED, {
            "advisory_id": advisory_id, "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 75, "likelihood": 100, "day": day, **changes}, key)

    def flag(self, advisory_id="A1", day=0, key=None):
        return self.post(f"/advisories/{advisory_id}/exploited", FEED, {"day": day}, key)

    def scan(self, deployment_id="d1", day=0, key=None, **running):
        return self.post(f"/deployments/{deployment_id}/scans", SCANNER, {
            "day": day, "packages": [{"package": p, "version": v}
                                     for p, v in running.items()]}, key)

    def change(self, deployment_id="d1", day=0, key=None, **values):
        return self.post(f"/deployments/{deployment_id}/changes", OPS, {"day": day, **values},
                         key)

    def token(self, value, day=0, key=None, **who):
        return self.post("/tokens", OPS, {"token": value, "day": day, **who}, key)

    def plan(self, day=0, slots=1, key=None):
        return self.post("/plans", OPS, {"day": day, "slots": slots}, key)

    def yank(self, version, day=0, package="libz", key=None, **where):
        return self.post("/yanks", FEED, {"package": package, "version": version, "day": day,
                                          **where}, key)

    def freeze(self, deployment_id, first, last, day=0, token=OPS, key=None):  # pylint: disable=too-many-arguments,too-many-positional-arguments
        return self.post("/freezes", token, {"deployment_id": deployment_id, "from": first,
                                             "until": last, "day": day}, key)

    def exposures(self, token=OPS, **params) -> list:
        status, body = self.get("/exposures", token, **{"limit": 500, **params})
        assert status == 200, body
        return body["exposures"]

    def summary(self, **params) -> dict:
        status, body = self.get("/summary", **params)
        assert status == 200, body
        return body

    def everything(self) -> dict:
        """All that ops can read, to show that a refused request changed nothing."""
        found = {"summary": self.summary(), "exposures": self.exposures()}
        for one in ("d1", "d2", "d3"):
            found[one] = self.get(f"/deployments/{one}")
        for one in ("A1", "A2"):
            found[one] = self.get(f"/advisories/{one}")
        return found

    # ---- the container -------------------------------------------------------------------

    def docker(self, *command) -> None:
        subprocess.run([*DOCKER, *command], check=True, capture_output=True, timeout=90)

    def kill(self) -> None:
        """Kill the process with no chance to shut down, and start the same container."""
        self.docker("kill", "--signal", "KILL", self.container)
        self.docker("start", self.container)
        self.ready()

    def ready(self, seconds: float = 60) -> None:
        self.http.close()
        self.http = httpx.Client(base_url=self.url, timeout=10, limits=httpx.Limits(
            max_connections=60, max_keepalive_connections=60))
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                if self.http.get("/health").status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(0.1)
        raise AssertionError(f"no healthy answer within {seconds} s")


def code(answer) -> tuple:
    """(status, error code) of an answer, or (status, None)."""
    status, body = answer
    return status, body["error"]["code"] if status >= 400 else None


INVALID = 422, "validation_failed"
MISSING = 404, "not_found"
UNKNOWN = 401, "unauthenticated"
FORBIDDEN = 403, "forbidden"
STALE = 409, "stale_time"
REUSED = 409, "idempotency_key_reuse"
