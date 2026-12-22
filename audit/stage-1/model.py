"""The auditor's reference service, in process, planning by the starting policy of spec §14.

It has the interface of `world_1.Http` (`reset`, `get`, `post`), so `world_1.World` plays
against it, and `answer` gives status and body for any request, so a random run can be
compared with a service at a URL. It keeps nothing on disk.
"""
from __future__ import annotations

import copy

import rules
from rules import Refused, days_to_fix, inside, parse

BODY = {"releases": rules.release, "advisories": rules.advisory, "exploited": rules.exploited,
        "scans": rules.scan, "changes": rules.change, "tokens": rules.token,
        "plans": rules.plan}
CALLER = {"releases": "feed", "advisories": "feed", "exploited": "feed", "scans": "scanner",
          "changes": "ops", "tokens": "ops", "plans": "ops"}


class Model:  # pylint: disable=too-many-instance-attributes
    """The whole service as one object."""

    def __init__(self):
        self.calls, self.slowest = 0, 0.0

    def close(self) -> None:
        """Nothing to close."""

    def reset(self, body: dict) -> None:
        self.callers = {body[f"{r}_token"]: r for r in ("feed", "scanner", "ops")}
        self.callers |= {t["token"]: f"team:{t['team_id']}" for t in body["teams"]}
        self.used = set(self.callers)
        self.teams = {t["team_id"] for t in body["teams"]}
        self.deployments = {d["deployment_id"]: {
            **copy.deepcopy(d), "packages": {}, "last_scan_day": None}
            for d in body["deployments"]}
        self.day, self.releases, self.advisories = 0, {}, {}
        self.on_package: dict[str, list] = {}
        self.exposed = {d: {} for d in self.deployments}   # deployment -> advisory -> opened day
        self.plans: dict[int, dict] = {}
        self.keys: dict[tuple, tuple] = {}

    # ---- requests ------------------------------------------------------------------------

    def get(self, path: str, token: str, **params) -> dict:
        status, body = self.answer("GET", path, token, params)
        assert status == 200, (path, params, status, body)
        return body

    def post(self, path: str, token: str, body: dict, key: str) -> tuple[int, dict]:
        return self.answer("POST", path, token, body, key)

    def answer(self, method: str, path: str, token, body, key=None) -> tuple[int, dict]:
        """The status and body the specification asks for."""
        self.calls += 1
        try:
            caller = self.callers.get(token)
            if caller is None:
                raise Refused(401, "unauthenticated")
            parts = path.strip("/").split("/")
            if method == "GET":
                return 200, self.read(caller, parts, body)
            return self.write(caller, path, parts, body, key)
        except Refused as no:
            return no.status, {"error": {"code": no.code, "message": no.code}}

    def write(self, caller, path, parts, body, key):  # pylint: disable=too-many-arguments,too-many-positional-arguments
        action = parts[-1]
        if caller != CALLER[action]:
            raise Refused(403, "forbidden")
        known = {"advisories": self.advisories, "deployments": self.deployments}
        if len(parts) == 3 and parts[1] not in known[parts[0]]:
            raise Refused(404, "not_found")
        BODY[action](body)
        rules.need(isinstance(key, str) and 1 <= len(key) <= 200)
        if (caller, key) in self.keys:
            first_path, first_body, answer = self.keys[caller, key]
            if (first_path, first_body) != (path, body):
                raise Refused(409, "idempotency_key_reuse")
            return copy.deepcopy(answer)
        try:
            if body["day"] < self.day:
                raise Refused(409, "stale_time")
            answer = getattr(self, "do_" + action)(body, *parts[1:2])
            self.day = body["day"]
        except Refused as no:
            answer = no.status, {"error": {"code": no.code, "message": no.code}}
        self.keys[caller, key] = path, copy.deepcopy(body), copy.deepcopy(answer)
        return answer

    # ---- changes of state ----------------------------------------------------------------

    def do_releases(self, body):
        released = self.releases.setdefault(body["package"], set())
        if body["version"] in released:
            raise Refused(409, "already_released")
        released.add(body["version"])
        return 201, {"release": dict(body)}

    def do_advisories(self, body):
        advisory_id = body["advisory_id"]
        if advisory_id in self.advisories:
            raise Refused(409, "already_exists")
        row = {k: v for k, v in copy.deepcopy(body).items() if k != "day"}
        row |= {"published_day": body["day"], "exploited_day": None}
        row["_bounds"] = [tuple(None if r[b] is None else parse(r[b])
                                for b in ("introduced", "fixed")) for r in body["ranges"]]
        self.advisories[advisory_id] = row
        self.on_package.setdefault(body["package"], []).append(advisory_id)
        for deployment_id, deployment in self.deployments.items():
            if body["package"] in deployment["packages"]:
                self.follow(deployment_id, body["day"])
        return 201, {"advisory": self.public(row)}

    def do_exploited(self, body, advisory_id):
        row = self.advisories[advisory_id]
        if row["exploited_day"] is not None:
            raise Refused(409, "already_exploited")
        row["exploited_day"] = body["day"]
        return 200, {"advisory": self.public(row)}

    def do_scans(self, body, deployment_id):
        for one in body["packages"]:
            if one["version"] not in self.releases.get(one["package"], ()):
                raise Refused(409, "unknown_release")
        row = self.deployments[deployment_id]
        row["packages"] = {p["package"]: p["version"] for p in body["packages"]}
        row["last_scan_day"] = body["day"]
        self.follow(deployment_id, body["day"])
        return 200, {"deployment": self.record(deployment_id)}

    def do_changes(self, body, deployment_id):
        self.deployments[deployment_id].update(
            {k: copy.copy(v) for k, v in body.items() if k != "day"})
        return 200, {"deployment": self.record(deployment_id)}

    def do_tokens(self, body):
        who = body.get("role") or f"team:{body['team_id']}"
        if "team_id" in body and body["team_id"] not in self.teams:
            raise Refused(404, "not_found")
        if body["token"] in self.used:
            raise Refused(409, "token_taken")
        self.callers = {t: c for t, c in self.callers.items() if c != who} | {body["token"]: who}
        self.used.add(body["token"])
        return 200, {"token": {k: v for k, v in body.items() if k != "token"}}

    def do_plans(self, body):
        if body["day"] in self.plans:
            raise Refused(409, "already_planned")
        plan = {**body, "upgrades": self.choose(body["day"], body["slots"])}
        self.plans[body["day"]] = plan
        return 201, {"plan": plan}

    def follow(self, deployment_id: str, day: int) -> None:
        """Open and close a deployment's exposures after what it runs or is known changed."""
        held, now = self.exposed[deployment_id], {}
        for package, version in self.deployments[deployment_id]["packages"].items():
            at = parse(version)
            for advisory_id in self.on_package.get(package, ()):
                if inside(at, self.advisories[advisory_id]["_bounds"]):
                    now[advisory_id] = held.get(advisory_id, day)
        self.exposed[deployment_id] = now

    # ---- the starting policy -------------------------------------------------------------

    def choose(self, day: int, slots: int) -> list[dict]:
        ranked = []
        for deployment_id, held in self.exposed.items():
            deployment = self.deployments[deployment_id]
            if day % 7 not in deployment["windows"]:
                continue
            for advisory_id, opened in held.items():
                advisory = self.advisories[advisory_id]
                running = parse(deployment["packages"][advisory["package"]])
                closers = [v for v in self.releases[advisory["package"]] if parse(v) > running
                           and not inside(parse(v), advisory["_bounds"])]
                if closers:
                    ranked.append((-self.weight(deployment, advisory, opened, day),
                                   deployment_id, advisory_id, advisory["package"],
                                   min(closers, key=parse)))
        chosen: dict[tuple, str] = {}
        for _, deployment_id, _, package, version in sorted(ranked):
            if len(chosen) >= slots:
                break
            chosen.setdefault((deployment_id, package), version)
        return [{"deployment_id": d, "package": p, "version": v} for (d, p), v in chosen.items()]

    @staticmethod
    def weight(deployment, advisory, opened, day) -> int:
        flagged = advisory["exploited_day"]
        return (deployment["criticality"] * advisory["severity"]
                * (10 if flagged is not None and flagged <= day else 1)
                * (5 if day > opened + days_to_fix(advisory["severity"]) else 1))

    # ---- reads ---------------------------------------------------------------------------

    @staticmethod
    def public(row: dict) -> dict:
        return {k: copy.deepcopy(v) for k, v in row.items() if k != "_bounds"}

    def record(self, deployment_id: str) -> dict:
        row = self.deployments[deployment_id]
        return {**row, "windows": list(row["windows"]), "packages": [
            {"package": p, "version": v} for p, v in sorted(row["packages"].items())]}

    def read(self, caller: str, parts: list, params: dict) -> dict:
        team = caller[5:] if caller.startswith("team:") else None
        allowed = caller == "ops" or team is not None and parts[0] in ("deployments", "exposures")
        if not allowed:
            raise Refused(403, "forbidden")
        if parts[0] == "summary":
            return self.summary()
        if parts[0] == "exposures":
            return self.listing(team, params)
        known = self.deployments if parts[0] == "deployments" else self.advisories
        if parts[1] not in known or team not in (None, known[parts[1]].get("team_id")):
            raise Refused(404, "not_found")
        if parts[0] == "deployments":
            return {"deployment": self.record(parts[1])}
        return {"advisory": self.public(self.advisories[parts[1]])}

    def exposure(self, deployment_id: str, advisory_id: str, opened: int) -> dict:
        advisory = self.advisories[advisory_id]
        due = opened + days_to_fix(advisory["severity"])
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "package": advisory["package"],
                "version": self.deployments[deployment_id]["packages"][advisory["package"]],
                "opened_day": opened, "fix_by": due,
                "exploited": advisory["exploited_day"] is not None, "overdue": self.day > due}

    def listing(self, team, params: dict) -> dict:
        only, after = params.get("deployment_id"), params.get("after")
        if only is not None and (only not in self.deployments or
                                 team not in (None, self.deployments[only]["team_id"])):
            raise Refused(404, "not_found")
        limit = str(params.get("limit", 100))
        rules.need(limit.isascii() and limit.isdigit() and 1 <= int(limit) <= 500)
        if after is not None:
            after = tuple(after.split("/"))
            rules.need(len(after) == 2)
            for one in after:
                rules.matching(rules.IDENT, one)
        rows = sorted((d, a, o) for d, held in self.exposed.items() for a, o in held.items()
                      if team in (None, self.deployments[d]["team_id"]) and only in (None, d)
                      and (after is None or (d, a) > after))
        return {"exposures": [self.exposure(*row) for row in rows[:int(limit)]],
                "has_more": len(rows) > int(limit)}

    def summary(self) -> dict:
        rows = [(self.deployments[d], self.advisories[a], o)
                for d, held in self.exposed.items() for a, o in held.items()]
        return {"day": self.day, "open_exposures": len(rows),
                "overdue": sum(self.day > o + days_to_fix(a["severity"]) for _, a, o in rows),
                "exploited_open": sum(a["exploited_day"] is not None for _, a, _ in rows),
                "risk": sum(self.weight(d, a, o, self.day) for d, a, o in rows)}
