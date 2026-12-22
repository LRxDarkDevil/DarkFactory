"""The auditor's reference service, in process, planning by the starting policy of stage 3.
A package is (ecosystem, name).

It has the interface of `world_1.Http` (`reset`, `get`, `post`), so `world_1.World` plays
against it, and `answer` gives status and body for any request, so a random run can be
compared with a service at a URL. It keeps nothing on disk.
"""
from __future__ import annotations

import copy

import rules
from rules import Refused, days_to_fix, inside
from sets import Fit
from versions import key

BODY = {"releases": rules.release, "advisories": rules.advisory, "exploited": rules.exploited,
        "scans": rules.scan, "changes": rules.change, "tokens": rules.token,
        "plans": rules.plan, "yanks": rules.a_yank, "freezes": rules.freeze}
CALLER = {"releases": "feed", "advisories": "feed", "exploited": "feed", "scans": "scanner",
          "changes": "ops", "tokens": "ops", "plans": "ops", "yanks": "feed", "freezes": "ops"}


class Model:  # pylint: disable=too-many-instance-attributes
    """The whole service as one object."""

    def __init__(self):
        self.calls, self.slowest = 0, 0.0
        self.stage = 3          # 1 or 2 while it stands for the service of that stage

    def close(self) -> None:
        """Nothing to close."""

    def reset(self, body: dict) -> None:
        self.callers = {body[f"{r}_token"]: r for r in ("feed", "scanner", "ops")}
        self.callers |= {t["token"]: f"team:{t['team_id']}" for t in body["teams"]}
        self.used = set(self.callers)
        self.teams = {t["team_id"] for t in body["teams"]}
        self.deployments = {d["deployment_id"]: {
            **copy.deepcopy(d), "packages": {}, "last_scan_day": None, "_via": {}}
            for d in body["deployments"]}
        self.day, self.advisories = 0, {}
        self.releases: dict[tuple, dict] = {}      # package -> version key -> text as released
        self.required: dict[tuple, dict] = {}      # package -> version key -> requirements
        self.first = 0                             # the earliest day that can be read back
        self.ends: dict[int, tuple] = {}           # day -> (deployments, exposed) at its end
        self.yanked: dict[tuple, set] = {}         # package -> version keys
        self.frozen: dict[str, list] = {}          # deployment -> [(from, until)]
        self.on_package: dict[tuple, list] = {}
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
        if caller != CALLER[action] and not (action == "freezes" and caller.startswith("team:")):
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
            if action == "freezes":
                self.owned(caller, body["deployment_id"])
            before = self.frame() if body["day"] > self.day else None
            answer = getattr(self, "do_" + action)(body, *parts[1:2])
            if before:                              # the first change of a new day
                self.ends[self.day] = before
            self.day = body["day"]
        except Refused as no:
            answer = no.status, {"error": {"code": no.code, "message": no.code}}
        self.keys[caller, key] = path, copy.deepcopy(body), copy.deepcopy(answer)
        return answer

    def frame(self) -> tuple:
        """The fleet as it stands. Changes replace the values this holds, never alter them."""
        return {d: dict(row) for d, row in self.deployments.items()}, dict(self.exposed)

    def upgraded(self) -> None:
        """An import of an earlier stage's export: nothing before its last day can be read."""
        self.stage, self.first, self.ends = 3, self.day, {}

    def as_of(self, params: dict) -> tuple:
        """The day a read is for, and the fleet at its end."""
        text = params.get("as_of")
        if text is None:
            return self.day, *self.frame()
        text = str(text)
        rules.need(text.isascii() and text.isdigit() and self.first <= int(text) <= self.day)
        day = int(text)
        if day == self.day:
            return day, *self.frame()
        return day, *self.ends[max(d for d in self.ends if d <= day)]

    # ---- changes of state ----------------------------------------------------------------

    def owned(self, caller, deployment_id) -> None:
        """Refuse a deployment that is unknown or another team's."""
        row = self.deployments.get(deployment_id)
        if row is None or caller.startswith("team:") and row["team_id"] != caller[5:]:
            raise Refused(404, "not_found")

    def beside(self, package: tuple) -> dict:
        """How a record names a package."""
        return {**({"ecosystem": package[0]} if self.stage > 1 else {}), "package": package[1]}

    @staticmethod
    def package(body) -> tuple:
        return body.get("ecosystem", "plain"), body["package"]

    def do_releases(self, body):
        package = self.package(body)
        released, at = self.releases.setdefault(package, {}), key(package[0], body["version"])
        if at in released:
            raise Refused(409, "already_released")
        released[at] = body["version"]
        self.required.setdefault(package, {})[at] = [
            ((package[0], one["package"]), self.bounds(package, one["range"]))
            for one in body.get("requires", [])]
        return 201, {"release": {
            **self.beside(package), "version": body["version"], "day": body["day"],
            **({"requires": copy.deepcopy(body.get("requires", []))} if self.stage > 2 else {})}}

    @staticmethod
    def bounds(package: tuple, given: dict) -> tuple:
        return tuple(None if given[b] is None else key(package[0], given[b])
                     for b in ("introduced", "fixed"))

    def needs(self, package: tuple, at: tuple) -> list:
        """What a release requires, as [(package, (low, high))]."""
        return self.required.get(package, {}).get(at, [])

    def do_yanks(self, body):
        package = self.package(body)
        at, gone = key(package[0], body["version"]), self.yanked.setdefault(package, set())
        if at not in self.releases.get(package, ()):
            raise Refused(409, "unknown_release")
        if at in gone:
            raise Refused(409, "already_yanked")
        gone.add(at)
        return 200, {"yank": {**self.beside(package), "version": self.releases[package][at],
                              "day": body["day"]}}

    def do_freezes(self, body):
        self.frozen.setdefault(body["deployment_id"], []).append((body["from"], body["until"]))
        return 201, {"freeze": dict(body)}

    def do_advisories(self, body):
        advisory_id = body["advisory_id"]
        if advisory_id in self.advisories:
            raise Refused(409, "already_exists")
        package = self.package(body)
        row = {k: v for k, v in copy.deepcopy(body).items() if k not in ("day", "ecosystem")}
        row |= {"published_day": body["day"], "exploited_day": None, "_package": package}
        row["_bounds"] = [self.bounds(package, r) for r in body["ranges"]]
        self.advisories[advisory_id] = row
        self.on_package.setdefault(package, []).append(advisory_id)
        for deployment_id, deployment in self.deployments.items():
            running = deployment["packages"].get(package)
            if running and inside(key(package[0], running), row["_bounds"]):
                self.exposed[deployment_id] = {**self.exposed[deployment_id],
                                               advisory_id: body["day"]}
        return 201, {"advisory": self.public(row)}

    def do_exploited(self, body, advisory_id):
        row = self.advisories[advisory_id]
        if row["exploited_day"] is not None:
            raise Refused(409, "already_exploited")
        row["exploited_day"] = body["day"]
        return 200, {"advisory": self.public(row)}

    def do_scans(self, body, deployment_id):
        for one in body["packages"]:
            package = self.package(one)
            if key(package[0], one["version"]) not in self.releases.get(package, ()):
                raise Refused(409, "unknown_release")
        row = self.deployments[deployment_id]
        row["packages"] = {self.package(p): p["version"] for p in body["packages"]}
        row["last_scan_day"] = body["day"]
        row["_via"] = self.tops(row["packages"])
        self.follow(deployment_id, body["day"])
        return 200, {"deployment": self.record(deployment_id)}

    def tops(self, packages: dict) -> dict:
        """package -> the names of the top-level packages that reach it, in order."""
        edges = {p: [dep for dep, _ in self.needs(p, key(p[0], v)) if dep in packages]
                 for p, v in packages.items()}
        required = {dep for deps in edges.values() for dep in deps}
        found = {p: [] for p in packages}
        for top in sorted(p for p in packages if p not in required):
            reached, todo = {top}, [top]
            while todo:
                for dep in edges[todo.pop()]:
                    if dep not in reached:
                        reached.add(dep)
                        todo.append(dep)
            for package in reached:
                found[package].append(top[1])
        return found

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
            at = key(package[0], version)
            for advisory_id in self.on_package.get(package, ()):
                if inside(at, self.advisories[advisory_id]["_bounds"]):
                    now[advisory_id] = held.get(advisory_id, day)
        self.exposed[deployment_id] = now

    # ---- the starting policy -------------------------------------------------------------

    def newer(self, package: tuple, now: tuple) -> list[tuple]:
        """Keys of the releases, oldest first, an upgrade may move to."""
        return sorted(at for at in self.releases.get(package, ()) if at > now
                      and at not in self.yanked.get(package, ()))

    def open_to_plans(self, deployment_id: str, day: int) -> bool:
        return day % 7 in self.deployments[deployment_id]["windows"] and not any(
            start <= day <= until for start, until in self.frozen.get(deployment_id, ()))

    def fit(self, deployment_id: str) -> Fit:
        """What rule 3 is judged with on one deployment."""
        running = {p: key(p[0], v)
                   for p, v in self.deployments[deployment_id]["packages"].items()}
        known: dict = {}

        def newer(package):
            if package not in known:
                known[package] = self.newer(package, running[package])
            return known[package]
        return Fit(running, self.needs, newer)

    def closers(self, day: int, fits: dict | None = None):
        """Every open exposure with a release that would close it, on a deployment a plan of
        `day` may touch: (rank, deployment, advisory, package, targets); the rank is the
        policy's order. `fits` collects each deployment's `Fit`."""
        fits = {} if fits is None else fits
        for deployment_id, held in self.exposed.items():
            if not held or not self.open_to_plans(deployment_id, day):
                continue
            deployment = self.deployments[deployment_id]
            fit = fits[deployment_id] = self.fit(deployment_id)
            for advisory_id, opened in held.items():
                advisory = self.advisories[advisory_id]
                package = advisory["_package"]
                targets = [at for at in fit.newer(package)
                           if not inside(at, advisory["_bounds"])]
                if targets:
                    yield (-self.weight(deployment, advisory, opened, day), deployment_id,
                           advisory_id, package, targets)

    @staticmethod
    def slot(deployment_id: str, package: tuple, at: tuple) -> tuple:
        """What an upgrade shares its slot by."""
        return (package, at) if package[0] != "plain" else (package, at, deployment_id)

    def choose(self, day: int, slots: int) -> list[dict]:
        fits: dict[str, Fit] = {}
        listed, taken, chosen = sorted(self.closers(day, fits)), set(), []

        def affordable(deployment_id):
            return lambda more: len(taken | {self.slot(deployment_id, p, at)
                                             for p, at in more.items()}) <= slots

        def add(deployment_id, more):
            fits[deployment_id].add(more)
            taken.update(self.slot(deployment_id, p, at) for p, at in more.items())
            chosen.extend((deployment_id, p, at) for p, at in more.items())

        def walk() -> bool:
            added = False
            for _, deployment_id, _, package, targets in listed:
                fit = fits[deployment_id]
                if package in fit.moved:
                    continue
                at = next((at for at in targets if fit.fits(package, at)
                           and affordable(deployment_id)({package: at})), None)
                if at:
                    add(deployment_id, {package: at})
                    added = True
            return added

        def a_set() -> bool:
            for _, deployment_id, _, package, targets in listed:
                more = fits[deployment_id].smallest(package, targets, affordable(deployment_id))
                if more:
                    add(deployment_id, more)
                    return True
            return False

        while walk() or a_set():
            listed = [one for one in listed if one[3] not in fits[one[1]].moved]
        return [{"deployment_id": d, **self.beside(p), "version": self.releases[p][at]}
                for d, p, at in chosen]

    @staticmethod
    def weight(deployment, advisory, opened, day) -> int:
        flagged = advisory["exploited_day"]
        return (deployment["criticality"] * advisory["severity"]
                * (10 if flagged is not None and flagged <= day else 1)
                * (5 if day > opened + days_to_fix(advisory["severity"]) else 1))

    # ---- reads ---------------------------------------------------------------------------

    def public(self, row: dict) -> dict:
        return {**{k: copy.deepcopy(v) for k, v in row.items() if k[0] != "_"},
                **self.beside(row["_package"])}

    def record(self, deployment_id: str) -> dict:
        return self.shown(self.deployments[deployment_id])

    def shown(self, row: dict) -> dict:
        return {**{k: v for k, v in row.items() if k[0] != "_"},
                "windows": list(row["windows"]), "packages": [
            {**self.beside(p), "version": v} for p, v in sorted(row["packages"].items())]}

    def read(self, caller: str, parts: list, params: dict) -> dict:
        team = caller[5:] if caller.startswith("team:") else None
        allowed = caller == "ops" or team is not None and parts[0] in ("deployments", "exposures")
        if not allowed:
            raise Refused(403, "forbidden")
        if parts[0] == "summary":
            return self.summary(params)
        if parts[0] == "exposures":
            return self.listing(team, params)
        known = self.deployments if parts[0] == "deployments" else self.advisories
        if parts[1] not in known or team not in (None, known[parts[1]].get("team_id")):
            raise Refused(404, "not_found")
        if parts[0] == "deployments":
            return {"deployment": self.shown(self.as_of(params)[1][parts[1]])}
        return {"advisory": self.public(self.advisories[parts[1]])}

    def exposure(self, day: int, deployment: dict, advisory_id: str, opened: int) -> dict:
        """The record at the end of `day`, `deployment` as it was then."""
        advisory = self.advisories[advisory_id]
        package, flagged = advisory["_package"], advisory["exploited_day"]
        due = opened + days_to_fix(advisory["severity"])
        return {"deployment_id": deployment["deployment_id"], "advisory_id": advisory_id,
                **self.beside(package), "version": deployment["packages"][package],
                **({"via": list(deployment["_via"][package])} if self.stage > 2 else {}),
                "opened_day": opened, "fix_by": due,
                "exploited": flagged is not None and flagged <= day, "overdue": day > due}

    def listing(self, team, params: dict) -> dict:
        only, after = params.get("deployment_id"), params.get("after")
        if only is not None and (only not in self.deployments or
                                 team not in (None, self.deployments[only]["team_id"])):
            raise Refused(404, "not_found")
        where = params.get("ecosystem")
        rules.need(where is None or where in rules.ECOSYSTEMS)
        limit = str(params.get("limit", 100))
        rules.need(limit.isascii() and limit.isdigit() and 1 <= int(limit) <= 500)
        if after is not None:
            after = tuple(after.split("/"))
            rules.need(len(after) == 2)
            for one in after:
                rules.matching(rules.IDENT, one)
        day, deployments, exposed = self.as_of(params)
        rows = sorted((d, a, o) for d, held in exposed.items() for a, o in held.items()
                      if team in (None, self.deployments[d]["team_id"]) and only in (None, d)
                      and where in (None, self.advisories[a]["_package"][0])
                      and (after is None or (d, a) > after))
        return {"exposures": [self.exposure(day, deployments[d], a, o)
                              for d, a, o in rows[:int(limit)]],
                "has_more": len(rows) > int(limit)}

    def summary(self, params: dict) -> dict:
        day, deployments, exposed = self.as_of(params)
        rows = [(deployments[d], self.advisories[a], o)
                for d, held in exposed.items() for a, o in held.items()]
        return {"day": day, "open_exposures": len(rows),
                "overdue": sum(day > o + days_to_fix(a["severity"]) for _, a, o in rows),
                "exploited_open": sum(a["exploited_day"] is not None
                                      and a["exploited_day"] <= day for _, a, _ in rows),
                "risk": sum(self.weight(d, a, o, day) for d, a, o in rows)}
