"""In-memory operational state rebuilt from the committed journal."""

from collections import defaultdict
from functools import cached_property

from exposure import ExposureIndex, row
from planner import make_upgrades
from validation import APIError


EMPTY_RESET = {"teams": [], "deployments": [], "feed_token": None,
               "scanner_token": None, "ops_token": None}


def conflict(code, message):
    raise APIError(409, code, message)


class State:
    def __init__(self, initial):
        self.initial = initial
        self.day = 0
        self.teams = {item["team_id"] for item in initial["teams"]}
        self.tokens = {initial[f"{role}_token"]: (role, "")
                       for role in ("feed", "scanner", "ops") if initial[f"{role}_token"]}
        self.tokens.update({team["token"]: ("team", team["team_id"])
                            for team in initial["teams"]})
        self.current_tokens = {caller: token for token, caller in self.tokens.items()}
        self.used_tokens = set(self.tokens)
        self.deployments = {
            item["deployment_id"]: dict(item, packages=[], last_scan_day=None)
            for item in initial["deployments"]
        }
        self.packages = {dep: {} for dep in self.deployments}
        self.releases = defaultdict(set)
        self.advisories = {}
        self.exposures = ExposureIndex(self.deployments)
        self.plans = {}
        self.replies = {}

    def deployment(self, dep, caller):
        result = self.deployments.get(dep)
        if result is None or (caller[0] == "team" and result["team_id"] != caller[1]):
            raise APIError(404, "not_found", "Deployment not found")
        return result

    def advisory(self, aid):
        if aid not in self.advisories:
            raise APIError(404, "not_found", "Advisory not found")
        return self.advisories[aid]

    def prepare(self, operation, target, body):
        day = body["day"]
        if day < self.day:
            conflict("stale_time", "Day precedes the highest accepted day")
        if operation == "release":
            if body["version"] in self.releases.get(body["package"], ()):
                conflict("already_released", "Package version already released")
            return 201, {"release": body}
        if operation == "advisory":
            if body["advisory_id"] in self.advisories:
                conflict("already_exists", "Advisory already exists")
            record = {key: value for key, value in body.items() if key != "day"}
            record.update(published_day=day, exploited_day=None)
            return 201, {"advisory": record}
        if operation == "exploited":
            record = self.advisories[target]
            if record["exploited_day"] is not None:
                conflict("already_exploited", "Advisory already flagged as exploited")
            return 200, {"advisory": dict(record, exploited_day=day)}
        if operation == "scan":
            packages = sorted(body["packages"], key=lambda item: item["package"])
            for item in packages:
                if item["version"] not in self.releases.get(item["package"], ()):
                    conflict("unknown_release", "Scan names an unreleased package version")
            return 200, {"deployment": dict(self.deployments[target], packages=packages,
                                           last_scan_day=day)}
        if operation == "change":
            changes = {key: value for key, value in body.items() if key != "day"}
            return 200, {"deployment": dict(self.deployments[target], **changes)}
        if operation == "token":
            if "team_id" in body and body["team_id"] not in self.teams:
                raise APIError(404, "not_found", "Team not found")
            if body["token"] in self.used_tokens:
                conflict("token_taken", "Token was already issued")
            return 200, {"token": {key: value for key, value in body.items() if key != "token"}}
        if operation == "plan":
            if day in self.plans:
                conflict("already_planned", "Day already has a plan")
            return 201, {"plan": dict(body, upgrades=make_upgrades(self, day, body["slots"]))}
        raise AssertionError(operation)

    def apply(self, operation, target, body, reply):
        self.day = body["day"]
        self.__dict__.pop("summary", None)
        if operation == "release":
            self.releases[body["package"]].add(body["version"])
        elif operation == "advisory":
            record = reply["advisory"]
            self.advisories[record["advisory_id"]] = record
            package = record["package"]
            installations = ((dep, packages[package]) for dep, packages in self.packages.items()
                             if package in packages)
            self.exposures.publish(record, installations)
        elif operation == "exploited":
            self.advisories[target] = reply["advisory"]
        elif operation == "scan":
            new = {item["package"]: item["version"] for item in body["packages"]}
            self.exposures.scan(target, self.packages[target], new, self.advisories, self.day)
            self.packages[target] = new
            self.deployments[target] = reply["deployment"]
        elif operation == "change":
            self.deployments[target] = reply["deployment"]
        elif operation == "token":
            caller = ("team", body["team_id"]) if "team_id" in body else (body["role"], "")
            old_token = self.current_tokens[caller]
            del self.tokens[old_token]
            new_token = body["token"]
            self.tokens[new_token] = caller
            self.current_tokens[caller] = new_token
            self.used_tokens.add(new_token)
        elif operation == "plan":
            self.plans[self.day] = reply["plan"]

    def exposure_page(self, caller, dep, limit, after):
        deployments = [dep] if dep is not None else sorted(self.deployments)
        result = []
        for deployment_id in deployments:
            if after is not None and deployment_id < after[0]:
                continue
            if caller[0] == "team" and self.deployments[deployment_id]["team_id"] != caller[1]:
                continue
            exposures = self.exposures.by_deployment[deployment_id]
            for aid in sorted(exposures):
                if after is not None and (deployment_id, aid) <= after:
                    continue
                if len(result) == limit:
                    return {"exposures": result, "has_more": True}
                advisory = self.advisories[aid]
                version = self.packages[deployment_id][advisory["package"]]
                result.append(row(deployment_id, advisory, version, exposures[aid], self.day))
        return {"exposures": result, "has_more": False}

    @cached_property
    def summary(self):
        exposure_count = overdue = exploited_open = risk = 0
        weights = {aid: record["severity"] * (10 if record["exploited_day"] is not None else 1)
                   for aid, record in self.advisories.items()}
        flags = {aid for aid, record in self.advisories.items()
                 if record["exploited_day"] is not None}
        for dep, exposures in self.exposures.by_deployment.items():
            exposure_count += len(exposures)
            criticality = self.deployments[dep]["criticality"]
            for aid, exposure in exposures.items():
                late = self.day > exposure.fix_by
                overdue += late
                exploited_open += aid in flags
                risk += criticality * weights[aid] * (5 if late else 1)
        return {"day": self.day, "open_exposures": exposure_count, "overdue": overdue,
                "exploited_open": exploited_open, "risk": risk}
