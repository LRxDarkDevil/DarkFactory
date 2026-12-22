"""In-memory operational state rebuilt from the committed journal."""

from collections import defaultdict
from dependencies import Dependencies
from exposure import ExposureIndex, row
from history import RiskHistory, at
from planner import make_upgrades
from validation import APIError
from package_versions import describe_package, package_key, version_key


EMPTY_RESET = {"teams": [], "deployments": [], "feed_token": None,
               "scanner_token": None, "ops_token": None}


def conflict(code, message):
    raise APIError(409, code, message)


class State:
    def __init__(self, initial, history_floor=0):
        self.initial = initial
        self.history_floor = history_floor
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
        self.deployment_history = {dep: [(0, record)] for dep, record in self.deployments.items()}
        self.packages = {dep: {} for dep in self.deployments}
        self.dependencies = Dependencies()
        self.releases = defaultdict(dict)
        self.yanks = defaultdict(set)
        self.freezes = defaultdict(list)
        self.advisories = {}
        self.advisories_by_ecosystem = defaultdict(set)
        self.exposures = ExposureIndex(self.deployments)
        self.risk = RiskHistory()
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

    def prepare(self, operation, target, body, caller=None):
        day = body["day"]
        if day < self.day:
            conflict("stale_time", "Day precedes the highest accepted day")
        if operation in ("release", "yank"):
            package = package_key(body)
            version = version_key(package[0], body["version"])
            original = self.releases.get(package, {}).get(version)
            if operation == "release":
                if original is not None:
                    conflict("already_released", "Package version already released")
                return 201, {"release": dict(describe_package(body), requires=body.get("requires", []))}
            if original is None:
                conflict("unknown_release", "Version has not been released")
            if version in self.yanks.get(package, ()):
                conflict("already_yanked", "Release is already yanked")
            return 200, {"yank": dict(describe_package(body), version=original)}
        if operation == "advisory":
            if body["advisory_id"] in self.advisories:
                conflict("already_exists", "Advisory already exists")
            record = {key: value for key, value in describe_package(body).items() if key != "day"}
            record.update(published_day=day, exploited_day=None)
            return 201, {"advisory": record}
        if operation == "exploited":
            record = self.advisories[target]
            if record["exploited_day"] is not None:
                conflict("already_exploited", "Advisory already flagged as exploited")
            return 200, {"advisory": dict(record, exploited_day=day)}
        if operation == "scan":
            packages = sorted(map(describe_package, body["packages"]), key=package_key)
            for item in packages:
                package = package_key(item)
                if version_key(package[0], item["version"]) not in self.releases.get(package, ()):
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
        if operation == "freeze":
            self.deployment(body["deployment_id"], caller)
            return 201, {"freeze": body}
        if operation == "plan":
            if day in self.plans:
                conflict("already_planned", "Day already has a plan")
            return 201, {"plan": dict(body, upgrades=make_upgrades(self, day, body["slots"]))}
        raise AssertionError(operation)

    def frozen(self, deployment, day):
        return any(first <= day <= last for first, last in self.freezes.get(deployment, ()))

    @staticmethod
    def deployment_record(reply):
        record = reply["deployment"]
        return dict(record, packages=list(map(describe_package, record["packages"])))

    def remember_deployment(self, deployment, reply):
        record = self.deployment_record(reply)
        self.deployments[deployment] = record
        changes = self.deployment_history[deployment]
        if changes[-1][0] == self.day:
            changes[-1] = (self.day, record)
        else:
            changes.append((self.day, record))

    def deployment_at(self, deployment, day):
        return self.deployments[deployment] if day == self.day else at(self.deployment_history[deployment], day)

    def apply(self, operation, target, body, reply):
        self.day = body["day"]
        self.risk.advance(self.day)
        self.exposures.advance(self.day)
        if operation in ("release", "yank"):
            package = package_key(body)
            version = version_key(package[0], body["version"])
            if operation == "release":
                self.releases[package][version] = body["version"]
                self.dependencies.publish(body, version)
            else:
                self.yanks[package].add(version)
        elif operation == "advisory":
            record = describe_package(reply["advisory"])
            self.advisories[record["advisory_id"]] = record
            package = package_key(record)
            self.advisories_by_ecosystem[package[0]].add(record["advisory_id"])
            installations = ((dep, packages[package]) for dep, packages in self.packages.items()
                             if package in packages)
            exposure, opened = self.exposures.publish(record, installations)
            for dep in opened:
                self.risk.adjust(record, exposure, 1, self.deployments[dep]["criticality"])
        elif operation == "exploited":
            record = describe_package(reply["advisory"])
            self.advisories[target] = record
            self.risk.exploit(record)
        elif operation == "scan":
            new = {package_key(item): item["version"] for item in body["packages"]}
            opened, closed = self.exposures.scan(
                target, self.packages[target], new, self.advisories, self.day,
            )
            criticality = self.deployments[target]["criticality"]
            for aid, exposure in opened.items():
                self.risk.adjust(self.advisories[aid], exposure, 1, criticality)
            for aid, exposure in closed.items():
                self.risk.adjust(self.advisories[aid], exposure, -1, -criticality)
            self.packages[target] = new
            self.remember_deployment(target, reply)
        elif operation == "change":
            if "criticality" in body:
                change = body["criticality"] - self.deployments[target]["criticality"]
                if change:
                    for aid, exposure in self.exposures.by_deployment[target].items():
                        self.risk.adjust(self.advisories[aid], exposure, 0, change)
            self.remember_deployment(target, reply)
        elif operation == "token":
            caller = ("team", body["team_id"]) if "team_id" in body else (body["role"], "")
            old_token = self.current_tokens[caller]
            del self.tokens[old_token]
            new_token = body["token"]
            self.tokens[new_token] = caller
            self.current_tokens[caller] = new_token
            self.used_tokens.add(new_token)
        elif operation == "freeze":
            self.freezes[body["deployment_id"]].append((body["from"], body["until"]))
        elif operation == "plan":
            plan = reply["plan"]
            self.plans[self.day] = dict(plan, upgrades=list(map(describe_package, plan["upgrades"])))

    def exposure_page(self, caller, dep, limit, after, ecosystem, day):
        deployments = [dep] if dep is not None else sorted(self.deployments)
        result = []
        current_day = day == self.day
        allowed = None if ecosystem is None else self.advisories_by_ecosystem.get(ecosystem, set())
        visible = None if current_day else {
            aid for aid, advisory in self.advisories.items() if advisory["published_day"] <= day
        }
        if allowed == set() or visible == set():
            return {"exposures": result, "has_more": False}
        for deployment in deployments:
            if after is not None and deployment < after[0]:
                continue
            if caller[0] == "team" and self.deployments[deployment]["team_id"] != caller[1]:
                continue
            record = self.deployment_at(deployment, day)
            if current_day:
                packages = self.packages[deployment]
                current = self.exposures.by_deployment[deployment]
                keys = current.keys() if allowed is None else current.keys() & allowed
            else:
                packages = {package_key(item): item["version"] for item in record["packages"]}
                keys = set()
                for package, version in packages.items():
                    if ecosystem is None or package[0] == ecosystem:
                        keys.update(self.exposures.matching(package, version))
                keys.intersection_update(visible)
            via = None
            for aid in sorted(keys):
                if after is not None and (deployment, aid) <= after:
                    continue
                advisory = self.advisories[aid]
                exposure = (current[aid] if current_day
                            else self.exposures.at(deployment, aid, day, advisory["severity"]))
                if exposure is None:
                    continue
                if len(result) == limit:
                    return {"exposures": result, "has_more": True}
                package = package_key(advisory)
                if via is None:
                    via = self.dependencies.via(record)
                result.append(row(deployment, advisory, packages[package], exposure, day, via[package]))
        return {"exposures": result, "has_more": False}


    @property
    def summary(self):
        return self.risk.snapshot()
