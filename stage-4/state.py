"""In-memory operational state rebuilt from the committed journal."""

from bisect import bisect_right
from collections import defaultdict
from operator import itemgetter

from dependencies import Dependencies
from exposure import ExposureIndex, contains, open_exposure, row
from history import RiskHistory
from reads import ReadView, read_summary
from fleet_timeline import Timeline
from follow_through import FollowThrough
from planner import make_upgrades
from validation import APIError
from package_versions import describe_package, package_key, version_key


EMPTY_RESET = {"teams": [], "deployments": [], "feed_token": None,
               "scanner_token": None, "ops_token": None}


def conflict(code, message):
    raise APIError(409, code, message)


class State:
    def __init__(self, initial, history_floor=0, follow_since=0):
        self.initial = initial
        self.follow_since = follow_since
        self.history_floor = history_floor
        self.import_floor = 0
        self.sequence = 0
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
        self.timeline = Timeline(self.deployments)
        self.follow_through = FollowThrough(self.deployments)
        self.packages = {dep: {} for dep in self.deployments}
        self.dependencies = Dependencies()
        self.releases = defaultdict(dict)
        self.yanks = defaultdict(set)
        self.freezes = defaultdict(list)
        self.advisories = {}
        self.advisories_by_ecosystem = defaultdict(set)
        self.exposures = ExposureIndex(self.deployments, self.timeline)
        self.acceptances = {}
        self.summary_cache = {}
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
        minimum = max(self.import_floor, self.day - 14) if operation == "scan" else self.day
        if day < minimum:
            conflict("stale_time", "Day precedes the allowed request window")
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
            record.update(published_day=day, exploited_day=None, amended_day=None, withdrawn_day=None)
            return 201, {"advisory": record}
        if operation in ("amendment", "withdrawal", "exploited"):
            record = self.advisories[target]
            if record["withdrawn_day"] is not None:
                conflict("withdrawn", "Advisory has been withdrawn")
            if operation == "amendment":
                changes = {key: value for key, value in body.items() if key != "day"}
                return 200, {"advisory": dict(record, **changes, amended_day=day)}
            if operation == "withdrawal":
                return 200, {"advisory": dict(record, withdrawn_day=day)}
            if record["exploited_day"] is not None:
                conflict("already_exploited", "Advisory already flagged as exploited")
            since = body.get("since", day)
            if since < record["published_day"]:
                conflict("before_publication", "Exploitation precedes publication")
            return 200, {"advisory": dict(record, exploited_day=since)}
        if operation == "scan":
            packages = sorted(map(describe_package, body["packages"]), key=package_key)
            for item in packages:
                package = package_key(item)
                if version_key(package[0], item["version"]) not in self.releases.get(package, ()):
                    conflict("unknown_release", "Scan names an unreleased package version")
            record = self.deployments[target]
            if record["last_scan_day"] is not None and day < record["last_scan_day"]:
                return 200, {"deployment": record}
            return 200, {"deployment": dict(record, packages=packages, last_scan_day=day)}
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
        if operation == "acceptance":
            dep, aid = body["deployment_id"], body["advisory_id"]
            self.deployment(dep, caller)
            if aid not in self.exposures.by_deployment[dep]:
                conflict("not_exposed", "Deployment has no open exposure to the advisory")
            return 201, {"acceptance": {"deployment_id": dep, "advisory_id": aid,
                                       "from": day, "until": body["until"]}}
        if operation == "plan":
            if day in self.plans:
                conflict("already_planned", "Day already has a plan")
            return 201, {"plan": dict(body, upgrades=make_upgrades(self, day, body["slots"]))}
        raise AssertionError(operation)

    def frozen(self, deployment, day):
        return any(first <= day <= last for first, last in self.freezes.get(deployment, ()))

    def deployment_at(self, deployment, day):
        if day == self.day:
            return self.deployments[deployment]
        return self.timeline.record(deployment, day, self.sequence)

    def accepted_until(self, deployment, advisory, day):
        changes = self.acceptances.get((deployment, advisory))
        if not changes:
            return None
        index = bisect_right(changes, day, key=itemgetter(0)) - 1
        if index >= 0 and changes[index][1] >= day:
            return changes[index][1]
        return None

    def set_exposure(self, dep, aid, old, new, exposure):
        existing = self.exposures.by_deployment[dep].get(aid)
        if existing == exposure and old == new:
            return
        accepted = self.accepted_until(dep, aid, self.day)
        criticality = self.deployments[dep]["criticality"]
        if existing is not None:
            self.risk.adjust(old, existing, -1, criticality, accepted)
        self.exposures.put(dep, aid, exposure)
        if exposure is not None:
            self.risk.adjust(new, exposure, 1, criticality, accepted)

    def revise_advisory(self, target, reply, moment, geometry):
        record = dict(amended_day=None, withdrawn_day=None)
        record.update(describe_package(reply["advisory"]))
        aid = target or record["advisory_id"]
        old = self.advisories.get(aid, record)
        self.advisories[aid] = record
        package = package_key(record)
        opened = self.exposures.by_advisory[aid]
        if not geometry:
            since = record["exploited_day"]
            self.exposures.flags[aid] = (self.sequence, since)
            self.timeline.retro(since, self.day, self.sequence, advisory=aid)
            for dep, exposure in opened.items():
                self.set_exposure(dep, aid, old, record, exposure)
            return

        self.advisories_by_ecosystem[package[0]].add(aid)
        previous = self.exposures.ranges.get(aid)
        self.exposures.revise(record, moment)
        ranges = self.exposures.ranges[aid]
        severity = record["severity"]
        if not ranges:
            for dep in tuple(opened):
                self.set_exposure(dep, aid, old, record, None)
        elif previous == ranges:
            for dep, exposure in opened.items():
                updated = open_exposure(exposure.opened_day, severity)
                self.set_exposure(dep, aid, old, record, updated)
        else:
            created = open_exposure(moment[0], severity)
            matching = {}
            for dep, scans in self.timeline.scans.items():
                version = scans[-1].versions.get(package)
                if version not in matching:
                    matching[version] = contains(ranges, version)
                existing = opened.get(dep)
                if matching[version]:
                    exposure = created if existing is None else open_exposure(existing.opened_day, severity)
                    self.set_exposure(dep, aid, old, record, exposure)
                elif existing is not None:
                    self.set_exposure(dep, aid, old, record, None)

    def apply_scan(self, target, body, moment):
        timeline = self.timeline
        point, index = timeline.scan(target, moment, body["packages"])
        if self.day >= self.follow_since:
            self.follow_through.observed(target, moment[0], point.versions, self.day)
        scans = timeline.scans[target]
        previous = scans[index - 1]
        latest = scans[-1]
        late = moment[0] < self.day
        affected = set()
        changed = (() if previous.versions is point.versions
                   else previous.versions.keys() | point.versions.keys())
        for package in changed:
            old_version, new_version = previous.versions.get(package), point.versions.get(package)
            if old_version == new_version:
                continue
            if late:
                candidates = self.exposures.affected_by_late_scan(package, old_version, new_version, moment)
                affected.update(candidates)
                current = self.exposures.matching(package, latest.versions.get(package))
                for aid in candidates:
                    record = self.advisories[aid]
                    exposure = None
                    if aid in current:
                        revisions = self.exposures.revisions[aid]
                        if latest is point and revisions[-1][0] < moment:
                            existing = self.exposures.by_deployment[target].get(aid)
                            opening = existing.opened_day if existing is not None else moment[0]
                        else:
                            opening = self.exposures.opened_at(
                                target, aid, package, len(scans) - 1, len(revisions) - 1, self.sequence,
                            )
                        exposure = open_exposure(opening, record["severity"])
                    self.set_exposure(target, aid, record, record, exposure)
                continue
            closed, opened = self.exposures.transition(package, old_version, new_version)
            for aid in closed:
                record = self.advisories[aid]
                self.set_exposure(target, aid, record, record, None)
            for aid in opened:
                record = self.advisories[aid]
                self.set_exposure(target, aid, record, record, open_exposure(moment[0], record["severity"]))
        if affected:
            timeline.retro(moment[0], self.day, self.sequence, deployment=target, affected=affected)
        self.packages[target] = latest.packages
        self.deployments[target] = dict(self.deployments[target], packages=latest.records,
                                        last_scan_day=latest.moment[0])


    def apply(self, operation, target, body, reply):
        self.sequence += 1
        moment = (body["day"], self.sequence)
        self.day = max(self.day, moment[0])
        self.risk.advance(self.day)
        self.timeline.accepted(self.day, self.sequence)
        if operation in ("release", "yank"):
            package = package_key(body)
            version = version_key(package[0], body["version"])
            if operation == "release":
                self.releases[package][version] = body["version"]
                self.dependencies.publish(body, version)
            else:
                self.yanks[package].add(version)
        elif operation in ("advisory", "amendment", "withdrawal", "exploited"):
            self.revise_advisory(target, reply, moment, operation != "exploited")
        elif operation == "scan":
            self.apply_scan(target, body, moment)
        elif operation == "change":
            previous = self.deployments[target]
            settings = dict(previous, **{key: body[key] for key in ("windows", "criticality") if key in body})
            change = settings["criticality"] - previous["criticality"]
            if change:
                for aid, exposure in self.exposures.by_deployment[target].items():
                    accepted = self.accepted_until(target, aid, self.day)
                    record = self.advisories[aid]
                    self.risk.adjust(record, exposure, -1, previous["criticality"], accepted)
                    self.risk.adjust(record, exposure, 1, settings["criticality"], accepted)
            self.deployments[target] = settings
            self.timeline.revise(target, moment, settings)
        elif operation == "acceptance":
            dep, aid = body["deployment_id"], body["advisory_id"]
            changes = self.acceptances.setdefault((dep, aid), [])
            old = self.accepted_until(dep, aid, self.day)
            until = max(body["until"], old if old is not None else 0)
            if until != old:
                changes.append((self.day, until))
                exposure = self.exposures.by_deployment[dep][aid]
                record = self.advisories[aid]
                criticality = self.deployments[dep]["criticality"]
                self.risk.adjust(record, exposure, -1, criticality, old)
                self.risk.adjust(record, exposure, 1, criticality, until)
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
            upgrades = list(map(describe_package, plan["upgrades"]))
            self.plans[self.day] = dict(plan, upgrades=upgrades)
            if self.day >= self.follow_since:
                self.follow_through.planned(self.day, upgrades)

    def exposure_page(self, caller, dep, limit, after, ecosystem, day, cutoff):
        if day != self.day:
            return ReadView(self, day, cutoff).page(caller, dep, limit, after, ecosystem)
        deployments = [dep] if dep is not None else sorted(self.deployments)
        result = []
        allowed = None if ecosystem is None else self.advisories_by_ecosystem.get(ecosystem, set())
        if allowed == set():
            return {"exposures": result, "has_more": False}
        for deployment in deployments:
            if after is not None and deployment < after[0]:
                continue
            if caller[0] == "team" and self.deployments[deployment]["team_id"] != caller[1]:
                continue
            current = self.exposures.by_deployment[deployment]
            keys = current.keys() if allowed is None else current.keys() & allowed
            via = None
            for aid in sorted(keys):
                if after is not None and (deployment, aid) <= after:
                    continue
                if len(result) == limit:
                    return {"exposures": result, "has_more": True}
                advisory = self.advisories[aid]
                package = package_key(advisory)
                if via is None:
                    via = self.dependencies.via(self.deployments[deployment])
                accepted = self.accepted_until(deployment, aid, day)
                result.append(row(deployment, advisory, self.packages[deployment][package],
                                  current[aid], day, via[package], accepted))
        return {"exposures": result, "has_more": False}

    def summary_at(self, day, cutoff):
        return read_summary(self, day, cutoff)
