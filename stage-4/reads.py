"""Read one effective day with one acceptance-order cutoff."""

from collections import defaultdict

from exposure import contains, days_to_fix, open_exposure, row
from history import FIELDS
from package_versions import package_key


class ReadView:
    def __init__(self, state, day, cutoff):
        self.state = state
        self.day = day
        self.cutoff = cutoff
        self.advisories = {}
        self.by_package = defaultdict(list)
        for aid in state.advisories:
            metadata = state.exposures.advisory_at(aid, day, cutoff)
            if metadata is not None and metadata[1]:
                advisory, _, _ = metadata
                self.advisories[aid] = metadata
                self.by_package[package_key(advisory)].append(aid)
        self.match_cache = {}
        self.installed_cache = {}

    def matching(self, package, version):
        key = (package, version)
        if key not in self.match_cache:
            self.match_cache[key] = tuple(aid for aid in self.by_package.get(package, ())
                                          if contains(self.advisories[aid][1], version))
        return self.match_cache[key]

    def installed(self, deployment):
        timeline = self.state.timeline
        if deployment not in self.installed_cache:
            scan_index = timeline.scan_index(deployment, self.day, self.cutoff)
            self.installed_cache[deployment] = scan_index, timeline.scans[deployment][scan_index]
        return self.installed_cache[deployment]

    def exposure(self, dep, aid, package, scan_index):
        advisory, _, revision = self.advisories[aid]
        opened = self.state.exposures.opened_at(dep, aid, package, scan_index, revision, self.cutoff)
        return open_exposure(opened, advisory["severity"])

    def exposures(self, dep, ecosystem=None, only_advisory=None, only_packages=None):
        index, scan = self.installed(dep)
        if only_advisory is not None:
            metadata = self.advisories.get(only_advisory)
            if metadata is None:
                return
            advisory, ranges, _ = metadata
            package = package_key(advisory)
            if contains(ranges, scan.versions.get(package)):
                yield only_advisory, package, index, scan
            return
        versions = scan.versions
        if only_packages is not None:
            versions = {package: versions[package] for package in only_packages if package in versions}
        for package, version in versions.items():
            if ecosystem is None or package[0] == ecosystem:
                for aid in self.matching(package, version):
                    yield aid, package, index, scan

    def contribution(self, deployment, aid=None, packages=None):
        count = overdue = exploited = risk = 0
        state = self.state
        day, cutoff = self.day, self.cutoff
        criticality = state.timeline.configuration(deployment, day, cutoff)["criticality"]
        scan_index, _ = self.installed(deployment)
        visible = (state.timeline.scan_masks(deployment).visible(cutoff, state.sequence, scan_index)
                   if scan_index >= 12 else None)
        for found, package, _, _ in self.exposures(deployment, only_advisory=aid, only_packages=packages):
            advisory, _, revision = self.advisories[found]
            count += 1
            since = advisory["exploited_day"]
            flagged = since is not None and since <= day
            exploited += flagged
            if state.acceptances and state.accepted_until(deployment, found, day) is not None:
                continue
            severity = advisory["severity"]
            deadline = day - days_to_fix(severity)
            late = False
            if deadline > advisory["published_day"]:
                if visible is None:
                    opening = state.exposures.opened_at(deployment, found, package, scan_index, revision, cutoff)
                else:
                    opening = state.exposures.opened_from_masks(
                        deployment, found, package, scan_index, revision, cutoff, visible,
                    )
                late = opening < deadline
            overdue += late
            risk += criticality * severity * (10 if flagged else 1) * (5 if late else 1)
        return count, overdue, exploited, risk


    def page(self, caller, deployment, limit, after, ecosystem):
        state = self.state
        deployments = [deployment] if deployment is not None else sorted(state.deployments)
        result = []
        for dep in deployments:
            if after is not None and dep < after[0]:
                continue
            if caller[0] == "team" and state.deployments[dep]["team_id"] != caller[1]:
                continue
            via = None
            for aid, package, scan_index, scan in sorted(self.exposures(dep, ecosystem)):
                if after is not None and (dep, aid) <= after:
                    continue
                if len(result) == limit:
                    return {"exposures": result, "has_more": True}
                advisory = self.advisories[aid][0]
                exposure = self.exposure(dep, aid, package, scan_index)
                if via is None:
                    via = state.dependencies.via({"packages": scan.records})
                accepted = state.accepted_until(dep, aid, self.day)
                result.append(row(dep, advisory, scan.packages[package], exposure,
                                  self.day, via[package], accepted))
        return {"exposures": result, "has_more": False}


def read_summary(state, day, cutoff):
    result = state.risk.at(day)
    deployments, advisories, version = state.timeline.corrections(day, cutoff)
    if not version:
        return result
    key = (day, version)
    if key in state.summary_cache:
        return state.summary_cache[key]

    previous = ReadView(state, day, state.timeline.end(day))
    current = ReadView(state, day, cutoff)
    for dep, packages in deployments.items():
        add_difference(result, previous.contribution(dep, packages=packages),
                       current.contribution(dep, packages=packages))
    for aid in advisories & current.advisories.keys():
        package = package_key(current.advisories[aid][0])
        for dep in state.deployments:
            if package not in deployments.get(dep, ()):
                _, _, flagged, risk = current.contribution(dep, aid)
                result["exploited_open"] += flagged
                result["risk"] += risk * 9 // 10
    if len(state.summary_cache) >= 1024:
        state.summary_cache.clear()
    state.summary_cache[key] = result
    return result


def add_difference(result, before, after):
    for field, old, new in zip(FIELDS, before, after):
        result[field] += new - old
