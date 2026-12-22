"""Read one effective day with one acceptance-order cutoff."""

from exposure import contains, days_to_fix, open_exposure, row
from history import FIELDS
from package_versions import package_key


class ReadView:
    def __init__(self, state, day, cutoff):
        self.state = state
        self.day = day
        self.cutoff = cutoff
        self.advisories, self.by_package, self.match_cache = state.exposures.on_day(day)
        self.installed_cache = {}

    def matching(self, package, version):
        key = (package, version)
        if key not in self.match_cache:
            if len(self.match_cache) >= 4096:
                self.match_cache.clear()
            self.match_cache[key] = tuple(aid for aid in self.by_package.get(package, ())
                                          if contains(self.advisories[aid][1], version))
        return self.match_cache[key]

    def installed(self, deployment):
        timeline = self.state.timeline
        if deployment not in self.installed_cache:
            scan_index = timeline.scan_index(deployment, self.day, self.cutoff)
            self.installed_cache[deployment] = scan_index, timeline.scans[deployment][scan_index]
        return self.installed_cache[deployment]

    def exposures(self, dep, ecosystem=None, only_advisories=None):
        index, scan = self.installed(dep)
        if only_advisories is not None:
            for aid in only_advisories:
                metadata = self.advisories.get(aid)
                if metadata is not None:
                    advisory, ranges, _ = metadata
                    package = package_key(advisory)
                    if contains(ranges, scan.versions.get(package)):
                        yield aid, package, index, scan
            return
        for package, version in scan.versions.items():
            if ecosystem is None or package[0] == ecosystem:
                for aid in self.matching(package, version):
                    yield aid, package, index, scan

    def contribution(self, deployment, advisories):
        count = overdue = exploited = risk = 0
        state = self.state
        day, cutoff = self.day, self.cutoff
        criticality = state.timeline.configuration(deployment, day, cutoff)["criticality"]
        scan_index, _ = self.installed(deployment)
        visible = (state.timeline.scan_masks(deployment).visible(cutoff, state.sequence, scan_index)
                   if scan_index >= 12 else None)
        for found, package, _, _ in self.exposures(deployment, only_advisories=advisories):
            advisory, _, revision = self.advisories[found]
            count += 1
            flagged = state.exposures.flagged(found, day, cutoff)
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
            via = visible = None
            for aid, package, scan_index, scan in sorted(self.exposures(dep, ecosystem)):
                if after is not None and (dep, aid) <= after:
                    continue
                if len(result) == limit:
                    return {"exposures": result, "has_more": True}
                advisory, _, revision = self.advisories[aid]
                if via is None:
                    via = state.dependencies.via({"packages": scan.records})
                    if scan_index >= 12:
                        visible = state.timeline.scan_masks(dep).visible(self.cutoff, state.sequence, scan_index)
                history = state.exposures
                if visible is None:
                    opened = history.opened_at(dep, aid, package, scan_index, revision, self.cutoff)
                else:
                    opened = history.opened_from_masks(dep, aid, package, scan_index, revision,
                                                       self.cutoff, visible)
                exposure = open_exposure(opened, advisory["severity"])
                accepted = state.accepted_until(dep, aid, self.day)
                flagged = state.exposures.flagged(aid, self.day, self.cutoff)
                result.append(row(dep, advisory, scan.packages[package], exposure,
                                  self.day, via[package], accepted, flagged))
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
    for dep, affected in deployments.items():
        add_difference(result, previous.contribution(dep, affected),
                       current.contribution(dep, affected))
    for aid in advisories & current.advisories.keys():
        for dep in state.deployments:
            if aid not in deployments.get(dep, ()):
                _, _, flagged, risk = current.contribution(dep, (aid,))
                result["exploited_open"] += flagged
                result["risk"] += risk * 9 // 10
    if len(state.summary_cache) >= 1024:
        state.summary_cache.clear()
    state.summary_cache[key] = result
    return result


def add_difference(result, before, after):
    for field, old, new in zip(FIELDS, before, after):
        result[field] += new - old
