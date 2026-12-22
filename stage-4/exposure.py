"""Exposure membership, history, and representation."""

from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache
from operator import itemgetter

from package_versions import package_key, version_key


BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


@lru_cache(maxsize=101)
def days_to_fix(severity):
    return next(days for floor, days in BANDS if severity >= floor)


@dataclass(frozen=True, slots=True)
class Exposure:
    opened_day: int
    fix_by: int


@lru_cache(maxsize=16384)
def open_exposure(day, severity):
    return Exposure(day, day + days_to_fix(severity))


def compile_ranges(ecosystem, ranges):
    return tuple(
        tuple(None if interval[bound] is None else version_key(ecosystem, interval[bound])
              for bound in ("introduced", "fixed"))
        for interval in ranges
    )


def contains(compiled, version):
    return version is not None and any(
        (start is None or start <= version) and (end is None or version < end)
        for start, end in compiled
    )


def row(deployment, advisory, version, exposure, day, via, accepted_until, flagged=None):
    if flagged is None:
        since = advisory["exploited_day"]
        flagged = since is not None and since <= day
    return {
        "deployment_id": deployment,
        "advisory_id": advisory["advisory_id"],
        "ecosystem": advisory["ecosystem"],
        "package": advisory["package"],
        "version": version,
        "via": via,
        "opened_day": exposure.opened_day,
        "fix_by": exposure.fix_by,
        "exploited": flagged,
        "overdue": accepted_until is None and day > exposure.fix_by,
        "accepted_until": accepted_until,
    }


class ExposureIndex:
    def __init__(self, deployments, timeline):
        self.by_deployment = {dep: {} for dep in deployments}
        self.by_advisory = defaultdict(dict)
        self.by_package = defaultdict(list)
        self.ranges = {}
        self.revisions = defaultdict(list)
        self.flags = {}
        self.prior_ranges = defaultdict(list)
        self.matches = {}
        self.transitions = {}
        self.daily = {}
        self.timeline = timeline

    def revise(self, record, moment):
        aid = record["advisory_id"]
        package = package_key(record)
        if aid not in self.ranges:
            self.by_package[package].append(aid)
        ranges = () if record["withdrawn_day"] is not None else compile_ranges(
            package[0], record["ranges"],
        )
        previous = self.ranges.get(aid)
        if previous is not None and previous != ranges:
            self.prior_ranges[package].append((moment, aid, previous))
        self.ranges[aid] = ranges
        self.revisions[aid].append((moment, (record, ranges)))
        self.matches.pop(package, None)
        self.transitions.pop(package, None)
        for day in tuple(self.daily):
            if day >= moment[0]:
                del self.daily[day]

    def matching(self, package, version):
        matches = self.matches.setdefault(package, {})
        if version not in matches:
            matches[version] = {aid for aid in self.by_package.get(package, ())
                                if contains(self.ranges[aid], version)}
        return matches[version]

    def transition(self, package, old, new):
        transitions = self.transitions.setdefault(package, {})
        pair = (old, new)
        if pair not in transitions:
            before, after = self.matching(package, old), self.matching(package, new)
            if len(transitions) >= 256:
                transitions.clear()
            transitions[pair] = before - after, after - before
        return transitions[pair]

    def affected_by_late_scan(self, package, old, new, moment):
        # Include old ranges that the scan can cross even if the latest ranges
        # cover both versions alike. An extra candidate is safe to recompute.
        affected = self.matching(package, old) ^ self.matching(package, new)
        for revision, aid, ranges in reversed(self.prior_ranges.get(package, ())):
            if revision <= moment:
                break
            if contains(ranges, old) != contains(ranges, new):
                affected.add(aid)
        return affected

    def put(self, dep, aid, exposure):
        if exposure is None:
            self.by_deployment[dep].pop(aid, None)
            self.by_advisory[aid].pop(dep, None)
        else:
            self.by_deployment[dep][aid] = exposure
            self.by_advisory[aid][dep] = exposure

    def revision_index(self, aid, day):
        return bisect_right(self.revisions[aid], day, key=lambda item: item[0][0]) - 1

    def on_day(self, day):
        if day in self.daily:
            return self.daily[day]
        advisories = {}
        by_package = defaultdict(list)
        for aid in self.revisions:
            index = self.revision_index(aid, day)
            if index >= 0:
                record, ranges = self.revisions[aid][index][1]
                if ranges:
                    advisories[aid] = (record, ranges, index)
                    by_package[package_key(record)].append(aid)
        if len(self.daily) >= 256:
            self.daily.pop(next(iter(self.daily)))
        result = advisories, by_package, {}
        self.daily[day] = result
        return result

    def flagged(self, aid, day, cutoff):
        flag = self.flags.get(aid)
        return flag is not None and flag[0] <= cutoff and flag[1] <= day

    def opened_at(self, dep, aid, package, scan_index, revision_index, cutoff):
        scans, revisions = self.timeline.scans[dep], self.revisions[aid]
        if scan_index >= 12:
            return self.opened_from_masks(dep, aid, package, scan_index, revision_index, cutoff)
        opened = None
        while revision_index >= 0:
            scan = scans[scan_index]
            moment, (_, ranges) = revisions[revision_index]
            if not contains(ranges, scan.versions.get(package)):
                break
            if scan.moment > moment:
                opened = scan.moment[0]
                scan_index = self.timeline.visible_scan(scans, scan_index - 1, cutoff)
            else:
                opened = moment[0]
                revision_index -= 1
        return opened


    def opened_from_masks(self, dep, aid, package, scan_index, revision_index, cutoff, visible=None):
        masks = self.timeline.scan_masks(dep)
        scans, revisions = masks.scans, self.revisions[aid]
        if visible is None:
            visible = masks.visible(cutoff, self.timeline.cutoffs[-1][1], scan_index)
        opening = None
        while revision_index >= 0:
            moment, (_, ranges) = revisions[revision_index]
            matched = masks.matches((aid, revision_index), package, ranges, contains)
            last_bit = 1 << scan_index
            if not matched & last_bit:
                return opening
            before_revision = visible & masks.before(moment)
            later = visible & ~before_revision
            failure = later & ~matched
            if failure:
                after_failure = later & ~((1 << failure.bit_length()) - 1)
                return scans[(after_failure & -after_failure).bit_length() - 1].moment[0]
            first_scan = before_revision.bit_length() - 1
            if not matched & (1 << first_scan):
                return scans[(later & -later).bit_length() - 1].moment[0]
            opening = moment[0]
            visible = before_revision
            scan_index = first_scan
            revision_index -= 1
        return opening
