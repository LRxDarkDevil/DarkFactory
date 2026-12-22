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


def row(deployment, advisory, version, exposure, day, via, accepted_until):
    since = advisory["exploited_day"]
    return {
        "deployment_id": deployment,
        "advisory_id": advisory["advisory_id"],
        "ecosystem": advisory["ecosystem"],
        "package": advisory["package"],
        "version": version,
        "via": via,
        "opened_day": exposure.opened_day,
        "fix_by": exposure.fix_by,
        "exploited": since is not None and since <= day,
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
        self.matches = {}
        self.timeline = timeline

    def revise(self, record, moment):
        aid = record["advisory_id"]
        package = package_key(record)
        if aid not in self.ranges:
            self.by_package[package].append(aid)
        ranges = () if record["withdrawn_day"] is not None else compile_ranges(
            package[0], record["ranges"],
        )
        self.ranges[aid] = ranges
        self.revisions[aid].append((moment, (record, ranges)))
        self.matches.pop(package, None)

    def matching(self, package, version):
        matches = self.matches.setdefault(package, {})
        if version not in matches:
            matches[version] = {aid for aid in self.by_package.get(package, ())
                                if contains(self.ranges[aid], version)}
        return matches[version]

    def put(self, dep, aid, exposure):
        if exposure is None:
            self.by_deployment[dep].pop(aid, None)
            self.by_advisory[aid].pop(dep, None)
        else:
            self.by_deployment[dep][aid] = exposure
            self.by_advisory[aid][dep] = exposure

    def revision_index(self, aid, day):
        return bisect_right(self.revisions[aid], day, key=lambda item: item[0][0]) - 1

    def advisory_at(self, aid, day, cutoff):
        index = self.revision_index(aid, day)
        if index < 0:
            return None
        record, ranges = self.revisions[aid][index][1]
        flag = self.flags.get(aid)
        since = flag[1] if flag and flag[0] <= cutoff else None
        return dict(record, exploited_day=since), ranges, index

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
