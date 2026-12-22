"""Exposure membership, lifecycle and risk."""

from bisect import bisect_right
from dataclasses import dataclass

from package_versions import package_key, version_key


BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


@dataclass(frozen=True, slots=True)
class Exposure:
    opened_day: int
    fix_by: int


def open_exposure(day, severity):
    allowance = next(days for floor, days in BANDS if severity >= floor)
    return Exposure(day, day + allowance)


def compile_ranges(ecosystem, ranges):
    return tuple(
        tuple(None if interval[bound] is None else version_key(ecosystem, interval[bound])
              for bound in ("introduced", "fixed"))
        for interval in ranges
    )


def contains(compiled, version):
    return any((start is None or start <= version) and (end is None or version < end)
               for start, end in compiled)


def row(deployment_id, advisory, version, exposure, day, via):
    return {
        "deployment_id": deployment_id,
        "advisory_id": advisory["advisory_id"],
        "ecosystem": advisory["ecosystem"],
        "package": advisory["package"],
        "version": version,
        "via": via,
        "opened_day": exposure.opened_day,
        "fix_by": exposure.fix_by,
        "exploited": advisory["exploited_day"] is not None and advisory["exploited_day"] <= day,
        "overdue": day > exposure.fix_by,
    }


class ExposureIndex:
    def __init__(self, deployments):
        self.by_deployment = {dep: {} for dep in deployments}
        self.closed = {dep: {} for dep in deployments}
        self.by_package = {}
        self.ranges = {}
        self.matches = {}

    def at(self, deployment, advisory, day):
        current = self.by_deployment[deployment].get(advisory)
        if current is not None and current.opened_day <= day:
            return current
        closed = self.closed[deployment].get(advisory, ())
        index = bisect_right(closed, day, key=lambda interval: interval[0].opened_day)
        if index:
            exposure, close_day = closed[index - 1]
            if day < close_day:
                return exposure
        return None

    def matching(self, package, version):
        package_matches = self.matches.setdefault(package, {})
        if version not in package_matches:
            number = version_key(package[0], version)
            package_matches[version] = {
                aid for aid in self.by_package.get(package, ())
                if contains(self.ranges[aid], number)
            }
        return package_matches[version]

    def publish(self, advisory, installations):
        aid = advisory["advisory_id"]
        package = package_key(advisory)
        ranges = compile_ranges(package[0], advisory["ranges"])
        self.ranges[aid] = ranges
        self.by_package.setdefault(package, []).append(aid)
        self.matches.pop(package, None)
        exposure = open_exposure(advisory["published_day"], advisory["severity"])
        opened = []
        for dep, version in installations:
            if contains(ranges, version_key(package[0], version)):
                self.by_deployment[dep][aid] = exposure
                opened.append(dep)
        return exposure, opened

    def scan(self, dep, before, after, advisories, day):
        current = self.by_deployment[dep]
        opened, closed = {}, {}
        for package in before.keys() | after.keys():
            old_version = before.get(package)
            new_version = after.get(package)
            if old_version == new_version:
                continue
            previous = self.matching(package, old_version) if old_version else set()
            following = self.matching(package, new_version) if new_version else set()
            for aid in previous - following:
                exposure = closed[aid] = current.pop(aid)
                self.closed[dep].setdefault(aid, []).append((exposure, day))
            for aid in following - previous:
                exposure = open_exposure(day, advisories[aid]["severity"])
                current[aid] = opened[aid] = exposure
        return opened, closed
