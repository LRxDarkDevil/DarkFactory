"""Exposure membership, lifecycle and risk."""

from array import array
from bisect import bisect_right
from dataclasses import dataclass, field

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


@dataclass(slots=True)
class ClosedIntervals:
    opened: array = field(default_factory=lambda: array("I"))
    closed: array = field(default_factory=lambda: array("I"))


class ExposureIndex:
    def __init__(self, deployments):
        self.by_deployment = {dep: {} for dep in deployments}
        self.closed = {dep: {} for dep in deployments}
        self.days = [0]
        self.ordinals = {0: 0}
        self.by_package = {}
        self.ranges = {}
        self.matches = {}

    def advance(self, day):
        if day != self.days[-1]:
            self.ordinals[day] = len(self.days)
            self.days.append(day)

    def at(self, deployment, advisory, day, severity):
        current = self.by_deployment[deployment].get(advisory)
        if current is not None and current.opened_day <= day:
            return current
        closed = self.closed[deployment].get(advisory)
        if closed is not None:
            day_index = bisect_right(self.days, day) - 1
            index = bisect_right(closed.opened, day_index) - 1
            if index >= 0 and day_index < closed.closed[index]:
                return open_exposure(self.days[closed.opened[index]], severity)
        return None

    def matching(self, package, version):
        package_matches = self.matches.setdefault(package, {})
        number = version_key(package[0], version)
        if number not in package_matches:
            package_matches[number] = {
                aid for aid in self.by_package.get(package, ())
                if contains(self.ranges[aid], number)
            }
        return package_matches[number]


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
                timeline = self.closed[dep].get(aid)
                if timeline is None:
                    timeline = self.closed[dep][aid] = ClosedIntervals()
                timeline.opened.append(self.ordinals[exposure.opened_day])
                timeline.closed.append(self.ordinals[day])
            for aid in following - previous:
                exposure = open_exposure(day, advisories[aid]["severity"])
                current[aid] = opened[aid] = exposure
        return opened, closed
