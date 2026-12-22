"""Exposure membership, lifecycle and risk."""

from dataclasses import dataclass

from validation import version_number


BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


@dataclass(frozen=True, slots=True)
class Exposure:
    opened_day: int
    fix_by: int


def open_exposure(day, severity):
    allowance = next(days for floor, days in BANDS if severity >= floor)
    return Exposure(day, day + allowance)


def compile_ranges(ranges):
    return tuple(
        tuple(None if interval[bound] is None else version_number(interval[bound])
              for bound in ("introduced", "fixed"))
        for interval in ranges
    )


def contains(compiled, version):
    return any((start is None or start <= version) and (end is None or version < end)
               for start, end in compiled)


def row(deployment_id, advisory, version, exposure, day):
    return {
        "deployment_id": deployment_id,
        "advisory_id": advisory["advisory_id"],
        "package": advisory["package"],
        "version": version,
        "opened_day": exposure.opened_day,
        "fix_by": exposure.fix_by,
        "exploited": advisory["exploited_day"] is not None,
        "overdue": day > exposure.fix_by,
    }


class ExposureIndex:
    def __init__(self, deployments):
        self.by_deployment = {dep: {} for dep in deployments}
        self.by_package = {}
        self.ranges = {}
        self.matches = {}

    def matching(self, package, version):
        package_matches = self.matches.setdefault(package, {})
        if version not in package_matches:
            number = version_number(version)
            package_matches[version] = {
                aid for aid in self.by_package.get(package, ())
                if contains(self.ranges[aid], number)
            }
        return package_matches[version]

    def publish(self, advisory, installations):
        aid = advisory["advisory_id"]
        package = advisory["package"]
        ranges = compile_ranges(advisory["ranges"])
        self.ranges[aid] = ranges
        self.by_package.setdefault(package, []).append(aid)
        self.matches.pop(package, None)
        exposure = open_exposure(advisory["published_day"], advisory["severity"])
        for dep, version in installations:
            if contains(ranges, version_number(version)):
                self.by_deployment[dep][aid] = exposure

    def scan(self, dep, before, after, advisories, day):
        current = self.by_deployment[dep]
        for package in before.keys() | after.keys():
            old_version = before.get(package)
            new_version = after.get(package)
            if old_version == new_version:
                continue
            previous = self.matching(package, old_version) if old_version else set()
            following = self.matching(package, new_version) if new_version else set()
            for aid in previous - following:
                del current[aid]
            for aid in following - previous:
                current[aid] = open_exposure(day, advisories[aid]["severity"])
