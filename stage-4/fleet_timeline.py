"""Effective-day records and acceptance-order cutoffs."""

from bisect import bisect_right, insort_right
from collections import defaultdict
from dataclasses import dataclass
from itertools import accumulate
from operator import itemgetter

from package_versions import package_key, version_key


BASE = (-1, 0)


@dataclass(slots=True)
class Scan:
    moment: tuple
    records: list
    packages: dict
    versions: dict

    @classmethod
    def from_records(cls, moment, records):
        packages = {package_key(item): item["version"] for item in records}
        versions = {pkg: version_key(pkg[0], value) for pkg, value in packages.items()}
        return cls(moment, records, packages, versions)


class Timeline:
    def __init__(self, deployments):
        empty = Scan(BASE, [], {}, {})
        self.scans = {dep: [empty] for dep in deployments}
        self.settings = {dep: [(BASE, record)] for dep, record in deployments.items()}
        self.cutoffs = [(0, 0)]
        self.retroactive = defaultdict(list)
        self.masks = {}

    def accepted(self, day, sequence):
        last_day, _ = self.cutoffs[-1]
        if day == last_day:
            self.cutoffs[-1] = (day, sequence)
        else:
            self.cutoffs.append((day, sequence))

    def end(self, day):
        index = bisect_right(self.cutoffs, day, key=itemgetter(0)) - 1
        return self.cutoffs[index][1]

    def scan(self, deployment, moment, records):
        point = Scan.from_records(moment, records)
        insort_right(self.scans[deployment], point, key=lambda scan: scan.moment)
        self.masks.pop(deployment, None)
        return point

    def scan_masks(self, deployment):
        if deployment not in self.masks:
            self.masks[deployment] = ScanMasks(self.scans[deployment])
        return self.masks[deployment]

    def scan_index(self, deployment, day, cutoff):
        scans = self.scans[deployment]
        index = bisect_right(scans, (day, cutoff), key=lambda scan: scan.moment) - 1
        return self.visible_scan(scans, index, cutoff)

    @staticmethod
    def visible_scan(scans, index, cutoff):
        while scans[index].moment[1] > cutoff:
            index -= 1
        return index

    def configuration(self, deployment, day, cutoff):
        settings = self.settings[deployment]
        index = bisect_right(settings, (day, cutoff), key=itemgetter(0)) - 1
        return settings[index][1]

    def record(self, deployment, day, cutoff):
        settings = self.configuration(deployment, day, cutoff)
        scan = self.scans[deployment][self.scan_index(deployment, day, cutoff)]
        return dict(settings, packages=scan.records,
                    last_scan_day=None if scan.moment == BASE else scan.moment[0])

    def revise(self, deployment, moment, record):
        self.settings[deployment].append((moment, record))

    def retro(self, first, arrival, sequence, deployment=None, advisory=None, packages=()):
        # A normal end-of-day snapshot already incorporates facts received that day.
        if first < arrival:
            self.retroactive[arrival].append((sequence, first, deployment, advisory, packages))

    def corrections(self, day, cutoff):
        deployments, advisories = defaultdict(set), set()
        version = 0
        for arrival, changes in self.retroactive.items():
            if arrival <= day:
                continue
            for seq, first, dep, aid, packages in changes:
                if seq > cutoff:
                    break
                if day >= first:
                    version = max(version, seq)
                    if dep is not None:
                        deployments[dep].update(packages)
                    else:
                        advisories.add(aid)
        return deployments, advisories, version


class ScanMasks:
    """Index effective scan positions by package version and accepted prefix."""

    def __init__(self, scans):
        self.scans = scans
        self.packages = defaultdict(dict)
        for index, scan in enumerate(scans):
            bit = 1 << index
            for package, version in scan.versions.items():
                versions = self.packages[package]
                versions[version] = versions.get(version, 0) | bit
        self.coverage = {}
        accepted = sorted((scan.moment[1], 1 << i) for i, scan in enumerate(scans))
        self.sequences = [seq for seq, _ in accepted]
        self.prefixes = list(accumulate((bit for _, bit in accepted), int.__or__))
        self.boundaries = {}

    def visible(self, cutoff, current, scan_index):
        upper = (1 << (scan_index + 1)) - 1
        if cutoff == current:
            return upper
        index = bisect_right(self.sequences, cutoff) - 1
        return self.prefixes[index] & upper

    def before(self, moment):
        if moment not in self.boundaries:
            index = bisect_right(self.scans, moment, key=lambda scan: scan.moment)
            self.boundaries[moment] = (1 << index) - 1
        return self.boundaries[moment]


    def matches(self, key, package, ranges, contains_version):
        if key not in self.coverage:
            self.coverage[key] = sum(bits for version, bits in self.packages.get(package, {}).items()
                                     if contains_version(ranges, version))
        return self.coverage[key]
