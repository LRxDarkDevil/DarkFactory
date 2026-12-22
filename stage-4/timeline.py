"""Effective-day records and acceptance-order cutoffs."""

from bisect import bisect_right, insort_right
from collections import defaultdict
from dataclasses import dataclass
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
        return point

    def scan_index(self, deployment, day, cutoff):
        scans = self.scans[deployment]
        index = bisect_right(scans, (day, cutoff), key=lambda scan: scan.moment) - 1
        return self.visible_scan(scans, index, cutoff)

    @staticmethod
    def visible_scan(scans, index, cutoff):
        while scans[index].moment[1] > cutoff:
            index -= 1
        return index

    def record(self, deployment, day, cutoff):
        settings = self.settings[deployment]
        index = bisect_right(settings, (day, cutoff), key=itemgetter(0)) - 1
        scan = self.scans[deployment][self.scan_index(deployment, day, cutoff)]
        return dict(settings[index][1], packages=scan.records,
                    last_scan_day=None if scan.moment == BASE else scan.moment[0])

    def revise(self, deployment, moment, record):
        self.settings[deployment].append((moment, record))

    def retro(self, first, arrival, sequence, deployment=None, advisory=None):
        # A normal end-of-day snapshot already incorporates facts received that day.
        if first < arrival:
            self.retroactive[arrival].append((sequence, first, deployment, advisory))

    def corrections(self, day, cutoff):
        deployments, advisories = set(), set()
        version = 0
        for arrival, changes in self.retroactive.items():
            if arrival <= day:
                continue
            for seq, first, dep, aid in changes:
                if seq > cutoff:
                    break
                if day >= first:
                    version = max(version, seq)
                    if dep is not None:
                        deployments.add(dep)
                    else:
                        advisories.add(aid)
        return deployments, advisories, version
