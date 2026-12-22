"""Requirements as published and the top-level paths into each deployment."""

from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache

from package_versions import package_key, version_key


def slot_key(deployment, package, version):
    return package, version, deployment if package[0] == "plain" else ""


@dataclass(frozen=True, slots=True)
class Requirement:
    package: tuple
    introduced: tuple | None
    fixed: tuple | None

    def holds(self, version):
        return (version is not None
                and (self.introduced is None or self.introduced <= version)
                and (self.fixed is None or version < self.fixed))


class Dependencies:
    def __init__(self):
        self.by_release = {}
        self.neighbors = defaultdict(set)
        self.boundaries = defaultdict(set)
        self.ordered_bounds = {}
        self._via = lru_cache(maxsize=1024)(self._find_via)

    def publish(self, record, canonical):
        package = package_key(record)
        ecosystem = package[0]
        requirements = []
        for item in record.get("requires", ()):
            interval = item["range"]
            start, end = (None if interval[bound] is None else version_key(ecosystem, interval[bound])
                          for bound in ("introduced", "fixed"))
            target = (ecosystem, item["package"])
            requirements.append(Requirement(target, start, end))
            self.neighbors[package].add(target)
            self.neighbors[target].add(package)
            bounds = self.boundaries[target]
            additions = {bound for bound in (start, end) if bound is not None} - bounds
            if additions:
                bounds.update(additions)
                self.ordered_bounds.pop(target, None)
        if requirements:
            self.by_release[(package, canonical)] = tuple(sorted(requirements, key=lambda req: req.package))

    def for_version(self, package, version):
        return self.by_release.get((package, version), ())

    def compatibility(self, package, version):
        if package not in self.ordered_bounds:
            self.ordered_bounds[package] = sorted(self.boundaries.get(package, ()))
        return bisect_right(self.ordered_bounds[package], version), self.for_version(package, version)

    def via(self, record):
        installed = tuple((package_key(item), version_key(item["ecosystem"], item["version"]))
                          for item in record["packages"])
        return self._via(installed)

    def _find_via(self, installed):
        current = dict(installed)
        edges = {package: [req.package for req in self.for_version(package, version)
                           if req.package in current] for package, version in installed}
        dependencies = {target for children in edges.values() for target in children}
        paths = {package: set() for package in current}
        for root in sorted(current.keys() - dependencies):
            frontier = [root]
            reached = set()
            while frontier:
                package = frontier.pop()
                if package in reached:
                    continue
                reached.add(package)
                paths[package].add(root[1])
                frontier.extend(edges[package])
        return {package: sorted(roots) for package, roots in paths.items()}
