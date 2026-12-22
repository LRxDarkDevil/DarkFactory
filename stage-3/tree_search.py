"""Minimum-cost dependency assignments on an acyclic package component."""

from bisect import bisect_left

from dependencies import slot_key


UNREACHABLE = 10**9


class Compatibility:
    def __init__(self, component, catalog, options):
        self.catalog = catalog
        self.versions = {package: (current, *options[package]) for package, current in component}
        self.positions = {package: {value: i for i, value in enumerate(versions)}
                          for package, versions in self.versions.items()}
        self.edges = {package: sorted(catalog.neighbors[package] & self.versions.keys())
                      for package in self.versions}
        self.compatibility = {}
        self.missing = {
            package: [i != 0 and any(req.package not in self.versions
                                      for req in catalog.for_version(package, version))
                      for i, version in enumerate(versions)]
            for package, versions in self.versions.items()
        }

    def ranges(self, source, target):
        values = self.versions[target]
        for version in self.versions[source]:
            requirement = next((req for req in self.catalog.for_version(source, version)
                                if req.package == target), None)
            start, end = 0, len(values)
            if requirement is not None:
                if requirement.introduced is not None:
                    start = bisect_left(values, requirement.introduced)
                if requirement.fixed is not None:
                    end = bisect_left(values, requirement.fixed)
            yield start, end

    def matrix(self, parent, child):
        pair = (parent, child)
        if pair not in self.compatibility:
            size = len(self.versions[parent]) + 1
            starts, ends = [0] * size, [0] * size
            for i, (start, end) in enumerate(self.ranges(child, parent)):
                if start < end:
                    starts[start] |= 1 << i
                    ends[end] |= 1 << i
            rows = []
            reverse = 0
            for i, (start, end) in enumerate(self.ranges(parent, child)):
                reverse = (reverse & ~ends[i]) | starts[i]
                forward = ((1 << end) - (1 << start)) if start < end else 0
                rows.append((forward & reverse) | int(i == 0))
            self.compatibility[pair] = rows
        return self.compatibility[pair]


class TreeUpgrades(Compatibility):
    def find(self, deployment, root, targets, fixed, paid, budget):
        child_choices = {}

        def costs(package, parent):
            versions = self.versions[package]
            fixed_index = self.positions[package][fixed[package]] if package in fixed else None
            result = [
                UNREACHABLE if missing or (fixed_index is not None and i != fixed_index)
                else int(i != 0 and fixed_index is None and slot_key(deployment, package, version) not in paid)
                for i, (version, missing) in enumerate(zip(versions, self.missing[package]))
            ]
            for child in self.edges[package]:
                if child == parent:
                    continue
                child_costs = costs(child, package)
                by_cost = {}
                for index, cost in enumerate(child_costs):
                    if cost <= budget:
                        by_cost[cost] = by_cost.get(cost, 0) | (1 << index)
                ranked = sorted(by_cost.items())
                choices = [-1] * len(result)
                for i, mask in enumerate(self.matrix(package, child)):
                    if result[i] <= budget:
                        for cost, candidates in ranked:
                            matching = mask & candidates
                            if matching:
                                result[i] += cost
                                choices[i] = matching.bit_length() - 1
                                break
                        else:
                            result[i] = UNREACHABLE
                child_choices[package, child] = choices
            return result

        def collect(package, parent, index, found):
            if index and package not in fixed:
                found[package] = self.versions[package][index]
            for child in self.edges[package]:
                if child != parent:
                    collect(child, package, child_choices[package, child][index], found)

        prices = costs(root, None)
        for target in targets:
            index = self.positions[root][target]
            if prices[index] <= budget:
                found = {}
                collect(root, None, index, found)
                return found
        return None
