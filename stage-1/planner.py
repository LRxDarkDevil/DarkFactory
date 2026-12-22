"""Plan upgrades from the releases and risks visible on the requested day."""

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass
from itertools import accumulate

from validation import version_number


@dataclass(slots=True)
class Coverage:
    versions: list
    positions: dict
    spans: dict
    masks: list
    suffix: list


def release_coverage(state, package):
    versions = sorted(state.releases[package], key=version_number)
    numbers = list(map(version_number, versions))
    starts = defaultdict(list)
    ends = defaultdict(list)
    spans = {}
    for index, aid in enumerate(state.exposures.by_package.get(package, ())):
        intervals = sorted(
            (0 if start is None else bisect_left(numbers, start),
             len(versions) if stop is None else bisect_left(numbers, stop))
            for start, stop in state.exposures.ranges[aid]
        )
        merged = []
        for left, right in intervals:
            if left == right:
                continue
            if merged and left <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], right))
            else:
                merged.append((left, right))
        spans[aid] = merged
        for left, right in merged:
            starts[left].append(1 << index)
            ends[right].append(1 << index)

    mask = 0
    masks = []
    for index in range(len(versions)):
        for bit in ends[index]:
            mask &= ~bit
        for bit in starts[index]:
            mask |= bit
        masks.append(mask)
    # An advisory in the suffix intersection affects every release in that suffix.
    suffix = list(reversed(list(accumulate(reversed(masks), int.__and__))))
    return Coverage(versions, {version: i for i, version in enumerate(versions)}, spans, masks, suffix)


def score_per_day(advisory):
    likelihood = advisory["likelihood"] if advisory["exploited_day"] is None else 1000
    return advisory["severity"] * (1000 + 9 * likelihood)


class TargetCosts:
    def __init__(self, state, coverage, horizon):
        self.coverage = coverage
        self.horizon = horizon
        self.risk = {aid: score_per_day(state.advisories[aid]) for aid in coverage.spans}
        self.base = self.accumulate((aid, weight * horizon) for aid, weight in self.risk.items())
        self.adjusted = {(): self.base}

    def accumulate(self, weights):
        delta = [0] * (len(self.coverage.versions) + 1)
        for aid, weight in weights:
            for start, stop in self.coverage.spans[aid]:
                delta[start] += weight
                delta[stop] -= weight
        return list(accumulate(delta))

    def costs(self, current_exposures, day):
        last_day = day + self.horizon - 1
        # A target may open a new exposure. Only exposures already open can be overdue.
        overdue = []
        for aid in self.coverage.spans:
            exposure = current_exposures.get(aid)
            if exposure is not None and exposure.fix_by < last_day:
                late_days = min(self.horizon, last_day - exposure.fix_by)
                overdue.append((aid, late_days))
        key = tuple(overdue)
        if key not in self.adjusted:
            extra = self.accumulate((aid, 4 * days * self.risk[aid]) for aid, days in key)
            self.adjusted[key] = [base + add for base, add in zip(self.base, extra)]
        return self.adjusted[key]


def best_target(coverage, current_index, costs):
    current_mask = coverage.masks[current_index]
    best_index = None
    best_cost = None
    for index in range(current_index + 1, len(coverage.versions)):
        cost = costs[index]
        if (best_cost is None or cost <= best_cost) and current_mask & ~coverage.masks[index]:
            best_cost, best_index = cost, index
    return costs[current_index] - best_cost, coverage.versions[best_index]


def make_upgrades(state, day, slots):
    if not slots:
        return []
    coverage_by_package = {}
    costs_by_package = {}
    candidates = []
    for dep, exposures in state.exposures.by_deployment.items():
        if not exposures:
            continue
        deployment = state.deployments[dep]
        windows = deployment["windows"]
        if day % 7 not in windows:
            continue
        # Budget for some candidates still waiting after their next maintenance window.
        horizon = min((window - day) % 7 or 7 for window in windows) + 8
        packages = {state.advisories[aid]["package"] for aid in exposures}
        for package in packages:
            if package not in coverage_by_package:
                coverage_by_package[package] = release_coverage(state, package)
            coverage = coverage_by_package[package]
            index = coverage.positions[state.packages[dep][package]]
            if index == len(coverage.versions) - 1:
                continue
            if not coverage.masks[index] & ~coverage.suffix[index + 1]:
                continue
            cost_key = (package, horizon)
            if cost_key not in costs_by_package:
                costs_by_package[cost_key] = TargetCosts(state, coverage, horizon)
            costs = costs_by_package[cost_key].costs(exposures, day)
            benefit, version = best_target(coverage, index, costs)
            candidates.append((-benefit * deployment["criticality"], dep, package, version))

    return [{"deployment_id": dep, "package": package, "version": version}
            for _, dep, package, version in sorted(candidates)[:slots]]
