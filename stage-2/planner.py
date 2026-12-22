"""Score legal targets and allocate upgrade slots to deployments or groups."""

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass
from heapq import heapify, heappop, heappush
from itertools import accumulate

from package_versions import package_key, version_key


@dataclass(slots=True)
class Coverage:
    versions: list
    positions: dict
    spans: dict
    masks: list
    targets: list


def release_coverage(state, package):
    releases = state.releases[package]
    numbers = sorted(releases)
    versions = [releases[number] for number in numbers]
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
    masks, newest = [], {}
    yanked = state.yanks.get(package, ())
    for index, number in enumerate(numbers):
        for bit in ends[index]:
            mask &= ~bit
        for bit in starts[index]:
            mask |= bit
        masks.append(mask)
        if number not in yanked:
            newest[mask] = index
    return Coverage(versions, {number: i for i, number in enumerate(numbers)},
                    spans, masks, sorted(newest.values()))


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
        overdue = []
        for aid in self.coverage.spans:
            exposure = current_exposures.get(aid)
            if exposure is not None and exposure.fix_by < last_day:
                overdue.append((aid, min(self.horizon, last_day - exposure.fix_by)))
        key = tuple(overdue)
        if key not in self.adjusted:
            extra = self.accumulate((aid, 4 * days * self.risk[aid]) for aid, days in key)
            self.adjusted[key] = [base + add for base, add in zip(self.base, extra)]
        return self.adjusted[key]


def eligible_candidates(state, day):
    coverage_by_package = {}
    costs_by_package = {}
    candidates = defaultdict(list)
    for dep, exposures in state.exposures.by_deployment.items():
        if not exposures or state.frozen(dep, day):
            continue
        deployment = state.deployments[dep]
        windows = deployment["windows"]
        if day % 7 not in windows:
            continue
        horizon = min((window - day) % 7 or 7 for window in windows) + 8
        packages = {package_key(state.advisories[aid]) for aid in exposures}
        for package in packages:
            if package not in coverage_by_package:
                coverage_by_package[package] = release_coverage(state, package)
            coverage = coverage_by_package[package]
            current = version_key(package[0], state.packages[dep][package])
            index = coverage.positions[current]
            mask = coverage.masks[index]
            targets = [i for i in coverage.targets if i > index and mask & ~coverage.masks[i]]
            if not targets:
                continue
            cost_key = (package, horizon)
            if cost_key not in costs_by_package:
                costs_by_package[cost_key] = TargetCosts(state, coverage, horizon)
            costs = costs_by_package[cost_key].costs(exposures, day)
            criticality = deployment["criticality"]
            if package[0] == "plain":
                targets = [min(targets, key=lambda i: (costs[i], -i))]
            for i in targets:
                slot = (*package, i, dep if package[0] == "plain" else "")
                benefit = (costs[index] - costs[i]) * criticality
                candidates[slot].append((benefit, dep))
    return coverage_by_package, candidates


def slot_score(members):
    return sum(score for score, _ in members if score > 0) or max(score for score, _ in members)


def make_upgrades(state, day, slots):
    if not slots:
        return []
    coverage, candidates = eligible_candidates(state, day)
    heap = [(-slot_score(members), slot) for slot, members in candidates.items()]
    heapify(heap)
    assigned, chosen = set(), []
    while heap and len(chosen) < slots:
        previous, slot = heappop(heap)
        package = slot[:2]
        members = [(score, dep) for score, dep in candidates[slot] if (dep, package) not in assigned]
        if not members:
            continue
        priority = -slot_score(members)
        if priority != previous:
            heappush(heap, (priority, slot))
            continue
        selected = [dep for score, dep in members if score > 0]
        if not selected:
            selected = [min(members, key=lambda item: (-item[0], item[1]))[1]]
        assigned.update((dep, package) for dep in selected)
        chosen.append((slot, selected))

    # With budget left, every closing upgrade that can still be added is required.
    if len(chosen) < slots:
        for slot, selected in chosen:
            package = slot[:2]
            for _, dep in candidates[slot]:
                if (dep, package) not in assigned:
                    selected.append(dep)
                    assigned.add((dep, package))
    upgrades = []
    for (ecosystem, package, index, _), selected in chosen:
        version = coverage[(ecosystem, package)].versions[index]
        upgrades.extend({"deployment_id": dep, "ecosystem": ecosystem,
                         "package": package, "version": version} for dep in sorted(selected))
    return upgrades
