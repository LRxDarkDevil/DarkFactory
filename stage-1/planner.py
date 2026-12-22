"""Plan upgrades from the releases and risks visible on the requested day."""

from bisect import bisect_left
from collections import defaultdict

from validation import version_number


def release_coverage(state, package):
    versions = sorted(state.releases[package], key=version_number)
    numbers = list(map(version_number, versions))
    # A boundary sweep computes the set of affected advisories for each release.
    starts = defaultdict(list)
    ends = defaultdict(list)
    spans = {}
    ids = state.exposures.by_package.get(package, ())
    for index, aid in enumerate(ids):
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
    return versions, {version: i for i, version in enumerate(versions)}, spans, masks


def projected_risk(advisory, day, due, wait):
    if advisory["exploited_day"] is None:
        likelihood = advisory["likelihood"]
    else:
        likelihood = 1000
    late_days = min(wait, max(0, day + wait - 1 - due))
    return advisory["severity"] * (1000 + 9 * likelihood) * (wait + 4 * late_days)


def best_target(state, day, dep, package, current, wait, coverage):
    versions, positions, spans, masks = coverage
    current_index = positions[current]
    if current_index == len(versions) - 1 or not masks[current_index]:
        return None
    current_mask = masks[current_index]
    if all(current_mask & ~mask == 0 for mask in masks[current_index + 1:]):
        return None

    changes = [0] * (len(versions) + 1)
    open_exposures = state.exposures.by_deployment[dep]
    for aid, intervals in spans.items():
        if not intervals:
            continue
        advisory = state.advisories[aid]
        exposure = open_exposures.get(aid)
        due = day + wait if exposure is None else exposure.fix_by
        risk = projected_risk(advisory, day, due, wait)
        for start, stop in intervals:
            changes[start] += risk
            changes[stop] -= risk

    total = 0
    before = 0
    best = None
    for index, mask in enumerate(masks):
        total += changes[index]
        if index == current_index:
            before = total
        elif index > current_index and current_mask & ~mask:
            if best is None or total <= best[0]:
                best = (total, index)

    return before - best[0], versions[best[1]]


def make_upgrades(state, day, slots):
    if not slots:
        return []
    coverage_by_package = {}
    candidates = []
    for dep, exposures in state.exposures.by_deployment.items():
        if not exposures:
            continue
        deployment = state.deployments[dep]
        windows = deployment["windows"]
        if day % 7 not in windows:
            continue
        wait = min((window - day) % 7 or 7 for window in windows)
        packages = {state.advisories[aid]["package"] for aid in exposures}
        for package in packages:
            if package not in coverage_by_package:
                coverage_by_package[package] = release_coverage(state, package)
            choice = best_target(state, day, dep, package, state.packages[dep][package], wait,
                                 coverage_by_package[package])
            if choice is not None:
                benefit, version = choice
                candidates.append((-benefit * deployment["criticality"], dep, package, version))

    return [{"deployment_id": dep, "package": package, "version": version}
            for _, dep, package, version in sorted(candidates)[:slots]]
