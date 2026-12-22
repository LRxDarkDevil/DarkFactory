"""Score legal targets and allocate upgrade slots to deployments or groups."""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from heapq import heapify, heappop, heappush
from itertools import accumulate, islice
from math import exp
import logging

from dependencies import slot_key
from package_versions import package_key
from upgrade_search import UpgradeSearch


SHARED_TARGET_LIMIT = 64
SPECULATIVE_COMPONENT_LIMIT = 160
EXACT_COMPLETION_LIMIT = 64


@dataclass(slots=True)
class Coverage:
    versions: list
    positions: dict
    spans: dict
    masks: list
    targets: list
    preferred: set
    numbers: list
    legal: list
    advisory_bits: dict


def release_coverage(state, package):
    releases = state.releases[package]
    numbers = sorted(releases)
    versions = [releases[number] for number in numbers]
    starts = defaultdict(list)
    ends = defaultdict(list)
    spans = {}
    advisory_bits = {}
    for index, aid in enumerate(state.exposures.by_package.get(package, ())):
        advisory_bits[aid] = 1 << index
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
    masks, newest, legal = [], {}, []
    yanked = state.yanks.get(package, ())
    for index, number in enumerate(numbers):
        for bit in ends[index]:
            mask &= ~bit
        for bit in starts[index]:
            mask |= bit
        masks.append(mask)
        if number not in yanked:
            newest[mask] = index
            legal.append(index)
    # A newer target with fewer affected advisories dominates the older target.
    # Stop testing dominance when the frontier is large and let the shortlist bound it.
    frontier = []
    for candidate in sorted(newest.values(), reverse=True):
        mask = masks[candidate]
        uncovered = ~mask
        if (len(frontier) < SHARED_TARGET_LIMIT
                and any(masks[index] & uncovered == 0 for index in frontier)):
            continue
        frontier.append(candidate)
        if mask == 0:
            break

    # Large, irregular range sets can produce many incomparable candidates.
    # Keep broadly safe targets and retain every deployment's own best target.
    preferred = set(sorted(frontier, key=lambda i: (masks[i].bit_count(), -i))[:SHARED_TARGET_LIMIT])
    return Coverage(versions, {number: i for i, number in enumerate(numbers)},
                    spans, masks, sorted(frontier), preferred, numbers, legal, advisory_bits)


def score_per_day(advisory, day, horizon):
    if advisory["exploited_day"] is not None:
        return advisory["severity"] * 10000

    # Estimate risk within the planning horizon from the published likelihood
    # and the time already spent without an exploitation flag.
    prior = advisory["likelihood"]
    elapsed = min(1000, day - advisory["published_day"])
    survival = exp(-elapsed / 14)
    remaining = prior * survival
    chance_in_horizon = 1 - exp(-horizon / 24)
    probability = remaining * chance_in_horizon / (1000 - prior + remaining)
    return advisory["severity"] * (1000 + round(9000 * probability))


class TargetCosts:
    def __init__(self, state, coverage, horizon):
        self.coverage = coverage
        self.horizon = horizon
        self.risk = {aid: score_per_day(state.advisories[aid], state.day, horizon) for aid in coverage.spans}
        self.base = self.accumulate((aid, weight * horizon) for aid, weight in self.risk.items())
        self.adjusted = {(): self.base}
        self.options = {}
        self.rankings = {}

    def accumulate(self, weights):
        delta = [0] * (len(self.coverage.versions) + 1)
        for aid, weight in weights:
            for start, stop in self.coverage.spans[aid]:
                delta[start] += weight
                delta[stop] -= weight
        return list(accumulate(delta))

    def costs(self, current_exposures, day, accepted):
        last_day = day + self.horizon - 1
        adjustments = []
        for aid in self.coverage.spans:
            exposure = current_exposures.get(aid)
            if exposure is None:
                continue
            until = accepted.get(aid, day - 1)
            inactive = min(self.horizon, max(0, until - day + 1))
            overdue = max(0, last_day - max(day - 1, until, exposure.fix_by))
            difference = 4 * overdue - inactive
            if difference:
                adjustments.append((aid, difference))
        key = tuple(adjustments)
        if key not in self.adjusted:
            extra = self.accumulate((aid, days * self.risk[aid]) for aid, days in key)
            self.adjusted[key] = [base + add for base, add in zip(self.base, extra)]
        return self.adjusted[key]

    def choices(self, index, costs, plain, mask):
        coverage = self.coverage
        first = bisect_right(coverage.targets, index)
        # Cost vectors are retained in adjusted for the lifetime of this search.
        key = (first, mask, id(costs))
        if key in self.options:
            return self.options[key]
        eligible = [target for target in coverage.targets[first:] if mask & ~coverage.masks[target]]
        if eligible and (plain or len(eligible) > len(coverage.preferred)):
            best = min(reversed(eligible), key=costs.__getitem__)
            if plain:
                eligible = [best]
            else:
                eligible = [target for target in eligible if target in coverage.preferred or target == best]
        self.options[key] = eligible
        return eligible

    def ranked_targets(self, index, costs, exact, mask):
        coverage = self.coverage
        key = id(costs)
        if key not in self.rankings:
            self.rankings[key] = sorted(coverage.legal, key=lambda i: (costs[i], -i))
        eligible = (target for target in self.rankings[key]
                    if target > index and mask & ~coverage.masks[target])
        return list(eligible if exact else islice(eligible, 5))

class Planning:
    def __init__(self, state, day, slots):
        self.state = state
        self.day = day
        self.slots = slots
        # Large plans spend more work assembling and serializing each selected group.
        self.speculative_limit = SPECULATIVE_COMPONENT_LIMIT // 3 if slots > 100 else SPECULATIVE_COMPONENT_LIMIT
        self.completion_limit = EXACT_COMPLETION_LIMIT // 4 if slots > 100 else EXACT_COMPLETION_LIMIT
        self.paid = set()
        self.shared_paid = defaultdict(set)
        self.safe_slots = set()
        self.coverage = {}
        self.cost_models = {}
        self.fleet_costs = {}
        self.groups = defaultdict(dict)
        self.chosen = defaultdict(dict)
        self.contexts = {}
        self.classes = {}
        self.trees = {}
        self.completions = {}
        self.searches_deferred = False
        self.available = {
            dep: record for dep, record in state.deployments.items()
            if day % 7 in record["windows"] and not state.frozen(dep, day)
        }
        team_factors = {team: state.follow_through.factor(team, day) for team in state.teams}
        self.confidence = {dep: team_factors[record["team_id"]] for dep, record in self.available.items()}
        self.horizons = {
            dep: min((window - day) % 7 or 7 for window in record["windows"]) + 14
            for dep, record in self.available.items()
        }
        self.released = {package: sorted(releases.keys() - state.yanks.get(package, set()))
                         for package, releases in state.releases.items()}
        self.related = {package for package, _ in state.dependencies.by_release}
        self.related.update(req.package for requirements in state.dependencies.by_release.values()
                            for req in requirements)
        self.accepted = {
            dep: {aid: until for aid in state.exposures.by_deployment[dep]
                  if (until := state.accepted_until(dep, aid, day)) is not None}
            for dep in self.available
        }
        self.open_packages = {
            dep: sorted({package_key(state.advisories[aid])
                         for aid in state.exposures.by_deployment[dep].keys() - self.accepted[dep].keys()})
            for dep in self.available
        }

    def context(self, dep):
        if dep not in self.contexts:
            self.contexts[dep] = UpgradeSearch(self.state, dep, self.released, self.classes, self.trees)
        return self.contexts[dep]

    def releases(self, package):
        if package not in self.coverage:
            self.coverage[package] = release_coverage(self.state, package)
        return self.coverage[package]

    def costs(self, dep, package):
        key = (dep, package)
        if key not in self.fleet_costs:
            horizon = self.horizons[dep]
            group = (package, horizon)
            if group not in self.cost_models:
                self.cost_models[group] = TargetCosts(self.state, self.releases(package), horizon)
            exposures = self.state.exposures.by_deployment[dep]
            self.fleet_costs[key] = self.cost_models[group].costs(exposures, self.day, self.accepted[dep])
        return self.fleet_costs[key]

    def targets(self, dep, package, exact=False):
        coverage = self.releases(package)
        index = coverage.positions[self.context(dep).current[package]]
        if not coverage.legal or index >= coverage.legal[-1]:
            return []
        mask = coverage.masks[index]
        for aid in self.accepted[dep]:
            mask &= ~coverage.advisory_bits.get(aid, 0)
        if not mask:
            return []
        costs = self.costs(dep, package)
        model = self.cost_models[package, self.horizons[dep]]
        if package not in self.related:
            indices = model.choices(index, costs, package[0] == "plain", mask)
        else:
            indices = model.ranked_targets(index, costs, exact, mask)
        return [coverage.numbers[i] for i in indices]

    def gain(self, dep, moves):
        total = 0
        for package, target in moves.items():
            initial = self.context(dep).current[package]
            coverage = self.releases(package)
            costs = self.costs(dep, package)
            total += costs[coverage.positions[initial]] - costs[coverage.positions[target]]
        return total * self.available[dep]["criticality"] * self.confidence[dep] // 1000

    def generate(self):
        pending = defaultdict(list)
        gains = defaultdict(int)
        for dep, packages in self.open_packages.items():
            for package in packages:
                for target in self.targets(dep, package):
                    single = {package: target}
                    if package not in self.related or self.context(dep).allows(single):
                        self.offer(dep, single)
                        continue
                    component = self.context(dep).component(package)
                    key = (component, package, target)
                    pending[key].append(dep)
                    if self.slots <= 100:
                        gains[key] += max(0, self.gain(dep, single))

        if gains:
            ranked = sorted(pending, key=lambda key: (-gains[key], key))
        else:
            ranked = list(pending)
        self.searches_deferred = len(ranked) > self.speculative_limit
        for key in ranked[:self.speculative_limit]:
            _, package, target = key
            members = pending[key]
            search = self.context(members[0])
            bundle = search.find(package, (target,), {}, set(), self.slots, max_steps=24)
            if bundle:
                for dep in members:
                    self.offer(dep, bundle)


    def offer(self, dep, moves):
        group = tuple(sorted(slot_key(dep, package, version) for package, version in moves.items()))
        self.groups[group][dep] = (self.gain(dep, moves), moves)

    def fits(self, dep, additions):
        chosen = self.chosen[dep]
        for package, version in additions.items():
            if package in chosen and version != chosen[package]:
                return False
        return (not any(package in self.related for package in additions)
                or self.context(dep).allows_extension(chosen, additions))

    def add(self, dep, moves):
        self.chosen[dep].update(moves)
        for package, version in moves.items():
            self.paid.add(slot_key(dep, package, version))
            if package[0] != "plain":
                self.shared_paid[package].add(version)


    def members(self, group):
        members = []
        for dep, (score, moves) in self.groups[group].items():
            chosen = self.chosen[dep]
            additions = {package: version for package, version in moves.items() if package not in chosen}
            if not additions or not self.fits(dep, moves):
                continue
            if len(additions) != len(moves):
                score = self.gain(dep, additions)
            members.append((score, dep, additions))
        return members

    @staticmethod
    def priority(members, cost):
        positive = sum(score for score, *_ in members if score > 0)
        best = positive or max(score for score, *_ in members)
        return -best // max(1, 2 * cost) if best >= 0 else -best

    def allocate(self):
        queue = []
        versions = defaultdict(int)
        sharing = defaultdict(list)
        for group, offered in self.groups.items():
            initial = [(score, dep) for dep, (score, _) in offered.items()]
            queue.append((self.priority(initial, len(group)), group, 0))
            for slot in group:
                if not slot[2]:
                    sharing[slot].append(group)
        heapify(queue)
        while queue:
            rank, group, revision = heappop(queue)
            if revision != versions[group]:
                continue
            cost = sum(slot not in self.paid for slot in group)
            if cost > self.slots - len(self.paid):
                continue
            members = self.members(group)
            if not members:
                continue
            updated = self.priority(members, cost)
            if rank != updated:
                heappush(queue, (updated, group, revision))
                continue
            selected = [member for member in members if member[0] > 0]
            if not selected:
                if not cost:
                    continue
                selected = [min(members, key=lambda member: (-member[0], member[1]))]
            newly_paid = {slot for slot in group if slot not in self.paid}
            for _, dep, moves in selected:
                self.add(dep, moves)
            affected = {related for slot in newly_paid for related in sharing[slot]}
            for related in sorted(affected - {group}):
                versions[related] += 1
                heappush(queue, (float("-inf"), related, versions[related]))

    def find_completion(self, dep, package, targets, room):
        search = self.context(dep)
        component = search.component(package)
        selected = self.chosen[dep]
        fixed = {member: selected[member] for member, _ in component if member in selected}
        paid = frozenset((member, version, "") for member, _ in component
                         for version in self.shared_paid.get(member, ()))
        key = (component, package, tuple(fixed.items()), paid, room)
        if key not in self.completions:
            self.completions[key] = search.find(package, targets, fixed, paid, room)
        return self.completions[key]


    def complete(self):
        """Prove no more closing set fits whenever any slots remain."""
        exact = 0
        fallback = False
        while len(self.paid) < self.slots:
            prior = len(self.paid)
            for dep, packages in self.open_packages.items():
                for package in packages:
                    room = self.slots - len(self.paid)
                    if not room:
                        return
                    fixed = self.chosen[dep]
                    if package in fixed:
                        continue
                    targets = self.targets(dep, package, exact=True)
                    if not targets:
                        continue
                    if package not in self.related:
                        self.add(dep, {package: targets[0]})
                        continue
                    if exact >= self.completion_limit and self.searches_deferred and not fallback:
                        fallback = True
                        before = len(self.paid)
                        self.fill_safe()
                        logging.info("Deferred dependency searches: used %d safe slots", len(self.paid) - before)
                        room = self.slots - len(self.paid)
                        if not room:
                            return
                        if package in self.chosen[dep]:
                            continue
                    exact += 1
                    moves = self.find_completion(dep, package, targets, room)
                    if moves:
                        self.add(dep, moves)
            if len(self.paid) == prior:
                return

    def fill_safe(self):
        """Spend remaining slots on compatible upgrades that open no exposure."""
        # Plain upgrades can always consume one slot. On shared ecosystems,
        # prefer targets that need a new slot so this pass can reach the budget.
        for dep in self.available:
            search = self.context(dep)
            for package, current in sorted(search.current.items()):
                if len(self.paid) >= self.slots:
                    return
                if package in self.chosen[dep]:
                    continue
                coverage = self.releases(package)
                current_mask = coverage.masks[coverage.positions[current]]
                for target in reversed(search.options[package]):
                    if slot_key(dep, package, target) in self.paid:
                        continue
                    if coverage.masks[coverage.positions[target]] & ~current_mask:
                        continue
                    upgrade = {package: target}
                    if self.fits(dep, upgrade):
                        self.add(dep, upgrade)
                        self.safe_slots.add(slot_key(dep, package, target))
                        break


    def add_safe_upgrades(self):
        """Use paid shared slots to move compatible installations without opening exposures."""
        shared = sorted((slot for slot in self.paid - self.safe_slots if not slot[2]), reverse=True)
        for package, target, _ in shared:
            coverage = self.releases(package)
            mask = coverage.masks[coverage.positions[target]]
            for dep in self.available:
                if package in self.chosen[dep] or package not in self.state.packages[dep]:
                    continue
                current = self.context(dep).current[package]
                if current < target and not (mask & ~coverage.masks[coverage.positions[current]]):
                    upgrade = {package: target}
                    if self.fits(dep, upgrade):
                        self.add(dep, upgrade)

    def upgrades(self):
        result = []
        for dep, moves in sorted(self.chosen.items()):
            for (ecosystem, package), version in sorted(moves.items()):
                result.append({"deployment_id": dep, "ecosystem": ecosystem, "package": package,
                               "version": self.state.releases[(ecosystem, package)][version]})
        return result


def make_upgrades(state, day, slots):
    if not slots:
        return []
    plan = Planning(state, day, slots)
    plan.generate()
    plan.allocate()
    plan.complete()
    plan.add_safe_upgrades()
    return plan.upgrades()
