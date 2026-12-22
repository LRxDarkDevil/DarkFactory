"""Exact search for a dependency-compatible upgrade set on one deployment."""

from bisect import bisect_left, bisect_right
from collections import defaultdict

from dependencies import slot_key
from graph_search import GraphUpgrades
from package_versions import version_key
from tree_search import TreeUpgrades


class PropagationNeeded(Exception):
    pass


class UpgradeSearch:
    def __init__(self, state, deployment, released, classes=None, trees=None):
        self.deployment = deployment
        self.catalog = state.dependencies
        self.classes = {} if classes is None else classes
        self.trees = {} if trees is None else trees
        self.components = {}
        self.current = {package: version_key(package[0], version)
                        for package, version in state.packages[deployment].items()}
        self.options = {}
        self.incoming = defaultdict(list)
        for package, version in self.current.items():
            versions = released[package]
            self.options[package] = versions[bisect_right(versions, version):]
            for requirement in self.catalog.for_version(package, version):
                self.incoming[requirement.package].append((package, requirement))

    def component(self, package):
        if package not in self.components:
            frontier = [package]
            reached = {package}
            while frontier:
                source = frontier.pop()
                for target in self.catalog.neighbors.get(source, ()):
                    if target in self.current and target not in reached:
                        reached.add(target)
                        frontier.append(target)
            signature = tuple((member, self.current[member]) for member in sorted(reached))
            for member in reached:
                self.components[member] = signature
        return self.components[package]

    def equivalence(self, package, version, paid):
        key = (package, version)
        if key not in self.classes:
            self.classes[key] = self.catalog.compatibility(package, version)
        # Equal classes satisfy the same inbound ranges and impose the same outbound ranges.
        return self.classes[key], slot_key(self.deployment, package, version) in paid


    def inspect(self, moved):
        """Identify unchanged packages that a partial assignment forces to move."""
        forced = set()
        constraints = defaultdict(list)
        for package, version in moved.items():
            for requirement in self.catalog.for_version(package, version):
                target = requirement.package
                if target in moved:
                    if not requirement.holds(moved[target]):
                        return None
                else:
                    current = self.current.get(target)
                    if current is None:
                        return None
                    constraints[target].append(requirement)
                    if not requirement.holds(current):
                        forced.add(target)
            for source, requirement in self.incoming.get(package, ()):
                if source not in moved and not requirement.holds(version):
                    forced.add(source)
        return forced, constraints

    def allows(self, moved):
        for package, version in moved.items():
            for requirement in self.catalog.for_version(package, version):
                other = moved.get(requirement.package, self.current.get(requirement.package))
                if not requirement.holds(other):
                    return False
            for source, requirement in self.incoming.get(package, ()):
                if source not in moved and not requirement.holds(version):
                    return False
        return True

    def allows_extension(self, fixed, additions):
        """Check only requirements newly affected by adding to an already valid plan."""
        changed = additions.keys() - fixed.keys()
        if not changed:
            return True
        final = fixed | additions
        for package in changed:
            version = final[package]
            for requirement in self.catalog.for_version(package, version):
                other = final.get(requirement.package, self.current.get(requirement.package))
                if not requirement.holds(other):
                    return False
            for source, requirement in self.incoming.get(package, ()):
                if source not in final and not requirement.holds(version):
                    return False
            for source in self.catalog.neighbors.get(package, ()):
                if source in fixed:
                    for requirement in self.catalog.for_version(source, fixed[source]):
                        if requirement.package == package and not requirement.holds(version):
                            return False
        return True


    @staticmethod
    def bounds(versions, requirements):
        first, end = 0, len(versions)
        for requirement in requirements:
            if requirement.introduced is not None:
                first = max(first, bisect_left(versions, requirement.introduced))
            if requirement.fixed is not None:
                end = min(end, bisect_left(versions, requirement.fixed))
        return first, end

    def viable(self, package, version, moved):
        """Reject ranges whose target cannot hold even after another upgrade."""
        for requirement in self.catalog.for_version(package, version):
            target = requirement.package
            if target in moved:
                if not requirement.holds(moved[target]):
                    return False
            elif not requirement.holds(self.current.get(target)):
                options = self.options.get(target, ())
                first, end = self.bounds(options, (requirement,))
                if first >= end:
                    return False
        return True

    def find(self, package, targets, fixed, paid, budget, max_steps=None):
        """Find a completion without changing any version already chosen in the plan."""
        if package in fixed:
            return None
        component = self.component(package)
        if component not in self.trees:
            installed = {member for member, _ in component}
            edges = sum(len(self.catalog.neighbors.get(member, set()) & installed) for member in installed)
            self.trees[component] = (TreeUpgrades(component, self.catalog, self.options)
                                     if edges == 2 * (len(component) - 1) else None)
        solver = self.trees[component]
        if isinstance(solver, TreeUpgrades):
            return solver.find(self.deployment, package, targets, fixed, paid, budget)

        # Fast forced assignments handle the common small repair without building matrices.
        # On wider searches, prune the full domains before branching.
        try:
            return self._quick_find(package, targets, fixed, paid, budget)
        except PropagationNeeded:
            if solver is None:
                solver = self.trees[component] = GraphUpgrades(component, self.catalog, self.options)
            return solver.find(self.deployment, package, targets, fixed, paid, budget, max_steps)

    def _quick_find(self, package, targets, fixed, paid, budget):
        dead = set()
        steps = [0]
        moved = dict(fixed)
        seen = set()
        for target in targets:
            equivalent = self.equivalence(package, target, paid)
            if equivalent in seen:
                continue
            seen.add(equivalent)
            extra = int(not equivalent[1])
            if extra > budget or not self.viable(package, target, moved):
                continue
            moved[package] = target
            solution = self._complete(moved, paid, budget - extra, dead, steps)
            del moved[package]
            if solution is not None:
                return {key: version for key, version in solution.items() if key not in fixed}
        return None

    def _complete(self, moved, paid, budget, dead, steps):
        steps[0] += 1
        if steps[0] > 24:
            raise PropagationNeeded
        outcome = self.inspect(moved)
        if outcome is None:
            return None
        forced, constraints = outcome
        if not forced:
            return moved.copy()

        fingerprint = tuple(sorted(moved.items()))
        if fingerprint in dead:
            return None
        choices = None
        minimum = 0
        for package in sorted(forced):
            versions = self.options[package]
            first, end = self.bounds(versions, constraints[package])
            available = []
            seen = set()
            for version in reversed(versions[first:end]):
                equivalent = self.equivalence(package, version, paid)
                if equivalent in seen:
                    continue
                seen.add(equivalent)
                cost = int(not equivalent[1])
                if cost <= budget and self.viable(package, version, moved):
                    available.append((cost, version))
            if not available:
                dead.add(fingerprint)
                return None
            minimum += min(cost for cost, _ in available)
            if choices is None or len(available) < len(choices[1]):
                choices = (package, available)
        if minimum <= budget:
            package, available = choices
            for cost, version in sorted(available, key=lambda option: option[0]):
                moved[package] = version
                solution = self._complete(moved, paid, budget - cost, dead, steps)
                del moved[package]
                if solution is not None:
                    return solution
        dead.add(fingerprint)
        return None
