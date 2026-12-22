"""Arc pruning and exact branching for cyclic upgrade components."""

from collections import deque

from dependencies import slot_key
from tree_search import Compatibility


def indices(mask):
    while mask:
        bit = mask & -mask
        yield bit.bit_length() - 1
        mask ^= bit


class GraphUpgrades(Compatibility):
    def find(self, deployment, root, targets, fixed, paid, budget, max_steps=None):
        positions = self.positions
        domains, free = {}, {}
        for package, versions in self.versions.items():
            if package in fixed:
                bit = 1 << positions[package][fixed[package]]
                domains[package] = free[package] = bit
                continue
            domains[package] = sum(1 << i for i, missing in enumerate(self.missing[package])
                                   if not missing)
            free[package] = 1
            if package[0] != "plain":
                free[package] |= sum(1 << i for i, version in enumerate(versions) if i
                                     and slot_key(deployment, package, version) in paid)
        root_order = [positions[root][version] for version in targets]
        domains[root] &= sum(1 << i for i in root_order)
        if not domains[root]:
            return None
        arcs = [(source, target) for source, neighbors in self.edges.items() for target in neighbors]
        dead = set()
        steps = 0

        def solve(values, pending):
            nonlocal steps
            steps += 1
            if max_steps is not None and steps > max_steps:
                return None
            queue = deque(pending)
            while queue:
                source, target = queue.popleft()
                before = values[source]
                target_values = values[target]
                matrix = self.matrix(source, target)
                after = sum(1 << i for i in indices(before) if matrix[i] & target_values)
                if not after:
                    return None
                if after != before:
                    values[source] = after
                    queue.extend((other, source) for other in self.edges[source] if other != target)
            required = sum(not (domain & free[package]) for package, domain in values.items())
            if required > budget:
                return None
            if required == budget:
                narrowed = [package for package, domain in values.items()
                            if domain & free[package] and domain & ~free[package]]
                if narrowed:
                    for package in narrowed:
                        values[package] &= free[package]
                    return solve(values, ((other, package) for package in narrowed
                                          for other in self.edges[package]))

            key = tuple(values.values())
            if key in dead:
                return None
            if values[root].bit_count() > 1:
                branch = root
                order = (i for i in root_order if values[root] & (1 << i))
            else:
                branch = min((p for p, domain in values.items() if domain.bit_count() > 1),
                             key=lambda p: (values[p].bit_count(), -len(self.edges[p]), p),
                             default=None)
                if branch is None:
                    return values
                order = sorted(indices(values[branch]), key=lambda i: (
                    not (free[branch] & (1 << i)), i != 0, -i,
                ))
            for index in order:
                if max_steps is not None and steps >= max_steps:
                    return None
                child = values.copy()
                child[branch] = 1 << index
                result = solve(child, ((other, branch) for other in self.edges[branch]))
                if result is not None:
                    return result
            dead.add(key)
            return None

        result = solve(domains, arcs)
        if result is None:
            return None
        return {package: self.versions[package][mask.bit_length() - 1]
                for package, mask in result.items() if mask != 1 and package not in fixed}
