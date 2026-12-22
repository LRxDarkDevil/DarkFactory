"""Rules 3 and 4 of stage 3 for one deployment on one day: which upgrades fit together, and
the smallest set of them that moves a package to a wanted version.

Versions are sort keys (`versions.key`). A requirement is (package, (low, high)).
"""
from __future__ import annotations

import itertools

from rules import inside


class Fit:
    """`running` {package: at} with the plan's upgrades `moved` {package: at} so far. `needs`
    (package, at) lists the requirements of a release; `newer` (package) lists the versions,
    oldest first, that the package may be upgraded to from the one it runs."""

    def __init__(self, running: dict, needs, newer):
        self.running, self.needs, self.newer = running, needs, newer
        self.moved: dict = {}
        self.users: dict = {}               # package -> packages that some version makes need it
        for package, at in running.items():
            for one in (at, *newer(package)):
                for dep, _ in needs(package, one):
                    self.users.setdefault(dep, {})[package] = True
        self.refused: dict = {}             # (package, at) -> whether it fits as the plan stands
        self.hopeless: set = set()          # goals no set reaches, whatever the slots

    def add(self, more: dict) -> None:
        """Put upgrades into the plan."""
        self.moved.update(more)
        self.refused.clear()
        self.hopeless.clear()

    def broken(self, moved: dict):
        """A requirement of or on a moved package that does not hold once all of `moved` are
        carried out, as (holder, required package, range), or None."""
        def at(package):
            return moved.get(package) or self.running.get(package)

        for package, there in moved.items():
            for dep, wanted in self.needs(package, there):
                found = at(dep)
                if found is None or not inside(found, (wanted,)):
                    return package, dep, wanted
            for user in self.users.get(package, ()):
                if user not in moved:
                    for dep, wanted in self.needs(user, self.running[user]):
                        if dep == package and not inside(there, (wanted,)):
                            return user, dep, wanted
        return None

    def fits(self, package, at) -> bool:
        """Whether one more upgrade fits with the plan so far."""
        if (package, at) not in self.refused:
            self.refused[package, at] = self.broken({**self.moved, package: at}) is not None
        return not self.refused[package, at]

    def smallest(self, package, targets, affordable) -> dict | None:
        """The fewest upgrades that fit with the plan and move `package` to one of `targets`,
        among sets for which `affordable(set)` holds, or None. Exact: a broken requirement is
        only mended by moving the package it names into the range, or its holder."""
        goal = package, tuple(targets)
        if package in self.moved or goal in self.hopeless:
            return None
        level, seen, priced_out = [{package: at} for at in targets], set(), False
        while level:
            following = []
            for chosen in level:
                name = frozenset(chosen.items())
                if name in seen:
                    continue
                seen.add(name)
                if not affordable(chosen):
                    priced_out = True
                    continue
                problem = self.broken({**self.moved, **chosen})
                if problem is None:
                    return chosen
                holder, dep, wanted = problem
                if dep in self.running and dep not in chosen and dep not in self.moved:
                    following += [{**chosen, dep: at} for at in self.newer(dep)
                                  if inside(at, (wanted,))]
                if holder not in chosen and holder not in self.moved:
                    following += [{**chosen, holder: at} for at in self.newer(holder)]
            level = following
        if not priced_out:
            self.hopeless.add(goal)
        return None

    def every(self, limit: int = 200_000):
        """Every set of further upgrades that fits, by trying all of them: for small cases."""
        free = [p for p in self.running if p not in self.moved]
        choices = [(None, *self.newer(p)) for p in free]
        size = 1
        for one in choices:
            size *= len(one)
        assert size <= limit, size
        for picked in itertools.product(*choices):
            chosen = {p: at for p, at in zip(free, picked) if at is not None}
            if chosen and self.broken({**self.moved, **chosen}) is None:
                yield chosen
