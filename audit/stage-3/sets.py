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

    # ---- whether a set exists, at full size ------------------------------------------------

    def agrees(self, holder, v, dep, w) -> bool:
        """Whether `holder` at `v` and `dep` at `w` may stand together after the plan."""
        still = all(at == self.running[p] and p not in self.moved
                    for p, at in ((holder, v), (dep, w)))
        return still or all(inside(w, (wanted,)) for d, wanted in self.needs(holder, v)
                            if d == dep)

    def narrowed(self, choices: dict, changed) -> dict | None:
        """`choices` {package: versions} without those that no choice of a neighbour agrees
        with, until nothing changes; None when a package has none left."""
        choices, todo = dict(choices), set(changed)
        while todo:
            near = todo.pop()
            for holder, dep in [(near, d) for d in self.links[near]] + \
                    [(u, near) for u in self.users.get(near, ())]:
                other = dep if holder == near else holder
                if other == near or other not in choices:
                    continue
                left = [x for x in choices[other] if any(
                    self.agrees(near, y, other, x) if holder == near else
                    self.agrees(other, x, near, y) for y in choices[near])]
                if not left:
                    return None
                if len(left) < len(choices[other]):
                    choices[other] = left
                    todo.add(other)
        return choices

    def exists(self, package, targets, taken: set, slot, room: int) -> bool:
        """Whether some set that fits moves `package` to one of `targets` and takes at most
        `room` slots beyond `taken`; `slot(package, at)` names an upgrade's slot. Exact, and
        quick on long chains: choices are narrowed before and after every guess."""
        if package in self.moved:
            return False
        if not hasattr(self, "links"):
            self.links = {p: {d for at in (now, *self.newer(p)) for d, _ in self.needs(p, at)
                              if d in self.running} for p, now in self.running.items()}
        now, settled = {**self.running, **self.moved}, frozenset(self.moved.items())
        if settled != getattr(self, "settled", None):
            self.settled, self.base = settled, self.narrowed({
                p: [at for at in ([now[p]] if p in self.moved else [now[p], *self.newer(p)])
                    if at == self.running[p] or all(d in self.running
                                                    for d, _ in self.needs(p, at))]
                for p in self.running}, self.running)
        assert self.base is not None, "the plan's own upgrades do not fit together"
        choices = {**self.base, package: [at for at in targets if at in self.base[package]]}
        if not choices[package]:
            return False

        def search(choices) -> bool:
            if choices is None:
                return False
            forced = [p for p, left in choices.items() if now[p] not in left]
            if sum(all(slot(p, at) not in taken for at in choices[p]) for p in forced) > room:
                return False
            open_ones = [p for p in forced if len(choices[p]) > 1]
            if not open_ones:           # the rest may stay as it is: each has its present version
                chosen = {p: choices[p][0] for p in forced}
                problem = self.broken({**self.moved, **chosen})
                if problem is None:
                    return True
                # a package that may stay does not agree with all of them at once: move it
                p = next(p for p in problem[:2] if p not in chosen and p not in self.moved)
                rest = [at for at in choices[p] if at != now[p]]
                return bool(rest) and search(self.narrowed({**choices, p: rest}, (p,)))
            p = min(open_ones, key=lambda p: len(choices[p]))
            return any(search(self.narrowed({**choices, p: [at]}, (p,)))
                       for at in sorted(choices[p], key=lambda at: slot(p, at) not in taken))
        return search(self.narrowed(choices, (package,)))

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
