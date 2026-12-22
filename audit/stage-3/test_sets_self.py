"""The auditor's own search for sets of upgrades, checked by trying every combination, and
against the simulator's search. No service is needed; run with `--url none`."""
import random

import pytest

import compare_loss
from sets import Fit

sim = compare_loss.sim


def world(rng):
    """One deployment with few packages and versions, and requirements in chains and cycles."""
    names = [("wren", f"p{i}") for i in range(rng.randint(2, 5))]
    made = {}
    for name in names:
        made[name] = {}
        for major in range(1, rng.randint(2, 4) + 1):
            deps = rng.sample([n for n in names if n != name],
                              rng.randint(0, min(2, len(names) - 1)))
            wanted = []
            for dep in deps:
                low, high = sorted(rng.sample(range(1, 6), 2))
                wanted.append((dep, (rng.choice((None, (low,))), rng.choice((None, (high,))))))
            made[name][(major,)] = wanted
    running = {n: rng.choice([v for v in made[n]]) for n in names if rng.random() < 0.9}
    gone = {(n, v) for n in names for v in made[n] if rng.random() < 0.1}
    return made, running, gone


def fit_of(made, running, gone):
    return Fit(running, lambda p, at: made[p].get(at, []),
               lambda p: sorted(v for v in made[p] if v > running[p] and (p, v) not in gone))


@pytest.mark.parametrize("seed", range(6))
def test_smallest_set(seed):
    rng, reached, larger = random.Random(seed), 0, 0
    for _ in range(700):
        made, running, gone = world(rng)
        fit = fit_of(made, running, gone)
        for _ in range(2):                          # with an empty plan, then with one begun
            every = list(fit.every())
            for package in running:
                if package in fit.moved or not fit.newer(package):
                    continue
                targets = rng.sample(fit.newer(package), rng.randint(1, len(fit.newer(package))))
                most = rng.randint(1, 5)
                sizes = [len(c) for c in every if c.get(package) in targets and len(c) <= most]
                found = fit.smallest(package, targets, lambda c, most=most: len(c) <= most)
                assert (found is None) == (not sizes)
                taken = {(p, at) for p in running for at in fit.newer(p) if rng.random() < 0.2}
                costs = [sum((p, at) not in taken for p, at in c.items()) for c in every
                         if c.get(package) in targets]
                assert fit.exists(package, targets, taken, lambda p, at: (p, at), most) == \
                    (min(costs, default=99) <= most)
                if found:
                    assert len(found) == min(sizes) and found in every
                    reached, larger = reached + 1, larger + (len(found) > 1)
            if not every:
                break
            fit.add(rng.choice(every))
    assert reached > 200 and larger > 50, (reached, larger)


def text(at):
    return None if at is None else f"{at[0]}.0.0"


@pytest.mark.parametrize("seed", range(3))
def test_agrees_with_the_simulator(seed):
    """`World.closing` and `Fit.smallest` say the same about whether a set exists."""
    rng, some = random.Random(100 + seed), 0
    for _ in range(500):
        made, running, gone = world(rng)
        if not running:
            continue
        one = object.__new__(sim.World)
        one.day, one.known, one.frozen = 0, {}, {}
        one.reported = {"d": {"/".join(p): text(v) for p, v in running.items()}}
        one.releases = {"/".join(p): {text(v) for v in made[p]} for p in made}
        one.yanked = {}
        for p, v in gone:
            one.yanked.setdefault("/".join(p), []).append(text(v))
        one.wants = {"/".join(p): [(text(v), [
            ("/".join(d), {"introduced": text(low), "fixed": text(high)})
            for d, (low, high) in wanted]) for v, wanted in made[p].items()] for p in made}
        fit = fit_of(made, running, gone)
        for package in running:
            for slots in (1, 2, 5):
                targets = fit.newer(package)
                theirs = one.closing([], slots, set(), "d", [text(v) for v in targets],
                                     "/".join(package))
                ours = fit.smallest(package, targets, lambda c, slots=slots: len(c) <= slots)
                assert (theirs is None) == (ours is None), (made, running, package, slots)
                some += ours is not None
    assert some > 200
