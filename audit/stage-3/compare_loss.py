"""Play the same quarters against the stage 3 starting policy and against a service, and score it.

    python compare_loss.py --url http://localhost:8080 --seeds 1-10 [--days 90] [--profile shared]
    python compare_loss.py --seeds 1-3                  # the starting policy alone
    python compare_loss.py --planner pkg.module:Class   # an in-process service object

The score is the graded one: the share of the starting policy's loss that is removed, 0 to
100. In-process quarters run side by side (`--jobs`). A quarter on which a rule is broken or an answer is late scores 0. The starting policy's
losses are cached beside this file, in `.baseline.json`, by seed and size.
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import pathlib
import sys
import time
from concurrent.futures import ProcessPoolExecutor

HERE = pathlib.Path(__file__).resolve().parent
TESTS = pathlib.Path(os.environ.get("EXPOSURE_TESTS") or next(
    (p for p in ("C:/darkfactory/starfield-buildathon-2026/challenges/exposure/test",
                 "/mnt/c/darkfactory/starfield-buildathon-2026/challenges/exposure/test")
     if pathlib.Path(p).is_dir()), "."))
sys.path[:0] = [str(HERE), str(TESTS)]

import world_3 as sim  # noqa: E402
from model import Model  # noqa: E402

CACHE = HERE / ".baseline.json"


def seeds(text: str) -> list[int]:
    """`1-3,9` as [1, 2, 3, 9]."""
    found = []
    for part in text.split(","):
        low, _, high = part.partition("-")
        found += range(int(low), int(high or low) + 1)
    return found


class World(sim.World):
    """The simulator, remembering which advisories cover a version until the package gets
    another one: the same answers several times sooner."""

    def __init__(self, *args):
        self.cover: dict[tuple, tuple] = {}
        super().__init__(*args)

    def holding(self, deployment_id: str, packages: dict | None) -> dict:
        found = {}
        for key, running in (packages or {}).items():
            known = self.by_package.get(key, ())
            size, ids = self.cover.get((key, running), (-1, ()))
            if size != len(known):
                ids = [a for a in known
                       if self.covered(key, running, self.advisories[a]["ranges"])]
                self.cover[key, running] = len(known), ids
            for advisory_id in ids:
                found[advisory_id] = (key, running)
        return found


def play(quarter: dict, service) -> int:
    """The loss of `quarter` with `service`, with everything it reports audited."""
    world = World(quarter, service, 3)
    world.play()
    sim.audit(world)
    return world.result.loss


def load(planner: str):
    """A new in-process service object from `module:Class`."""
    module, _, name = planner.partition(":")
    sys.path.insert(0, os.getcwd())
    return getattr(importlib.import_module(module), name)()


def game(seed: int, size: dict, url: str | None, planner: str | None) -> tuple:
    """One quarter: (loss or None, slowest answer, seconds taken, what broke)."""
    service = sim.Http(url) if url else load(planner)
    began, loss, broke = time.monotonic(), None, ""
    try:
        loss = play(sim.make_quarter(seed, **size), service)
    except Exception as error:  # pylint: disable=broad-exception-caught
        broke = f"  BROKE {type(error).__name__}: {error}"[:400]
    service.close()
    return loss, service.slowest, time.monotonic() - began, broke


def baselines(pool, wanted: list[int], size: dict) -> dict[int, int]:
    """The starting policy's losses, played side by side unless they are in the cache."""
    cache = json.loads(CACHE.read_text()) if CACHE.is_file() else {}
    names = {seed: f"{seed}:{json.dumps(size, sort_keys=True)}" for seed in wanted}
    new = {seed: pool.submit(game, seed, size, None, "model:Model")
           for seed in wanted if names[seed] not in cache}
    for seed, played in new.items():
        loss, _, _, broke = played.result()
        if loss is None:
            raise SystemExit(f"the starting policy failed on seed {seed}:{broke}")
        cache[names[seed]] = loss
    if new:
        CACHE.write_text(json.dumps(cache, indent=1))
    return {seed: cache[names[seed]] for seed in wanted}


def main() -> None:
    ask = argparse.ArgumentParser(description=__doc__.split("\n", maxsplit=1)[0])
    ask.add_argument("--url")
    ask.add_argument("--planner", help="module:Class of an in-process service object")
    ask.add_argument("--seeds", default="1-10")
    ask.add_argument("--days", type=int, default=90)
    ask.add_argument("--profile", default="standard", choices=sim.PROFILES)
    ask.add_argument("--largest", action="store_true", help="the largest quarter of spec §2")
    ask.add_argument("--jobs", type=int, default=6, help="in-process quarters at a time")
    args = ask.parse_args()
    size = sim.largest(args.profile) if args.largest else {"days": args.days}
    size, wanted = {**size, "profile": args.profile}, seeds(args.seeds)
    scores = []
    with ProcessPoolExecutor(args.jobs) as pool:
        start = baselines(pool, wanted, size)
        if not args.url and not args.planner:
            for seed in wanted:
                print(f"seed {seed}: starting policy {start[seed]}")
            return
        # a service at a URL holds one state and its latency counts: one quarter at a time
        run = map if args.url else pool.map
        count = len(wanted)
        games = run(game, wanted, [size] * count, [args.url] * count, [args.planner] * count)
        for seed, (loss, slowest, took, broke) in zip(wanted, games):
            scores.append(0.0 if loss is None else
                          round(100 * min(1.0, max(0.0, 1 - loss / start[seed])), 1))
            print(f"seed {seed}: starting policy {start[seed]}  service {loss}  "
                  f"score {scores[-1]}  slowest {slowest:.3f} s  took {took:.0f} s{broke}",
                  flush=True)
    print(f"mean score {sum(scores) / len(scores):.1f}  lowest {min(scores)}  "
          f"quarters {len(scores)}")


if __name__ == "__main__":
    main()
