"""Ledger item 79: reads of the past, plans and exposures under 1 s at the end of the largest
quarter of spec §2, alone and with 50 in flight.

100 packages in four ecosystems, 3,000 releases with up to 10 requirements each, 300
deployments of 30 packages, 600 advisories, 180 days; every deployment is scanned every third
day and changed now and then. The reference model hears the same requests, and every plan is
judged with an exact search (ruling 6).
"""
import json
import random
import time

import pytest

from kit import FEED, OPS, SCANNER
from model import Model
from test_load import flood, named, report, request
from versions import ECOSYSTEMS, key

DAYS, DEPLOYMENTS, LINES = 180, 300, 30
FORM = {"plain": "{}.{}.0", "wren": "{}.{}.0", "heron": "{}.{}", "crane": "{}.{}-1"}


def version(package: int, line: int) -> str:
    """Release `line` of a package: a new major version every five releases."""
    return FORM[ECOSYSTEMS[package % 4]].format(1 + line // 5, line % 5)


def requires(package: int, line: int, rng) -> list:
    """Older packages of the ecosystem (steps of four), at the same major version."""
    major = 1 + line // 5
    low, high = (FORM[ECOSYSTEMS[package % 4]].format(m, 0) for m in (major, major + 1))
    peers = list(range(package % 4, package, 4))
    return [{"package": named(peer)["package"], "range": {"introduced": low, "fixed": high}}
            for peer in rng.sample(peers, min(len(peers), rng.choice((0, 1, 3, 10))))]


def judge(model, plan) -> bool:
    """Rules 3 and 4 for `plan` at full size, on the fleet `model` holds. Returns whether the
    plan had slots left, so that completeness was judged."""
    day, fits, taken = plan["day"], {}, set()
    closers = list(model.closers(day, fits))
    for up in plan["upgrades"]:
        where, package = up["deployment_id"], (up["ecosystem"], up["package"])
        at = key(package[0], up["version"])
        assert model.open_to_plans(where, day), (day, up)
        fit = fits[where] = fits.get(where) or model.fit(where)
        assert at in fit.newer(package) and package not in fit.moved, (day, up)
        fit.moved[package] = at
        taken.add(model.slot(where, package, at))
    assert len(taken) <= plan["slots"], (day, len(taken))
    for where, fit in fits.items():
        assert fit.broken(fit.moved) is None, (day, where, fit.broken(fit.moved))
    if len(taken) == plan["slots"]:
        return False
    known = {}
    for _, where, advisory, package, targets in closers:
        fit = fits[where]
        case = (package, tuple(targets), frozenset(fit.running.items()),
                frozenset(fit.moved.items()), where if package[0] == "plain" else "")
        if case not in known:
            known[case] = fit.exists(package, targets, taken,
                                     lambda p, at, where=where: model.slot(where, p, at),
                                     plan["slots"] - len(taken))
        assert not known[case], (day, plan["slots"], len(taken), "a set would close", where,
                                 advisory)
    return True


def fill(s, rng):
    """The whole quarter. Returns the times it took, the model of the fleet it leaves, and how
    many plans had slots left."""
    took, count, model, judged = [], iter(range(10 ** 9)), Model(), 0

    def send(day, *requests):
        nonlocal took, judged
        plans = []
        # the plan comes last, on its own, so that the model knows what it was made from
        for some in (requests[:-1], requests[-1:]) if day else (requests,):
            took += flood(s, [request("POST", path, token, {**body, "day": day},
                                      f"h{next(count)}") for path, token, body in some],
                          plans=plans)
            for path, token, body in some:
                if path != "/plans":
                    got = model.answer("POST", path, token, {**body, "day": day},
                                       f"m{next(count)}")
                    assert got[0] in (200, 201), got
        for plan in plans:
            judged += judge(model, plan)
    whole = {"teams": [{"team_id": f"t{i}", "token": f"tok-{i}"} for i in range(20)],
             "deployments": [{"deployment_id": f"d{i:03}", "team_id": f"t{i % 20}",
                              "criticality": 1 + i % 5, "windows": [i % 7, (i + 3) % 7]}
                             for i in range(DEPLOYMENTS)],
             "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}
    s.reset(whole)
    model.reset(whole)

    def released(p, line):
        return "/releases", FEED, {**named(p), "version": version(p, line),
                                   "requires": requires(p, line, rng)}
    send(0, *(released(p, line) for line in range(10) for p in range(100)))
    # each deployment runs packages 0-19 and ten more, all at one line
    runs = {d: [*range(20), *rng.sample(range(20, 100), 10)] for d in range(DEPLOYMENTS)}
    late = [(p, line) for line in range(10, LINES) for p in range(100)]
    advisories = list(range(600))
    for day in range(DAYS):
        now = [released(*late.pop(0)) for _ in range(min(len(late), 12))]
        for i in [advisories.pop() for _ in range(min(len(advisories), 4))]:
            p, line = rng.randrange(40), 10 + rng.randrange(20)
            now.append(("/advisories", FEED, {
                "advisory_id": f"ADV-{i:04}", **named(p),
                "ranges": [{"introduced": None, "fixed": version(p, line)}],
                "severity": rng.randint(5, 100), "likelihood": rng.randint(0, 900)}))
        for d in range(day % 3, DEPLOYMENTS, 3):
            line = min(9, day // 30) if d % 2 else rng.randrange(10)
            now.append((f"/deployments/d{d:03}/scans", SCANNER, {"packages": [
                {**named(p), "version": version(p, line)} for p in runs[d]]}))
        now += [(f"/deployments/d{rng.randrange(DEPLOYMENTS):03}/changes", OPS,
                 {"criticality": rng.randint(1, 5)}) for _ in range(2)]
        now.append(("/plans", OPS, {"slots": 36}))
        send(day, *now)
    assert not late and not advisories
    print(f"{judged} of {DAYS} plans had slots left")
    return took, model, judged


def past(i, rng):
    """One read of an earlier day, in the shapes a client may ask for."""
    day, d = rng.randrange(DAYS), rng.randrange(DEPLOYMENTS)
    return [request("GET", "/summary", OPS, as_of=day),
            request("GET", "/exposures", OPS, as_of=day, limit=500),
            request("GET", "/exposures", OPS, as_of=day, limit=500, after=f"d{d:03}/A"),
            request("GET", "/exposures", f"tok-{i % 20}", as_of=day, limit=100, ecosystem="wren"),
            request("GET", "/exposures", OPS, as_of=day, deployment_id=f"d{d:03}"),
            request("GET", f"/deployments/d{d:03}", OPS, as_of=day)][i % 6]


def roomy(s, model) -> list:
    """Plans with far more slots than upgrades, a week long: with all but 60 deployments frozen
    fewer than 1,000 upgrades are possible, so rule 4 binds every plan. Returns what was late."""
    first, plans = DAYS + 7, []
    freezes = [{"deployment_id": f"d{i:03}", "from": first, "until": first + 6, "day": first}
               for i in range(60, DEPLOYMENTS)]
    took = flood(s, [request("POST", "/freezes", OPS, body, f"freeze{i}")
                     for i, body in enumerate(freezes)])
    for i, body in enumerate(freezes):
        assert model.answer("POST", "/freezes", OPS, body, f"freeze{i}")[0] == 201
    took += flood(s, [request("POST", "/plans", OPS, {"day": first + i, "slots": 1000}, f"room{i}")
                      for i in range(7)], 1, plans)
    assert len(plans) == 7 and all([judge(model, plan) for plan in plans])
    print("upgrades with room to spare:", [len(plan["upgrades"]) for plan in plans])
    return report("roomy", took)


def test_whole_history(connection):
    s, rng = connection, random.Random(5)
    began = time.perf_counter()
    took, model, judged = fill(s, rng)
    late, plans = report("filling", took), []
    print(f"filled in {time.perf_counter() - began:.0f} s, "
          f"{s.summary()['open_exposures']} open exposures")
    late += report("alone", flood(s, [past(i, rng) for i in range(120)], 1))
    late += report("alone", flood(s, [
        request("POST", "/plans", OPS, {"day": DAYS + i, "slots": slots}, f"late{i}")
        for i, slots in enumerate((36, 0, 1000, 5, 1000, 36, 1000))], 1, plans))
    judged += sum([judge(model, plan) for plan in plans])
    print(f"{judged} plans of the whole fleet had slots left")
    late += roomy(s, model)
    late += report("50 past", flood(s, [past(i, rng) for i in range(1200)]))
    late += report("50 sums", flood(s, [request("GET", "/summary", OPS, as_of=i % DAYS)
                                        for i in range(400)]))
    mixed = [past(i, rng) if i % 3 else request(
        "POST", f"/deployments/d{i % DEPLOYMENTS:03}/changes", OPS,
        {"day": 200, "criticality": 1 + i % 5}, f"x{i}") if i % 2 else
        request("GET", "/exposures", OPS, limit=500) for i in range(900)]
    mixed.insert(450, request("POST", "/plans", OPS, {"day": 200, "slots": 1000}, "x-plan"))
    late += report("50 mixed", flood(s, mixed))

    def memory():
        return [s.get(path, as_of=day) for day in (0, 1, 60, 121, 179)
                for path in ("/summary", "/exposures", "/deployments/d007")]
    before, began = memory(), time.perf_counter()
    status, document = s.call("GET", "/_test/export", None)
    size = len(json.dumps(document)) / 1e6
    print(f"export {time.perf_counter() - began:.2f} s, {size:.0f} MB")
    assert status == 200
    began = time.perf_counter()
    assert s.call("POST", "/_test/import", None, document)[0] == 204
    took = time.perf_counter() - began
    print(f"import {took:.2f} s")
    assert took < 10 and memory() == before
    if s.container:
        began = time.perf_counter()
        s.kill()
        took = time.perf_counter() - began
        print(f"kill to healthy {took:.1f} s")
        assert took < 60 and memory() == before
        late += report("restarted", flood(s, [past(i, rng) for i in range(300)]))
    assert not late, f"at or over 1 s: {late}"



def chains(s, window: int, pinned: bool):
    """300 deployments of two chains of 15 packages with 30 releases each. A package requires
    the one before it within `window` major versions; the advisories close from 20.0.0 on.
    `pinned`: the last package of a chain has one release, so the start cannot go far."""
    model, whole = Model(), {"teams": [{"team_id": "t1", "token": "tok-1"}],
             "deployments": [{"deployment_id": f"d{i:03}", "team_id": "t1", "criticality": 3,
                              "windows": list(range(7))} for i in range(DEPLOYMENTS)],
             "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}
    s.reset(whole)
    model.reset(whole)
    bodies = []
    for chain in "ab":
        for i in range(15):
            for major in range(1, 2 if pinned and i == 14 else 31):
                bodies.append(("/releases", FEED, {
                    "ecosystem": "wren", "package": f"{chain}{i:02}", "version": f"{major}.0.0",
                    "day": 0, "requires": [{"package": f"{chain}{i - 1:02}", "range": {
                        "introduced": f"{max(1, major - window)}.0.0",
                        "fixed": f"{major + window + 1}.0.0"}}] if i else []}))
        bodies += [("/advisories", FEED, {
            "advisory_id": f"A{chain}{n}", "ecosystem": "wren", "package": f"{chain}00",
            "ranges": [{"introduced": None, "fixed": f"{20 + n}.0.0"}], "severity": 60 + n,
            "likelihood": 500, "day": 0}) for n in range(5)]
    scans = [(f"/deployments/d{i:03}/scans", SCANNER, {"day": 0, "packages": [
        {"ecosystem": "wren", "package": f"{chain}{n:02}", "version": f"{1 + i % window}.0.0"
         if not pinned or n < 14 else "1.0.0"} for chain in "ab" for n in range(15)]})
             for i in range(DEPLOYMENTS)]
    for some in (bodies, scans):
        flood(s, [request("POST", path, token, body, f"{path}{i}")
                  for i, (path, token, body) in enumerate(some)])
        for i, (path, token, body) in enumerate(some):
            assert model.answer("POST", path, token, body, f"{path}{i}")[0] in (200, 201)
    return model


def planned(s, day, slots):
    began = time.perf_counter()
    status, body = s.post("/plans", OPS, {"day": day, "slots": slots})
    took = time.perf_counter() - began
    assert status == 201, body
    print(f"  {slots} slots: {len(body['plan']['upgrades'])} upgrades, {took:.3f} s")
    return took, body["plan"]


@pytest.mark.parametrize("shape", ["none", "long"])
def test_chains(connection, shape):                                       # items 70, 79, ruling 6
    """none: no set exists, 20 is 19 steps of one from the pinned end, 14 packages away.
    long: the fleet runs 1 or 2, and a start at 20 needs the packages after it at 18, 16, ...:
    nine or ten upgrades of the chain, so five slots close nothing."""
    model = chains(connection, *((1, True) if shape == "none" else (2, False)))
    late = []
    for day, slots in enumerate((5, 36, 1000)):
        took, plan = planned(connection, day, slots)
        late += [round(took, 3)] if took >= 1 else []
        judge(model, plan)
        closed = sum(up["package"] in ("a00", "b00") and int(up["version"].split(".")[0]) >= 20
                     for up in plan["upgrades"])
        print(f"  closes for {closed} packages")
        if shape == "none" or slots == 5:
            assert closed == 0
        elif slots == 1000:
            assert closed == 2 * DEPLOYMENTS
    assert not late, late
