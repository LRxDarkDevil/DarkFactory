"""Ledger items 64 to 70: requirements, `via`, and plans whose upgrades depend on each other."""
import random

import pytest

import test_fuzz
from kit import FEED, INVALID, SCANNER, code
from versions import ECOSYSTEMS

FIRST = {"plain": "1.0.0", "wren": "1.0.0", "heron": "1.0", "crane": "1.0-1"}
EQUAL = {"plain": "1.0.0", "wren": "1.0.0+x", "heron": "0!1", "crane": "0:1.0-1"}
NEXT = {"plain": "2.0.0", "wren": "2.0.0", "heron": "2.0", "crane": "2.0-1"}


def ok(answer):
    assert answer[0] in (200, 201), answer
    return answer[1]


def needs(package, introduced=None, fixed=None):
    return {"package": package, "range": {"introduced": introduced, "fixed": fixed}}


def release(s, package, version, *requires, day=0, ecosystem="wren"):
    return s.post("/releases", FEED, {"ecosystem": ecosystem, "package": package, "day": day,
                                      "version": version, "requires": list(requires)})


def scan(s, deployment_id, day=0, ecosystem="wren", **running):
    return ok(s.post(f"/deployments/{deployment_id}/scans", SCANNER, {"day": day, "packages": [
        {"ecosystem": ecosystem, "package": p, "version": v} for p, v in running.items()]}))


def advise(s, advisory_id, package, fixed, day=0, ecosystem="wren", **more):
    return ok(s.advise(advisory_id, day, ecosystem=ecosystem, package=package,
                       ranges=[{"introduced": None, "fixed": fixed}], **more))


def ups(s, day, slots):
    return sorted((u["deployment_id"], u["package"], u["version"])
                  for u in ok(s.plan(day, slots))["plan"]["upgrades"])


def test_requires_body(s):                                                       # items 64, 65
    fine = needs("libz", "1.0.0", "2.0.0")
    bad = [None, {}, "libz", 5, [None], ["libz"], [[]], [{}], [{"package": "libz"}],
           [{"range": fine["range"]}], [{**fine, "more": 1}], [{**fine, "ecosystem": "wren"}],
           [fine, fine], [fine, needs("libz")], [needs("app")], [needs("Libz")], [needs("")],
           [needs("a" * 65)], [{"package": 5, "range": fine["range"]}],
           [{"package": "libz", "range": None}], [{"package": "libz", "range": []}],
           [{"package": "libz", "range": [fine["range"]]}],
           [{"package": "libz", "range": {"introduced": None}}],
           [{"package": "libz", "range": {"fixed": None}}],
           [{"package": "libz", "range": {**fine["range"], "more": None}}],
           [needs("libz", "2.0.0", "1.0.0")], [needs("libz", "1.0.0", "1.0.0")],
           [needs("libz", "1.0.0", "1.0.0+b")], [needs("libz", "1.0")], [needs("libz", None, "x")],
           [needs("libz", 1)], [needs("libz", "")], [needs("libz", None, "1.0.0-" + "a" * 59)],
           [needs(f"lib{i}") for i in range(11)]]
    before = s.everything()
    for one in bad:
        body = {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 5,
                "requires": one}
        assert code(s.post("/releases", FEED, body)) == INVALID, one
    assert s.everything() == before
    for version, one in (("1.0.0", []), ("1.0.1", [needs(f"lib{i}") for i in range(10)]),
                         ("1.0.2", [needs("never", "0.0.1", "0.0.2")]),
                         ("1.0.3", [needs("b", "1.0.0-rc.1"), needs("a", None, "3.0.0+b")])):
        assert ok(release(s, "app", version, *one, day=5))["release"] == {
            "ecosystem": "wren", "package": "app", "version": version, "day": 5,
            "requires": one}                                                    # item 66
    silent = ok(s.release("1.0.0", 5, "quiet"))["release"]
    assert silent["requires"] == []
    for path in ("/yanks", "/advisories"):
        assert code(s.post(path, FEED, {"package": "app", "version": "1.0.0", "day": 5,
                                        "requires": []})) == INVALID


@pytest.mark.parametrize("ecosystem", ECOSYSTEMS)
def test_ranges_of_each_ecosystem(s, ecosystem):                                 # items 64, 67
    others = [e for e in ECOSYSTEMS if e != ecosystem and e not in ("plain", "crane")]
    for other in others:
        wrong = {"wren": "1.0.0-rc.1", "heron": "1.0a1"}[other]
        if ecosystem == "crane":
            continue                                            # it accepts many foreign texts
        assert code(release(s, "app", FIRST[ecosystem], needs("libz", wrong),
                            ecosystem=ecosystem)) == INVALID, (ecosystem, wrong)
    first, equal, following = (names[ecosystem] for names in (FIRST, EQUAL, NEXT))
    assert code(release(s, "app", first, needs("libz", first, equal),
                        ecosystem=ecosystem)) == INVALID             # the same version twice
    for one in (first, following):
        ok(release(s, "libz", one, ecosystem=ecosystem))
    ok(release(s, "app", first, needs("libz", equal, following), ecosystem=ecosystem))
    scan(s, "d3", ecosystem=ecosystem, app=equal, libz=first)
    advise(s, "A1", "libz", following, ecosystem=ecosystem)
    assert [e["via"] for e in s.exposures()] == [["app"]]
    assert ups(s, 0, 1000) == []                              # app holds libz below the fix
    ok(release(s, "app", following, needs("libz", following), day=1, ecosystem=ecosystem))
    assert ups(s, 1, 1) == []
    assert ups(s, 2, 2) == [("d3", "app", following), ("d3", "libz", following)]


def test_via(s):                                                                     # item 68
    """top -> mid -> low, side -> low, and a pair that require each other."""
    ok(release(s, "low", "1.0.0"))
    ok(release(s, "mid", "1.0.0", needs("low"), needs("absent")))
    ok(release(s, "top", "1.0.0", needs("mid", "5.0.0")))          # broken, and still a way
    ok(release(s, "side", "1.0.0", needs("low")))
    ok(release(s, "ring-a", "1.0.0", needs("ring-b")))
    ok(release(s, "ring-b", "1.0.0", needs("ring-a"), needs("low")))
    ok(release(s, "mid", "2.0.0"))
    for package in ("low", "mid", "top", "side", "ring-a", "ring-b"):
        advise(s, f"A-{package}", package, "9.0.0")
    names = {"low": "1.0.0", "mid": "1.0.0", "top": "1.0.0", "side": "1.0.0+b"}

    def via(**params):
        return {e["package"]: e["via"] for e in s.exposures(deployment_id="d1", **params)}
    scan(s, "d1", **names)
    first = {"low": ["side", "top"], "mid": ["top"], "top": ["top"], "side": ["side"]}
    assert via() == first
    scan(s, "d1", 1, **names, **{"ring-a": "1.0.0", "ring-b": "1.0.0"})
    assert via() == {**first, "ring-a": [], "ring-b": []}         # nothing is above the ring
    scan(s, "d1", 2, low="1.0.0", **{"ring-a": "1.0.0", "ring-b": "1.0.0"})
    assert via() == {"low": [], "ring-a": [], "ring-b": []}
    scan(s, "d1", 3, **{**names, "mid": "2.0.0"})                        # mid lets go of low
    assert via() == {"low": ["side"], "mid": ["top"], "top": ["top"], "side": ["side"]}
    scan(s, "d1", 4, low="1.0.0", mid="1.0.0")
    assert via() == {"low": ["mid"], "mid": ["mid"]}
    assert via(as_of=0) == first and via(as_of=2) == {"low": [], "ring-a": [], "ring-b": []}
    assert s.exposures("tok-1", ecosystem="wren", limit=1)[0]["via"] == ["mid"]


def test_via_is_per_ecosystem(s):                                                # items 37, 68
    for ecosystem in ("wren", "plain"):
        ok(release(s, "libz", "1.0.0", ecosystem=ecosystem))
    ok(release(s, "app", "1.0.0", needs("libz"), ecosystem="wren"))
    ok(s.post("/deployments/d1/scans", SCANNER, {"day": 0, "packages": [
        {"ecosystem": "wren", "package": "app", "version": "1.0.0"},
        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]}))
    for ecosystem in ("wren", "plain"):
        advise(s, f"A-{ecosystem}", "libz", "2.0.0", ecosystem=ecosystem)
    assert [(e["ecosystem"], e["via"]) for e in s.exposures()] == [
        ("plain", ["libz"]), ("wren", ["app"])]


@pytest.fixture
def example(s):
    """The specification's example, on d3, with a window every day."""
    for version in ("1.0.0", "1.1.0", "2.0.0"):
        ok(release(s, "libz", version))
    for package in ("api", "worker"):
        ok(release(s, package, "1.0.0", needs("libz", None, "1.1.0")))
    ok(release(s, "api", "2.0.0", needs("libz", "1.1.0")))
    ok(release(s, "worker", "2.0.0", needs("libz", "1.1.0", "2.0.0")))
    scan(s, "d3", libz="1.0.0", api="1.0.0", worker="1.0.0")
    advise(s, "A1", "libz", "1.1.0")
    return s


SET = [("d3", "api", "2.0.0"), ("d3", "libz", "1.1.0"), ("d3", "worker", "2.0.0")]


def test_example(example):                                                       # items 69, 70
    s = example
    assert ups(s, 0, 0) == []
    for day, slots in enumerate((3, 4, 1000), 1):
        assert ups(s, day, slots) == SET
    for day, slots in ((4, 1), (5, 2)):                          # no set fits: nothing closes
        assert ("d3", "libz") not in {u[:2] for u in ups(s, day, slots)}


def test_example_shared(example):                                      # items 48, 70, ruling 4
    """Three deployments that need the same set share its three slots."""
    s = example
    for one in ("d1", "d2"):
        scan(s, one, libz="1.0.0", api="1.0.0", worker="1.0.0")
    got = ups(s, 0, 4)
    assert got == sorted((d, *u[1:]) for d in ("d1", "d2", "d3") for u in SET)


def test_example_yanked_and_frozen(example):                                 # items 51, 53, 70
    s = example
    ok(s.freeze("d3", 1, 1, 1))
    assert ups(s, 1, 9) == []
    ok(s.yank("2.0.0", 2, "worker", ecosystem="wren"))
    assert ups(s, 2, 9) == []
    ok(release(s, "worker", "2.0.1", needs("libz", "2.0.0"), day=3))
    assert ups(s, 3, 9) == [("d3", "api", "2.0.0"), ("d3", "libz", "2.0.0"),
                            ("d3", "worker", "2.0.1")]


def test_broken_before(s):                                                           # item 69
    """A requirement that is broken already, between packages that stay, counts for nothing."""
    for package in ("a", "b", "c"):
        for version in ("1.0.0", "2.0.0"):
            ok(release(s, package, version, *([needs("b", "5.0.0")] if package == "a" else [])))
    scan(s, "d3", a="1.0.0", b="1.0.0", c="1.0.0")
    advise(s, "A1", "c", "2.0.0")
    assert ups(s, 0, 9) == [("d3", "c", "2.0.0")]
    advise(s, "A2", "b", "2.0.0", 1)                    # a's requirement is on b: b cannot move
    advise(s, "A3", "a", "2.0.0", 1)
    assert ups(s, 1, 9) == [("d3", "c", "2.0.0")]
    ok(release(s, "b", "5.0.0", day=2))
    assert ups(s, 2, 9) == [("d3", "a", "2.0.0"), ("d3", "b", "5.0.0"), ("d3", "c", "2.0.0")]


def test_missing_package(s):                                                     # items 65, 69
    """A release that requires a package the deployment does not run cannot be moved to."""
    ok(release(s, "a", "1.0.0"))
    ok(release(s, "a", "2.0.0", needs("ghost")))
    scan(s, "d3", a="1.0.0")
    advise(s, "A1", "a", "2.0.0")
    assert ups(s, 0, 9) == []
    ok(release(s, "ghost", "1.0.0", day=1))
    assert ups(s, 1, 9) == []
    scan(s, "d3", 2, a="1.0.0", ghost="1.0.0")
    assert ups(s, 2, 9) == [("d3", "a", "2.0.0")]


@pytest.mark.parametrize("length", [9, 29])
def test_long_chain(s, length):                                                  # items 70, 79
    """p00 can only move when every package of a chain moves with it: 30 packages at most."""
    names = [f"p{i:02}" for i in range(length + 1)]
    for i, name in enumerate(names):
        for major in (1, 2):
            wanted = [needs(names[i - 1], f"{major}.0.0", f"{major + 1}.0.0")] if i else []
            ok(release(s, name, f"{major}.0.0", *wanted))
    scan(s, "d3", **{name: "1.0.0" for name in names})
    advise(s, "A1", "p00", "2.0.0")
    assert [e["via"] for e in s.exposures()] == [[names[-1]]]
    assert ups(s, 0, length) == []
    assert ups(s, 1, length + 1) == [("d3", name, "2.0.0") for name in names]
    assert s.slowest[0] < 1, s.slowest


def test_ring(s):                                                                    # item 70
    """Packages that require each other at their own version move together or not at all."""
    names = [f"r{i}" for i in range(6)]
    for i, name in enumerate(names):
        for major in (1, 2):
            ok(release(s, name, f"{major}.0.0",
                       needs(names[i - 1], f"{major}.0.0", f"{major + 1}.0.0")))
    scan(s, "d3", **{name: "1.0.0" for name in names})
    advise(s, "A1", "r3", "2.0.0")
    assert ups(s, 0, 5) == [] and ups(s, 1, 6) == [("d3", name, "2.0.0") for name in names]


def small(rng):
    """A small random fleet: chains, cycles, shared packages, yanks and freezes."""
    names = [f"p{i}" for i in range(rng.randint(3, 6))]
    ecosystem = rng.choice(("wren", "wren", "heron", "plain"))
    tail = {"wren": ".0.0", "plain": ".0.0", "heron": ".0"}[ecosystem]
    made, requests = [(n, m) for n in names for m in range(1, rng.randint(3, 5))], []
    style = rng.choice(("chain", "ring", "any"))
    for name, major in made:
        at, wanted = names.index(name), []
        if style == "any":
            deps = rng.sample([n for n in names if n != name], rng.randint(0, 2))
        else:
            deps = [names[at - 1]] if at or style == "ring" else []
        for dep in deps:
            low = rng.choice((None, major, major, max(1, major - 1)))
            high = rng.choice((None, major + 1, major + 2))
            wanted.append(needs(dep, low and f"{low}{tail}", high and f"{high}{tail}"))
        requests.append(("feed", "/releases", {
            "ecosystem": ecosystem, "package": name, "version": f"{major}{tail}", "day": 0,
            "requires": wanted}))
    for one in test_fuzz.IDS[:3]:
        running = {n: rng.choice((1, 1, 2)) for n in names if rng.random() < 0.9}
        requests.append(("scanner", f"/deployments/{one}/scans", {"day": 0, "packages": [
            {"ecosystem": ecosystem, "package": n, "version": f"{m}{tail}"}
            for n, m in running.items() if (n, m) in made]}))
    for i in range(rng.randint(1, 4)):
        requests.append(("feed", "/advisories", {
            "advisory_id": f"A{i}", "ecosystem": ecosystem, "package": rng.choice(names),
            "ranges": [{"introduced": None, "fixed": f"{rng.randint(2, 4)}{tail}"}],
            "severity": rng.choice((50, 95)), "likelihood": 5, "day": 0}))
    for name, major in made:
        if rng.random() < 0.08:
            requests.append(("feed", "/yanks", {"ecosystem": ecosystem, "package": name,
                                                "version": f"{major}{tail}", "day": 0}))
    if rng.random() < 0.3:
        requests.append(("ops", "/freezes", {"deployment_id": test_fuzz.IDS[0], "from": 0,
                                             "until": 7, "day": 0}))
    return requests


@pytest.mark.parametrize("seed", range(4))
def test_small_fleets(connection, seed):                                         # items 69, 70
    """Plans on random small fleets, judged by an exact search. Seven plans of each fleet."""
    rng, sets, seen = random.Random(seed), 0, 0
    for case in range(60):
        run = test_fuzz.Run(connection, 1000 * seed + case)
        for i, (who, path, body) in enumerate(small(rng)):
            want = run.model.answer("POST", path, run.tokens[who], body, f"s{i}")
            run.same(connection.post(path, run.tokens[who], body, f"s{i}"), want, (path, body))
        for day in range(7):
            body = {"day": day, "slots": rng.choice((1, 2, 3, 4, 6, 50))}
            plan = ok(connection.post("/plans", "O", body))["plan"]
            largest = run.plan(run.model, body, plan, f"seed {seed} case {case} {body}")
            sets, seen = sets + (largest > 1), seen + 1
    print(f"{sets} of {seen} plans moved several packages of one deployment")
    assert sets > 20
