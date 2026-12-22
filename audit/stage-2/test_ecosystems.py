"""Ledger items 37 to 53: ecosystems, versions, slots, yanks and freezes."""
import random

import pytest

from kit import (FEED, FORBIDDEN, INVALID, MISSING, OPS, REUSED, SCANNER, STALE, code)
from versions import ECOSYSTEMS, compare, sample

BAD = {
    "wren": ["1.0", "1", "01.0.0", "1.0.0-", "1.0.0+", "1.0.0-01", "1.0.0-a..b", "1.0.0-a.", "v1.0.0",
             "1.0.0-a_b", "1.0.0+a+b", "1.0.0-1234567890", "1.0.0-rc.00", "1.0.1234567890", "1.0.0 ",
             "1.0.0\n", "1.0.0-\u00e9", "1.0.0-\u0661", "1.0.0-" + "a" * 59, "1.0.0.0", "1!1.0.0"],
    "heron": ["", "1.0.0.0.0.0", "01.0", "1.0a", "1.0.a1", "1.0-1", "1.0dev1", "1.0post1", "1.0.rc1",
              "1.0a1.post1", "1.0a1b2", "1.0.dev01", "a1", "!1.0", "01!1.0", "1:1.0", "1.0c1", "1.0A1",
              "1.0+local", "1.", ".1", "1..0", "1.0 ", "1.0\n", "1234567890", "1.0rc1234567890",
              "1.0.post", "\u0661.0", "1!2!3"],
    "crane": ["", "a1", ".1", "~1", "-1", "1-", "1-2-3", "1:", ":1", "01:1", "1:a", "1:2:3", "1_0",
              "1.1234567890", "1-1234567890", "1234567890:1", "1 ", "1\n", "1.0!", "\u0661",
              "1" + ".1" * 32, "+1", "1.0-a_b"],
}
GOOD = {
    "wren": ["1.0.0--", "1.0.0-0a", "1.0.0+001", "1.0.0-a+01.02", "1.0.0-0", "1.0.0-" + "a" * 58],
    "heron": ["0", "1.0.0.0.0", "0!3", "999999999!999999999", "2.0a0", "2.0.post0", "2.0.dev999999999"],
    "crane": ["0", "007", "1.", "1+", "1~", "0:1-~", "1-.", "1.0-0001", "1a000000001b", "1" + ".1" * 31],
}


def ok(answer):
    assert answer[0] in (200, 201), answer
    return answer[1]


def release(s, ecosystem, *versions, day=0, package="libz"):
    for version in versions:
        ok(s.post("/releases", FEED, {"ecosystem": ecosystem, "package": package,
                                      "version": version, "day": day}))


def advise(s, advisory_id, ecosystem, fixed, introduced=None, day=0, **changes):
    return ok(s.advise(advisory_id, day, ecosystem=ecosystem,
                       ranges=[{"introduced": introduced, "fixed": fixed}], **changes))


def scan(s, deployment_id, *running, day=0):
    return s.post(f"/deployments/{deployment_id}/scans", SCANNER, {"day": day, "packages": [
        {"ecosystem": e, "package": p, "version": v} for e, p, v in running]})


def ups(s, day, slots):
    return sorted((u["deployment_id"], u["ecosystem"], u["package"], u["version"])
                  for u in ok(s.plan(day, slots))["plan"]["upgrades"])


@pytest.mark.parametrize("ecosystem", BAD)
def test_grammar(s, ecosystem):                                          # items 42, 45 to 47
    for bad in BAD[ecosystem]:
        for path, token, body in (
                ("/releases", FEED, {"ecosystem": ecosystem, "package": "p", "version": bad,
                                     "day": 0}),
                ("/yanks", FEED, {"ecosystem": ecosystem, "package": "p", "version": bad, "day": 0}),
                ("/deployments/d1/scans", SCANNER, {"day": 0, "packages": [
                    {"ecosystem": ecosystem, "package": "p", "version": bad}]}),
                *(("/advisories", FEED, {
                    "advisory_id": "B", "ecosystem": ecosystem, "package": "p", "severity": 1,
                    "likelihood": 1, "day": 0, "ranges": [{"introduced": None, "fixed": None,
                                                           side: bad}]})
                  for side in ("introduced", "fixed"))):
            assert code(s.post(path, token, body)) == INVALID, (path, bad)
    for good in GOOD[ecosystem]:
        got = ok(s.post("/releases", FEED, {"ecosystem": ecosystem, "package": "p",
                                            "version": good, "day": 0}))
        assert got["release"]["version"] == good
    assert code(s.release(GOOD[ecosystem][0])) == INVALID or ecosystem == "wren" and \
        code(s.release("1.0.0-a")) == INVALID                # without an ecosystem it is plain


def test_ecosystem_values(s):                                                # items 38, 41
    for bad in ("pip", "", "Plain", None, 5, True, [], {}, "plain "):
        one = {"ecosystem": bad, "package": "libz", "version": "1.0.0"}
        assert code(s.post("/releases", FEED, {**one, "day": 0})) == INVALID, bad
        assert code(s.post("/yanks", FEED, {**one, "day": 0})) == INVALID, bad
        assert code(s.advise(ecosystem=bad)) == INVALID, bad
        assert code(s.post("/deployments/d1/scans", SCANNER,
                           {"day": 0, "packages": [one]})) == INVALID, bad
    for bad in ("pip", "", "PLAIN", "wren,crane"):
        assert code(s.get("/exposures", ecosystem=bad)) == INVALID, bad


def test_same_name_in_every_ecosystem(s):                                   # items 37 to 41
    for ecosystem in ECOSYSTEMS:
        release(s, ecosystem, "1.0.0", "2.0.0")
    for ecosystem in ("wren", "plain"):
        advise(s, f"A-{ecosystem}", ecosystem, "2.0.0")
    got = ok(s.get("/advisories/A-plain"))["advisory"]
    assert got["ecosystem"] == "plain" and got["package"] == "libz"
    running = [(e, "libz", "1.0.0") for e in ECOSYSTEMS] + [("wren", "aaa", "1.0.0")]
    release(s, "wren", "1.0.0", package="aaa")
    packages = ok(scan(s, "d1", *running))["deployment"]["packages"]
    assert [(p["ecosystem"], p["package"]) for p in packages] == [
        ("crane", "libz"), ("heron", "libz"), ("plain", "libz"), ("wren", "aaa"), ("wren", "libz")]
    assert ok(s.get("/deployments/d1"))["deployment"]["packages"] == packages
    assert [(e["advisory_id"], e["ecosystem"]) for e in s.exposures()] == [
        ("A-plain", "plain"), ("A-wren", "wren")]
    advise(s, "A-crane", "crane", "2.0.0", day=1)
    assert [e["advisory_id"] for e in s.exposures()] == ["A-crane", "A-plain", "A-wren"]
    assert ups(s, 7, 9) == [("d1", e, "libz", "2.0.0") for e in ("crane", "plain", "wren")]
    # the same package named with and without `plain` is listed twice
    twice = [{"package": "libz", "version": "1.0.0"},
             {"ecosystem": "plain", "package": "libz", "version": "2.0.0"}]
    assert code(s.post("/deployments/d1/scans", SCANNER, {"day": 7, "packages": twice})) == INVALID
    assert code(s.release("1.0.0", 7))[1] == "already_released"               # `plain`, unsaid


def test_exposure_filter(s):                                                        # item 41
    for ecosystem in ECOSYSTEMS:
        release(s, ecosystem, "1.0.0")
        for i in range(3):
            advise(s, f"{ecosystem}-{i}", ecosystem, None)
    for one in ("d1", "d2", "d3"):
        ok(scan(s, one, *((e, "libz", "1.0.0") for e in ECOSYSTEMS)))
    everything = s.exposures()
    assert len(everything) == 36
    for ecosystem in ECOSYSTEMS:
        want = [e for e in everything if e["ecosystem"] == ecosystem]
        assert s.exposures(ecosystem=ecosystem) == want and len(want) == 9
        page = ok(s.get("/exposures", ecosystem=ecosystem, limit=4))
        assert (page["exposures"], page["has_more"]) == (want[:4], True)
        page = ok(s.get("/exposures", ecosystem=ecosystem, limit=5, after=f"d2/{ecosystem}-0"))
        assert (page["exposures"], page["has_more"]) == (want[4:], False)
        assert s.exposures("tok-2", ecosystem=ecosystem) == want[3:6]
        assert s.exposures(deployment_id="d3", ecosystem=ecosystem) == want[6:]


SPELLINGS = [("wren", "1.0.0+a", "1.0.0", "1.0.0+b.2"), ("heron", "2.0", "2", "0!2.0.0.0"),
             ("heron", "1.0rc1", "1rc1", "0!1.0.0rc1"),
             ("crane", "1.02-0", "0:1.2", "1.2-00"), ("crane", "1.a", "1.a0", "0:1.a00-0")]


@pytest.mark.parametrize("ecosystem, first, second, third", SPELLINGS)
def test_one_version_many_spellings(s, ecosystem, first, second, third):       # items 43, 44
    new = {"wren": "3.0.0+rel", "heron": "3.0.0", "crane": "0:3.0-1"}[ecosystem]
    release(s, ecosystem, first, new)
    for text in (first, second, third):
        assert code(s.post("/releases", FEED, {"ecosystem": ecosystem, "package": "libz",
                                               "version": text, "day": 0}))[1] == "already_released"
        assert code(s.advise(ecosystem=ecosystem, ranges=[
            {"introduced": first, "fixed": text}])) == INVALID, "introduced is not older than fixed"
    got = advise(s, "A1", ecosystem, None, introduced=third, severity=90)
    assert got["advisory"]["ranges"] == [{"introduced": third, "fixed": None}]
    advise(s, "A2", ecosystem, second)                               # fixed at the same version
    advise(s, "A3", ecosystem, {"wren": "3.0.0", "heron": "3", "crane": "3.0-1"}[ecosystem])
    for day, text in enumerate((first, second, third)):
        got = ok(scan(s, "d3", (ecosystem, "libz", text), day=day))["deployment"]
        assert got["packages"] == [{"ecosystem": ecosystem, "package": "libz", "version": text}]
        assert [(e["advisory_id"], e["version"], e["opened_day"]) for e in s.exposures()] == [
            ("A1", text, 0), ("A3", text, 0)]                    # one exposure all the while
    assert ups(s, 2, 1) == [("d3", ecosystem, "libz", new)]              # named as released


@pytest.mark.parametrize("ecosystem", ECOSYSTEMS)
def test_random_pairs(s, ecosystem):                                          # items 45 to 47
    """300 random pairs: a range fixed at one version holds the other exactly when older."""
    rng, seen = random.Random(f"pairs {ecosystem}"), 0
    texts = []
    while len(texts) < 25:
        one = sample(ecosystem, rng)
        if all(compare(ecosystem, one, t) for t in texts):
            texts.append(one)
    release(s, ecosystem, *texts)
    for i, text in enumerate(texts):
        ok(s.advise(f"F{i:02}", ecosystem=ecosystem, ranges=[{"introduced": None, "fixed": text}]))
        ok(s.advise(f"I{i:02}", ecosystem=ecosystem, ranges=[{"introduced": text, "fixed": None}]))
    for text in texts:
        ok(scan(s, "d1", (ecosystem, "libz", text)))
        got = {e["advisory_id"] for e in s.exposures()}
        for i, other in enumerate(texts):
            older = compare(ecosystem, text, other) < 0
            assert (f"F{i:02}" in got) == older and (f"I{i:02}" in got) != older, (text, other)
            seen += 1
    assert seen == 625


def fleet_on(s, ecosystem):
    release(s, ecosystem, "1.0.0", "1.1.0")
    advise(s, "A1", ecosystem, "1.1.0")
    for one in ("d1", "d2", "d3"):
        ok(scan(s, one, (ecosystem, "libz", "1.0.0")))


@pytest.mark.parametrize("ecosystem", ECOSYSTEMS)
def test_slots(s, ecosystem):                                                 # items 48, 49
    fleet_on(s, ecosystem)
    assert ups(s, 0, 0) == []
    count = {1: 1, 2: 2, 3: 3} if ecosystem == "plain" else {2: 3, 3: 3}
    for i, (slots, want) in enumerate(count.items()):
        assert len(ups(s, 7 * (i + 1), slots)) == want, slots


def test_slots_are_per_package_and_version(s):                                # items 48, 49
    for ecosystem in ("heron", "crane"):
        release(s, ecosystem, "1.0", "2.0")
        advise(s, f"A-{ecosystem}", ecosystem, "2.0")
        for one in ("d1", "d2"):
            running = [(e, "libz", "1.0") for e in ("heron", "crane")[:1 + (ecosystem == "crane")]]
            ok(scan(s, one, *running))
    assert len({u[1] for u in ups(s, 0, 1)}) == 1                            # one package only
    assert len(ups(s, 7, 3)) == 4                             # two slots do for all, one is free


def test_yanks(s):                                                            # items 50, 51
    release(s, "heron", "1.0", "2.0", "3.0")
    advise(s, "A1", "heron", "2.0")
    ok(scan(s, "d3", ("heron", "libz", "1.0")))
    want = {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1}}
    assert s.yank("2.0.0", 1, ecosystem="heron", key="y") == (200, want)
    assert s.yank("2.0.0", 1, ecosystem="heron", key="y") == (200, want)
    assert code(s.yank("2.0", 1, ecosystem="heron", key="y")) == REUSED
    for text in ("2.0", "2", "0!2.0.0"):
        assert code(s.yank(text, 1, ecosystem="heron")) == (409, "already_yanked")
    assert code(s.yank("9.0", 1, ecosystem="heron")) == (409, "unknown_release")
    assert code(s.yank("2.0.0", 1)) == (409, "unknown_release")                # another package
    assert code(s.yank("2.0", 0, ecosystem="heron")) == STALE
    assert code(s.post("/releases", FEED, {"ecosystem": "heron", "package": "libz", "day": 1,
                                           "version": "2.0"}))[1] == "already_released"
    assert ups(s, 1, 5) == [("d3", "heron", "libz", "3.0")]
    ok(s.yank("3.0", 2, ecosystem="heron"))
    assert ups(s, 2, 5) == []
    assert ok(scan(s, "d3", ("heron", "libz", "2.0.0"), day=3))["deployment"]["packages"][0][
        "version"] == "2.0.0" and s.exposures() == []
    ok(s.release("1.0.0", 3))
    assert ok(s.yank("1.0.0", 3))["yank"]["ecosystem"] == "plain"                    # unsaid


def test_freezes(s):                                                          # items 52, 53
    fleet_on(s, "plain")
    body = {"deployment_id": "d3", "from": 2, "until": 4, "day": 1}
    first = s.freeze("d3", 2, 4, 1, key="f")
    assert first == (201, {"freeze": body}) == s.freeze("d3", 2, 4, 1, key="f")
    assert ok(s.freeze("d3", 6, 6, 1, "tok-1"))["freeze"]["from"] == 6
    ok(s.freeze("d3", 3, 5, 1))                                                     # they overlap
    assert code(s.freeze("d3", 2, 4, 1, "tok-2")) == MISSING
    assert code(s.freeze("none", 2, 4, 1)) == MISSING
    for token in (FEED, SCANNER):
        assert code(s.freeze("d3", 2, 4, 1, token)) == FORBIDDEN
        assert code(s.freeze("none", 2, 4, 1, token)) == FORBIDDEN
    for start, end in ((0, 4), (4, 3), (-1, 3), ("2", 3), (2, None), (2.5, 3), (True, 3)):
        assert code(s.freeze("d3", start, end, 1)) == INVALID, (start, end)
    assert code(s.freeze("d 3", 2, 4, 1)) == INVALID
    assert code(s.freeze("none", 0, 0, 0)) == STALE                      # ruling 2: stale first
    missing = s.freeze("none", 2, 4, 1, key="gone")
    ok(s.release("5.0.0", 2))
    assert s.freeze("none", 2, 4, 1, key="gone") == missing and code(missing) == MISSING
    planned = {day: [u[0] for u in ups(s, day, 9)] for day in range(2, 9)}
    assert {d for d, who in planned.items() if "d3" in who} == {7, 8}, planned
    assert "d2" in planned[3] and planned[7] == ["d1", "d2", "d3"]
    ok(s.freeze("d1", 14, 14, 14))
    assert [u[0] for u in ups(s, 14, 9)] == ["d2", "d3"]                      # the very same day


def test_spelling_of_a_key(s):                                                    # ruling 4
    plain = {"package": "libz", "version": "1.0.0", "day": 0}
    ok(s.post("/releases", FEED, plain, "k"))
    assert code(s.post("/releases", FEED, {**plain, "ecosystem": "plain"}, "k")) == REUSED
