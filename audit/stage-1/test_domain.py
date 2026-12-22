"""Ledger items 9, 10 and 18 to 30: releases, advisories, scans, exposures, plans, summary."""
import pytest

from kit import INVALID, MISSING, OPS, code, fleet

EMPTY = {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}


def ok(answer):
    assert answer[0] in (200, 201), answer
    return answer[1]


def test_releases(s):                                                                # item 18
    assert s.release("1.2.0", 2) == (201, {"release": {"package": "libz", "version": "1.2.0",
                                                       "day": 2}})
    assert code(s.release("1.2.0", 3)) == (409, "already_released")
    ok(s.release("1.2.0", 3, "libq"))


def test_advisories(s):                                                         # items 19, 20
    ranges = [{"introduced": None, "fixed": "1.2.0"}, {"introduced": "2.0.0", "fixed": None}]
    want = {"advisory_id": "A1", "package": "never-released", "ranges": ranges, "severity": 75,
            "likelihood": 120, "published_day": 3, "exploited_day": None}
    got = s.advise("A1", 3, package="never-released", ranges=ranges, likelihood=120)
    assert got == (201, {"advisory": want}) and s.get("/advisories/A1") == (200, {"advisory": want})
    assert code(s.advise("A1", 4)) == (409, "already_exists")
    want["exploited_day"] = 9
    assert s.flag("A1", 9) == (200, {"advisory": want})
    assert code(s.flag("A1", 10)) == (409, "already_exploited")
    assert s.get("/advisories/A1") == (200, {"advisory": want})


def test_scans(s):                                                              # items 21, 22
    for package in ("libz", "lib-a", "lib0", "liba"):
        ok(s.release("1.0.0", 0, package))
    record = {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 3],
              "packages": [], "last_scan_day": None}
    assert s.get("/deployments/d2") == (200, {"deployment": record})
    record |= {"last_scan_day": 4, "packages": [{"package": p, "version": "1.0.0"}
                                                for p in ("lib-a", "lib0", "liba", "libz")]}
    got = s.scan("d2", 4, **{"libz": "1.0.0", "liba": "1.0.0", "lib0": "1.0.0", "lib-a": "1.0.0"})
    assert got == (200, {"deployment": record}) == s.get("/deployments/d2", "tok-2")
    assert code(s.scan("d2", 5, libz="1.0.1")) == (409, "unknown_release")
    assert code(s.scan("d2", 5, libz="1.0.0", libq="1.0.0")) == (409, "unknown_release")
    assert s.get("/deployments/d2") == (200, {"deployment": record})
    record |= {"last_scan_day": 5, "packages": []}
    assert s.scan("d2", 5) == (200, {"deployment": record})


def test_changes(s):                                                                 # item 23
    ok(s.release("1.0.0"))
    ok(s.release("1.2.0"))
    ok(s.advise(severity=90))
    ok(s.scan("d1", 0, libz="1.0.0"))
    before = s.exposures()
    got = ok(s.change("d1", 1, criticality=5))["deployment"]
    assert (got["criticality"], got["windows"]) == (5, [0])
    assert s.summary()["risk"] == 5 * 90
    assert ok(s.plan(1, 5))["plan"]["upgrades"] == []                         # not in its window
    got = ok(s.change("d1", 2, windows=[2, 4]))["deployment"]
    assert (got["criticality"], sorted(got["windows"])) == (5, [2, 4])
    assert ok(s.plan(2, 5))["plan"]["upgrades"] == [
        {"deployment_id": "d1", "package": "libz", "version": "1.2.0"}]
    assert ok(s.plan(7, 5))["plan"]["upgrades"] == []                    # day 0 is no longer one
    ok(s.change("d1", 7, criticality=1, windows=[0]))
    assert s.exposures() == before and s.summary()["risk"] == 90
    assert code(s.change("d9", 7, criticality=1)) == MISSING


def test_range_edges(s):                                                              # item 9
    versions = ("0.9.9", "1.0.0", "1.9.0", "1.10.0", "2.0.0", "2.0.1", "10.0.0")
    for version in versions:
        ok(s.release(version))
    ok(s.advise("HALF", ranges=[{"introduced": "1.0.0", "fixed": "1.10.0"}]))
    ok(s.advise("BELOW", ranges=[{"introduced": None, "fixed": "1.0.0"}]))
    ok(s.advise("ABOVE", ranges=[{"introduced": "2.0.1", "fixed": None}]))
    ok(s.advise("ALL", ranges=[{"introduced": None, "fixed": None}]))
    ok(s.advise("TWO", ranges=[{"introduced": "2.0.0", "fixed": "2.0.1"},
                               {"introduced": None, "fixed": "1.0.0"}]))
    want = {"0.9.9": "ALL BELOW TWO", "1.0.0": "ALL HALF", "1.9.0": "ALL HALF", "1.10.0": "ALL",
            "2.0.0": "ALL TWO", "2.0.1": "ABOVE ALL", "10.0.0": "ABOVE ALL"}
    for version, ids in want.items():
        ok(s.scan("d1", 0, libz=version))
        assert " ".join(e["advisory_id"] for e in s.exposures()) == ids, version


def test_exposure_life(s):                                                      # items 24, 25
    for version in ("1.0.0", "1.1.0", "1.2.0"):
        ok(s.release(version))
    ok(s.scan("d1", 1, libz="1.0.0"))
    ok(s.scan("d2", 1, libz="1.2.0"))
    ok(s.advise("A1", 4, severity=90))                                    # opened by publication
    row = {"deployment_id": "d1", "advisory_id": "A1", "package": "libz", "version": "1.0.0",
           "opened_day": 4, "fix_by": 11, "exploited": False, "overdue": False}
    assert s.exposures() == [row]
    ok(s.scan("d1", 6, libz="1.1.0"))                        # still exposed: the same exposure
    row["version"] = "1.1.0"
    assert s.exposures() == [row]
    ok(s.scan("d3", 11, libz="1.0.0"))
    assert s.exposures()[0] == row                                    # the fix-by day itself
    ok(s.flag("A1", 12))
    row |= {"exploited": True, "overdue": True}
    third = {**row, "deployment_id": "d3", "version": "1.0.0", "opened_day": 11, "fix_by": 18,
             "overdue": False}
    assert s.exposures() == [row, third]
    assert s.summary() == {"day": 12, "open_exposures": 2, "overdue": 1, "exploited_open": 2,
                           "risk": 3 * 90 * 50 + 90 * 10}
    ok(s.scan("d1", 13, libz="1.2.0"))
    assert s.exposures() == [third]
    ok(s.scan("d1", 13, libz="1.0.0"))                                    # reopened: a new one
    assert s.exposures()[0] == {**row, "version": "1.0.0", "opened_day": 13, "fix_by": 20,
                                "overdue": False}
    ok(s.scan("d1", 14))
    ok(s.scan("d3", 14))
    assert s.exposures() == [] and s.summary() == {**EMPTY, "day": 14}


def test_fix_by_bands(s):                                                            # item 25
    ok(s.release("1.0.0"))
    ok(s.scan("d1", 2, libz="1.0.0"))
    bands = {100: 7, 90: 7, 89: 30, 70: 30, 69: 90, 40: 90, 39: 180, 0: 180}
    for severity in bands:
        ok(s.advise(f"S{severity:03}", 5, severity=severity))
    assert {int(e["advisory_id"][1:]): e["fix_by"] - 5 for e in s.exposures()} == bands
    for day, overdue in ((12, 0), (13, 2), (35, 2), (36, 4), (95, 4), (96, 6), (185, 6), (186, 8)):
        ok(s.plan(day, 0))
        assert s.summary()["overdue"] == overdue == sum(e["overdue"] for e in s.exposures()), day


def test_listing(s):                                                            # items 10, 26
    ids = ("d1", "d1-x", "d1.x", "D1", "d10", "d2", "d:1", "d_1")
    s.reset(fleet(deployments=[{"deployment_id": d, "team_id": "t1" if i % 2 else "t2",
                                "criticality": 1, "windows": [0]} for i, d in enumerate(ids)]))
    ok(s.release("1.0.0"))
    advisories = ("A1", "A10", "A2", "a1", "A-1", "A:1", "A_1", "A.1")
    for one in advisories:
        ok(s.advise(one))
    for one in ids:
        ok(s.scan(one, 0, libz="1.0.0"))
    pairs = sorted((d, a) for d in ids for a in advisories)

    def seen(token=OPS, **params):
        body = ok(s.get("/exposures", token, **params))
        return [(e["deployment_id"], e["advisory_id"]) for e in body["exposures"]], \
            body["has_more"]

    assert seen() == (pairs, False) and seen(limit=64) == (pairs, False)
    assert seen(limit=63) == (pairs[:63], True) and seen(limit=1) == (pairs[:1], True)
    for i, pair in enumerate(pairs):
        assert seen(after="/".join(pair), limit=5) == (pairs[i + 1:i + 6], i + 6 < len(pairs))
    assert seen(after="d1/B") == (sorted(p for p in pairs if p > ("d1", "B")), False)
    assert seen(after="zz/zz") == ([], False)
    mine = [p for p in pairs if ids.index(p[0]) % 2]
    assert seen("tok-1") == (mine, False) and seen("tok-1", limit=7) == (mine[:7], True)
    assert seen("tok-1", after="d1-x/A1") == ([p for p in mine if p > ("d1-x", "A1")], False)
    assert seen(deployment_id="d1", limit=3) == ([p for p in pairs if p[0] == "d1"][:3], True)
    assert seen("tok-1", deployment_id="d1-x") == ([p for p in pairs if p[0] == "d1-x"], False)
    assert seen(deployment_id="d1", after="d1/A2")[0] == [
        p for p in pairs if p[0] == "d1" and p[1] > "A2"]
    assert code(s.get("/exposures", deployment_id="none")) == MISSING
    assert code(s.get("/exposures", "tok-1", deployment_id="d1")) == MISSING
    for bad in ("0", "501", "-1", "x", "1.5", "", "1e2"):
        assert code(s.get("/exposures", limit=bad)) == INVALID, bad
    for bad in ("d1", "d1/", "/A1", "/", "", "d1/A1/x", "d 1/A1", "d1/" + "a" * 65):
        assert code(s.get("/exposures", after=bad)) == INVALID, bad


def test_default_limit(s):                                                           # item 26
    ok(s.release("1.0.0"))
    ok(s.scan("d1", 0, libz="1.0.0"))
    for i in range(101):
        ok(s.advise(f"B{i:03}"))
    body = ok(s.get("/exposures"))
    assert len(body["exposures"]) == 100 and body["has_more"] is True
    assert [e["advisory_id"] for e in ok(s.get("/exposures", after="d1/B099"))["exposures"]] == \
        ["B100"]


def test_plans(s):                                                              # items 27 to 29
    for version in ("1.0.0", "1.1.0", "1.2.0"):
        ok(s.release(version))
    ok(s.advise())
    for one in ("d1", "d2", "d3"):
        ok(s.scan(one, 0, libz="1.0.0"))
    before = s.everything()
    assert ok(s.plan(0, 0))["plan"] == {"day": 0, "slots": 0, "upgrades": []}
    assert s.everything() == before
    assert code(s.plan(0, 5)) == (409, "already_planned")
    for day, who in ((1, ["d3"]), (3, ["d2", "d3"]), (7, ["d1", "d2", "d3"])):
        plan = ok(s.plan(day, 9))["plan"]
        assert (plan["day"], plan["slots"]) == (day, 9)
        assert sorted(plan["upgrades"], key=lambda u: u["deployment_id"]) == [
            {"deployment_id": d, "package": "libz", "version": "1.2.0"} for d in who]
    assert len(ok(s.plan(14, 2))["plan"]["upgrades"]) == 2
    assert [e["version"] for e in s.exposures()] == ["1.0.0"] * 3       # nothing ran the plan


def test_plan_with_no_way_out(s):                                               # items 27, 28
    ok(s.release("1.0.0"))
    ok(s.release("1.1.0"))
    ok(s.advise("A1", package="libq"))                     # its package has no release at all
    ok(s.advise("A2"))
    ok(s.scan("d3", 0, libz="1.1.0"))
    assert ok(s.plan(0, 9))["plan"]["upgrades"] == []        # nothing newer, and never a downgrade
    ok(s.release("1.1.1", 1))
    for up in ok(s.plan(1, 9))["plan"]["upgrades"]:                  # allowed, though no closer
        assert up == {"deployment_id": "d3", "package": "libz", "version": "1.1.1"}
    ok(s.release("1.2.0", 2))
    assert ok(s.plan(2, 9))["plan"]["upgrades"] == [
        {"deployment_id": "d3", "package": "libz", "version": "1.2.0"}]


@pytest.mark.parametrize("severity", [0, 50])
def test_plan_must_close_conflicting_advisories(s, severity):                        # item 28
    """Each newer version closes one exposure and keeps or opens another: rule 4 still asks
    for an upgrade, even at weight 0 or when the total risk would rise."""
    for version in ("1.0.0", "2.0.0"):
        ok(s.release(version))
    ok(s.advise("OLD", severity=severity, ranges=[{"introduced": None, "fixed": "2.0.0"}]))
    ok(s.advise("NEW", severity=100, ranges=[{"introduced": "2.0.0", "fixed": None}]))
    ok(s.scan("d3", 0, libz="1.0.0"))
    assert ok(s.plan(0, 1))["plan"]["upgrades"] == [
        {"deployment_id": "d3", "package": "libz", "version": "2.0.0"}]
