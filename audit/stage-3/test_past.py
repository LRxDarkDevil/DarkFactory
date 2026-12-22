"""Ledger items 71 to 78: reads of an earlier day."""
import json

import pytest

from kit import INVALID, MISSING, OPS, code
from test_requirements import advise, needs, ok, release, scan

READS = ("/exposures", "/summary", "/deployments/d1")


@pytest.fixture
def lived(s):
    """Days 0, 2, 2, 2, 5, 40: scans, an advisory, a flag and changes, several on day 2."""
    for version in ("1.0.0", "2.0.0"):
        ok(release(s, "libz", version))
    ok(release(s, "app", "1.0.0", needs("libz")))
    scan(s, "d1", 0, libz="1.0.0")
    advise(s, "A1", "libz", "2.0.0", 2, severity=75)
    scan(s, "d1", 2, libz="2.0.0")
    ok(s.change("d1", 2, criticality=1))
    ok(s.change("d1", 2, criticality=4, windows=[2, 1]))
    scan(s, "d1", 2, libz="1.0.0+b", app="1.0.0")                       # reopened: day 2 again
    ok(s.flag("A1", 5))
    scan(s, "d2", 5, libz="1.0.0")
    ok(s.change("d2", 40, criticality=2))
    scan(s, "d1", 40)
    return s


def seen(s, day):
    """(summary, [(deployment, version, via, exploited, overdue)]) as of `day`."""
    summary = s.summary(as_of=day)
    assert summary["day"] == day
    return tuple(summary[k] for k in ("open_exposures", "overdue", "exploited_open", "risk")), [
        (e["deployment_id"], e["version"], e["via"], e["exploited"], e["overdue"])
        for e in s.exposures(as_of=day)]


def check(s):
    one = ("d1", "1.0.0+b", ["app"])
    assert seen(s, 0) == seen(s, 1) == ((0, 0, 0, 0), [])
    assert seen(s, 2) == seen(s, 4) == ((1, 0, 0, 300), [(*one, False, False)])
    two = ("d2", "1.0.0", ["libz"])
    assert seen(s, 5) == seen(s, 32) == ((2, 0, 2, 3000 + 3750),
                                         [(*one, True, False), (*two, True, False)])
    assert seen(s, 33) == seen(s, 35) == ((2, 1, 2, 15000 + 3750),
                                          [(*one, True, True), (*two, True, False)])
    assert seen(s, 36)[0] == seen(s, 39)[0] == (2, 2, 2, 15000 + 18750)
    assert seen(s, 40) == ((1, 1, 1, 7500), [(*two, True, True)])

    def d1(day):
        row = ok(s.get("/deployments/d1", as_of=day))["deployment"]
        return (row["criticality"], row["windows"], row["last_scan_day"],
                {p["package"]: p["version"] for p in row["packages"]})
    assert d1(0) == d1(1) == (3, [0], 0, {"libz": "1.0.0"})
    assert d1(2) == d1(39) == (4, [2, 1], 2, {"app": "1.0.0", "libz": "1.0.0+b"})
    assert d1(40) == (4, [2, 1], 40, {})
    d2 = ok(s.get("/deployments/d2", as_of=4))["deployment"]
    assert (d2["last_scan_day"], d2["packages"], d2["criticality"]) == (None, [], 5)


def test_past(lived):                                                            # items 72 to 75
    check(lived)


def test_as_of_values(lived):                                                    # items 71, 74
    s = lived
    for path in READS:
        for bad in ("41", "-1", "", "x", "1.0", "1e1", "None", "null", "true", "9" * 40, "9" * 5000,
                    "\u0661", "0x1", "1,2"):
            assert code(s.get(path, as_of=bad)) == INVALID, (path, bad)
        for good in (0, 40):
            assert s.get(path, as_of=good)[0] == 200
        assert s.get(path, as_of=40) == s.get(path)                              # ruling 5
    assert code(s.plan(90, 1))[0] == 201                      # a plan is an accepted day too
    assert s.summary(as_of=90) == s.summary() and s.summary(as_of=41)["open_exposures"] == 1
    assert code(s.release("1.0.0", 3, "old")) == (409, "stale_time")
    assert code(s.release("2.0.0", 200, "libz", ecosystem="wren"))[1] == "already_released"
    assert code(s.get("/summary", as_of=91)) == INVALID       # refused: the day did not rise


def test_who_may_read_the_past(lived):                                           # items 72, 74
    s = lived
    assert code(s.get("/summary", "tok-1", as_of=1)) == (403, "forbidden")
    assert code(s.get("/exposures", None, as_of=1)) == (401, "unauthenticated")
    assert code(s.get("/deployments/d2", "tok-1", as_of=99)) == MISSING    # 404 comes first
    assert code(s.get("/deployments/none", OPS, as_of=99)) == MISSING
    assert code(s.get("/exposures", "tok-1", as_of=5, deployment_id="d2")) == MISSING
    assert [e["deployment_id"] for e in s.exposures("tok-1", as_of=5)] == ["d1"]
    assert [e["deployment_id"] for e in s.exposures("tok-2", as_of=5)] == ["d2"]


def test_filters_in_the_past(lived):                                                 # item 72
    s = lived

    def ids(**params):
        status, body = s.get("/exposures", as_of=5, **params)
        assert status == 200, body
        return [e["deployment_id"] for e in body["exposures"]], body["has_more"]
    assert ids() == (["d1", "d2"], False) and ids(limit=1) == (["d1"], True)
    assert ids(limit=1, after="d1/A1") == (["d2"], False) and ids(after="d2/A1") == ([], False)
    assert ids(deployment_id="d2") == (["d2"], False)
    assert ids(ecosystem="wren") == (["d1", "d2"], False) and ids(ecosystem="plain")[0] == []
    for bad in ({"limit": 0}, {"after": "x"}, {"ecosystem": "npm"}):
        assert code(s.get("/exposures", as_of=5, **bad)) == INVALID


def test_past_does_not_move(lived):                                                  # item 72
    """Nothing that happens later changes an earlier day."""
    s = lived
    ok(release(s, "app", "3.0.0", needs("libz", "2.0.0"), day=50))
    advise(s, "A2", "libz", "9.0.0", 50)
    ok(s.yank("2.0.0", 50, ecosystem="wren"))
    ok(s.freeze("d1", 50, 60, 50))
    ok(s.token("tok-9", 50, team_id="t1"))
    scan(s, "d1", 51, libz="1.0.0", app="3.0.0")
    ok(s.flag("A2", 52))
    check(s)
    assert [e["deployment_id"] for e in s.exposures("tok-9", as_of=2)] == ["d1"]


def test_past_after_a_kill(lived):                                                   # item 78
    if not lived.container:
        pytest.skip("needs --container")
    lived.kill()
    check(lived)


def test_past_after_transfer(lived, other):                                          # item 78
    status, document = lived.call("GET", "/_test/export", None)
    assert status == 200
    assert other.call("POST", "/_test/import", None, json.loads(json.dumps(document)))[0] == 204
    check(other)
    ok(other.change("d1", 45, criticality=5))
    check(other)
    assert code(other.get("/summary", as_of=46)) == INVALID


@pytest.mark.parametrize("stage", [1, 2])
def test_limit_after_an_upgrade(request, s, other, stage):              # items 76, 77, ruling 2
    old = request.getfixturevalue(f"stage_{stage}")
    ok(old.release("1.0.0", 3))
    ok(old.advise(day=3))
    ok(old.scan("d1", 7, libz="1.0.0"))
    ok(old.change("d1", 7, criticality=2))
    assert code(old.release("1.0.0", 30)) == (409, "already_released")   # not an accepted day
    before = old.summary()
    document = ok(old.call("GET", "/_test/export", None))
    for target, last in ((s, 7), (other, 9)):
        target.stage_1_view = False
        assert target.call("POST", "/_test/import", None, document)[0] == 204
        for path in READS:
            assert code(target.get(path, as_of=6)) == code(target.get(path, as_of=last + 1)) \
                == INVALID
            assert target.get(path, as_of=last) == target.get(path)
        assert target.summary(as_of=7) == before
        assert target.exposures()[0]["via"] == ["libz"]
        ok(target.change("d1", 9, criticality=5))
        assert target.summary()["risk"] != before["risk"]
        if target.container:
            target.kill()
        for path in READS:
            assert code(target.get(path, as_of=6)) == INVALID
        assert target.summary(as_of=8) == {**before, "day": 8}
        document = ok(target.call("GET", "/_test/export", None))       # the second is stage 3's
