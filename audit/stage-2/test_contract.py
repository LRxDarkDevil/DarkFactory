"""Ledger items 6 to 17, 32 and 33: grammars, errors, check order, callers, keys."""
import json

import pytest

from kit import (FEED, FORBIDDEN, INVALID, MISSING, OPS, REUSED, SCANNER, STALE, UNKNOWN, code,
                 fleet)

LONG = "a" * 64
BAD_DAYS = [-1, 1.5, "1", None, True, [], {}]
BAD_VERSIONS = ["1.0", "1.0.0.0", "01.0.0", "1.00.0", "1.0.01", "1.0.0-rc1", "v1.0.0", " 1.0.0",
                "1.0.0 ", "1.0.0\n", "", "1..0", "-1.0.0", "+1.0.0", "1.0.1234567890", "1_0.0.0",
                "\u0661.0.0", "\uff11.0.0", 1, None, True, ["1.0.0"]]
BAD_PACKAGES = ["", "-lib", "Lib", "lib_z", "lib.z", "a" * 65, "lib\n", " lib", "\u00e9", 5, None]
BAD_IDS = ["", "a" * 65, "a/b", "a b", "a\n", "\u00e9", 5, None, True, []]


def test_health(s):                                                                  # item 11
    assert s.get("/health", None)[0] == 200


REQUESTS = {
    "release": ("/releases", FEED, {"package": "libz", "version": "9.0.0", "day": 5}),
    "advisory": ("/advisories", FEED, {
        "advisory_id": "A9", "package": "libz", "ranges": [{"introduced": None, "fixed": None}],
        "severity": 1, "likelihood": 1, "day": 5}),
    "exploited": ("/advisories/A1/exploited", FEED, {"day": 5}),
    "scan": ("/deployments/d1/scans", SCANNER, {
        "day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]}),
    "change": ("/deployments/d1/changes", OPS, {"day": 5, "criticality": 2, "windows": [1]}),
    "token": ("/tokens", OPS, {"team_id": "t1", "token": "fresh", "day": 5}),
    "plan": ("/plans", OPS, {"day": 5, "slots": 1}),
    "yank": ("/yanks", FEED, {"package": "libz", "version": "1.2.0", "day": 5}),
    "freeze": ("/freezes", OPS, {"deployment_id": "d1", "from": 7, "until": 9, "day": 5}),
}


@pytest.fixture
def ready(s):
    """libz 1.0.0 and 1.2.0, A1 and d1 exposed, the day at 3."""
    assert s.release("1.0.0")[0] == s.release("1.2.0")[0] == s.advise()[0] == 201
    assert s.scan("d1", 3, libz="1.0.0")[0] == 200
    return s


def refuses(s, name, body, want=INVALID):
    path, token, _ = REQUESTS[name]
    got = code(s.post(path, token, body))
    assert got == want, f"POST {path} {str(body)[:300]} answered {got}, not {want}"


@pytest.mark.parametrize("name", REQUESTS)
def test_bodies(ready, name):                                                # items 6, 12, 32
    s, (path, token, good) = ready, REQUESTS[name]
    before = s.everything()
    for field in good:
        if name != "change" or field == "day":
            refuses(s, name, {k: v for k, v in good.items() if k != field})
        refuses(s, name, {**good, field: None})
        refuses(s, name, {**good, field: {}})
    refuses(s, name, {**good, "extra": 1})
    for day in BAD_DAYS:
        refuses(s, name, {**good, "day": day})
    for body in ([], [good], "text", 5, None, True, {}):
        refuses(s, name, body)
    for raw in (b"", b"{", b"nonsense", json.dumps(good).encode()[:-1], b"\xff\xfe{}",
                json.dumps(good).encode() + b"x"):
        got = code(s.call("POST", path, token, key="k-raw", raw=raw))
        assert got == INVALID, f"POST {path} raw {raw[:60]} answered {got}"
    for key in (None, "", "k" * 201):
        got = code(s.call("POST", path, token, good, key))
        assert got == INVALID, f"POST {path} with key {key!r:.20} answered {got}"
    assert s.everything() == before
    assert s.post(path, token, good, "k" * 200)[0] in (200, 201)


def test_versions(ready):                                                             # item 8
    s, scan = ready, REQUESTS["scan"][2]
    advisory = REQUESTS["advisory"][2]
    for bad in BAD_VERSIONS:
        refuses(s, "release", {"package": "libz", "version": bad, "day": 5})
        refuses(s, "scan", {**scan, "packages": [{"package": "libz", "version": bad}]})
        if bad is not None:
            for bounds in ({"introduced": bad, "fixed": None}, {"introduced": None, "fixed": bad}):
                refuses(s, "advisory", {**advisory, "ranges": [bounds]})
    for good in ("0.0.0", "999999999.999999999.999999999", "1.10.0", "1.9.0", "10.0.0"):
        assert s.release(good, 5)[0] == 201, good


def test_ranges(ready):                                                          # items 9, 19
    good = REQUESTS["advisory"][2]
    one = {"introduced": "1.0.0", "fixed": "1.2.0"}
    for ranges in ([], [one] * 11, one, "1.0.0", [None], [[]], [{}], [{"introduced": "1.0.0"}],
                   [{"fixed": "1.0.0"}], [{**one, "more": 1}],
                   [{"introduced": "1.2.0", "fixed": "1.2.0"}],
                   [{"introduced": "1.10.0", "fixed": "1.9.0"}],
                   [one, {"introduced": "2.0.0", "fixed": "1.0.0"}]):
        refuses(ready, "advisory", {**good, "ranges": ranges})
    ten = {**good, "ranges": [one] * 9 + [{"introduced": "1.9.0", "fixed": "1.10.0"}]}
    assert ready.post("/advisories", FEED, ten)[0] == 201


def test_names_and_numbers(ready):                                       # items 10, 19, 23, 29
    s = ready
    release, advisory, scan, change, plan, token = (
        REQUESTS[n][2] for n in ("release", "advisory", "scan", "change", "plan", "token"))
    for bad in BAD_PACKAGES:
        refuses(s, "release", {**release, "package": bad})
        refuses(s, "advisory", {**advisory, "package": bad})
        refuses(s, "scan", {**scan, "packages": [{"package": bad, "version": "1.0.0"}]})
    for bad in BAD_IDS:
        refuses(s, "advisory", {**advisory, "advisory_id": bad})
    for field, wrong in (("severity", (-1, 101, 1.5, "5", True)),
                         ("likelihood", (-1, 1001, 0.5, "5", False))):
        for bad in wrong:
            refuses(s, "advisory", {**advisory, field: bad})
    one = {"package": "libz", "version": "1.0.0"}
    for bad in (one, "libz", [one, one], [one, {**one, "version": "1.2.0"}], [None], ["libz"],
                [{**one, "more": 1}], [{"package": "libz"}], [{"version": "1.0.0"}]):
        refuses(s, "scan", {**scan, "packages": bad})
    refuses(s, "change", {"day": 5})
    for bad in (0, 6, -1, 2.5, "3", True):
        refuses(s, "change", {"day": 5, "criticality": bad})
    for bad in ([], [7], [-1], [1, 1], ["1"], [True], [1.5], 1, "1"):
        refuses(s, "change", {"day": 5, "windows": bad})
        refuses(s, "change", {"day": 5, "criticality": 3, "windows": bad})
    for bad in (-1, 1001, 1.5, "1", True):
        refuses(s, "plan", {**plan, "slots": bad})
    for bad in ({"role": "ops"}, {"role": "team"}, {"role": 1}, {}, {"team_id": 5},
                {"role": "feed", "team_id": "t1"}, {"role": None, "team_id": "t1"}):
        refuses(s, "token", {"token": "fresh", "day": 5, **bad})
    for bad in ("", 5, True, []):
        refuses(s, "token", {**token, "token": bad})
    assert s.summary()["day"] == 3
    good = [("advisory", {**advisory, "advisory_id": "Z_.:-9" + LONG[6:], "package": LONG,
                          "severity": 0, "likelihood": 0}),
            ("advisory", {**advisory, "severity": 100, "likelihood": 1000}),
            ("release", {**release, "package": "0-" + LONG[2:]}),
            ("plan", {"day": 5, "slots": 1000}), ("plan", {"day": 6, "slots": 0})]
    for name, body in good:
        path, caller, _ = REQUESTS[name]
        got = s.post(path, caller, body)
        assert got[0] == 201, (body, got)


def test_callers(ready):                                                        # items 15, 16
    s, teams = ready, ("tok-1", "tok-2")
    for name, (path, owner, body) in REQUESTS.items():
        for token in (FEED, SCANNER, OPS, *teams):
            if token != owner and not (name == "freeze" and token in teams):
                assert code(s.post(path, token, body)) == FORBIDDEN, (name, token)
        for token in (None, "nobody", owner.upper(), owner + "x"):
            assert code(s.call("POST", path, token, body, "k1")) == UNKNOWN, (name, token)
        for header in (owner, f"Basic {owner}", "Bearer"):
            got = code(s.call("POST", path, None, body, "k1", headers={"Authorization": header}))
            assert got == UNKNOWN, (name, header, got)
    for path in ("/summary", "/advisories/A1"):
        assert s.get(path)[0] == 200
        for token in (FEED, SCANNER, *teams):
            assert code(s.get(path, token)) == FORBIDDEN, (path, token)
    for path in ("/exposures", "/deployments/d1"):
        for token in (FEED, SCANNER):
            assert code(s.get(path, token)) == FORBIDDEN, (path, token)
    for path in ("/summary", "/exposures", "/deployments/d1", "/advisories/A1"):
        assert code(s.get(path, None)) == code(s.get(path, "nobody")) == UNKNOWN
    assert s.get("/deployments/d1", "tok-1")[0] == s.get("/deployments/d1", OPS)[0] == 200
    assert code(s.get("/deployments/d1", "tok-2")) == MISSING
    assert code(s.get("/deployments/none", "tok-2")) == code(s.get("/deployments/none")) == MISSING
    assert code(s.get("/advisories/none")) == MISSING


def test_check_order(ready):                                                         # item 13
    s = ready
    bad, old = {"nonsense": 1}, {"day": 0}
    # token, then permission, then path, then body
    assert code(s.call("POST", "/deployments/none/scans", "nobody", bad)) == UNKNOWN
    assert code(s.call("POST", "/deployments/none/scans", FEED, bad)) == FORBIDDEN
    assert code(s.call("POST", "/deployments/none/scans", SCANNER, bad)) == MISSING
    assert code(s.call("POST", "/deployments/none/changes", OPS, bad)) == MISSING
    assert code(s.call("POST", "/advisories/none/exploited", FEED, bad)) == MISSING
    assert code(s.call("POST", "/advisories/none/exploited", FEED, raw=b"{")) == MISSING
    assert code(s.get("/advisories/none", FEED)) == FORBIDDEN
    assert code(s.get("/exposures", FEED, limit="0")) == FORBIDDEN
    # body before a repeated key, before stale_time
    first = s.release("3.0.0", 3, key="used")
    assert first[0] == 201
    assert code(s.post("/releases", FEED, bad, "used")) == INVALID
    assert code(s.release("3.0", 0)) == INVALID
    # a repeated key before stale_time and state
    assert s.release("4.0.0", 9)[0] == 201
    assert s.release("3.0.0", 3, key="used") == first
    assert code(s.release("3.0.0", 0, key="used")) == REUSED
    # stale_time before state
    assert code(s.release("3.0.0", 1)) == STALE
    assert code(s.advise("A1", 1)) == STALE
    assert code(s.scan("d1", 1, libz="7.7.7")) == STALE
    assert code(s.token(OPS, 1, team_id="t1")) == STALE
    assert code(s.token("new", 1, team_id="none")) == STALE
    assert s.flag("A1", 9)[0] == 200
    assert code(s.post("/advisories/A1/exploited", FEED, old)) == STALE
    assert s.plan(9)[0] == 201
    assert code(s.plan(3)) == STALE


@pytest.mark.parametrize("name", REQUESTS)
def test_stale_time(ready, name):                                                     # item 7
    s, (path, token, good) = ready, REQUESTS[name]
    before = s.everything()
    assert code(s.post(path, token, {**good, "day": 2})) == STALE
    assert s.everything() == before
    status, _ = s.post(path, token, {**good, "day": 3})                  # the same day is fine
    assert status in (200, 201)
    assert s.summary()["day"] == 3


def test_only_success_raises_the_day(ready):                                          # item 7
    s = ready
    assert code(s.release("1.0.0", 50))[1] == "already_released"
    assert code(s.advise("A1", 50))[1] == "already_exists"
    assert code(s.scan("d1", 50, libz="8.8.8"))[1] == "unknown_release"
    assert code(s.token(OPS, 50, role="feed"))[1] == "token_taken"
    assert code(s.token("new", 50, team_id="none")) == MISSING
    assert code(s.plan(50, 1001)) == INVALID
    assert s.summary()["day"] == 3
    assert s.release("5.0.0", 1000000)[0] == 201
    assert s.summary()["day"] == 1000000


def test_keys(ready):                                                           # items 32, 33
    s = ready
    for name, (path, token, body) in REQUESTS.items():
        first = s.post(path, token, body, f"key-{name}")
        assert first[0] in (200, 201), (name, first)
        assert s.post(path, token, body, f"key-{name}") == first, name
        assert code(s.post(path, token, {**body, "day": 6}, f"key-{name}")) == REUSED, name
    # another path of the same caller, same body
    assert code(s.post("/deployments/d2/scans", SCANNER, REQUESTS["scan"][2], "key-scan")) == REUSED
    # the same key of another caller is another key
    assert s.scan("d2", 5, key="key-release")[0] == 200
    # refusals are remembered, even once the request would succeed
    refused = s.scan("d2", 5, key="early", libz="6.0.0")
    assert refused[0] == 409
    stale = s.release("6.0.0", 1, key="stale")
    assert code(stale) == STALE
    assert s.release("6.0.0", 5)[0] == 201
    assert s.scan("d2", 5, key="early", libz="6.0.0") == refused
    assert s.get("/deployments/d2")[1]["deployment"]["packages"] == []
    assert s.release("6.0.0", 1, key="stale") == stale
    # a retry long after its day still answers, and changes nothing
    assert s.release("7.0.0", 90)[0] == 201
    before = s.everything()
    for name, (path, token, body) in REQUESTS.items():
        assert s.post(path, token, body, f"key-{name}")[0] in (200, 201), name
    assert s.everything() == before


def test_tokens(ready):                                                         # items 17, 32
    s = ready
    status, body = s.token("team-new", 4, team_id="t1")
    assert (status, body) == (200, {"token": {"team_id": "t1", "day": 4}})
    assert code(s.get("/deployments/d1", "tok-1")) == UNKNOWN
    assert s.get("/deployments/d1", "team-new")[0] == 200
    first = s.release("2.0.0", 4, key="mine")
    assert s.token("feed-new", 4, role="feed") == (200, {"token": {"role": "feed", "day": 4}})
    release = {"package": "libz", "version": "2.0.0", "day": 4}
    assert code(s.post("/releases", FEED, release, "mine")) == UNKNOWN
    assert s.post("/releases", "feed-new", release, "mine") == first
    assert code(s.post("/releases", "feed-new", {**release, "day": 5}, "mine")) == REUSED
    assert s.token("scan-new", 4, role="scanner")[0] == 200
    assert code(s.scan("d1", 4)) == UNKNOWN
    for taken in ("tok-1", "team-new", "tok-2", FEED, "feed-new", SCANNER, "scan-new", OPS):
        for who in ({"team_id": "t1"}, {"role": "feed"}):
            assert code(s.token(taken, 4, **who)) == (409, "token_taken"), (taken, who)
    assert code(s.token("another", 4, team_id="t9")) == MISSING
    assert s.token("another", 4, team_id="t2")[0] == 200           # a refusal burnt no token


def test_reset(ready):                                                               # item 14
    s, good = ready, fleet()
    before = s.everything()
    team, one = good["teams"][0], good["deployments"][0]
    bad = [{k: v for k, v in good.items() if k != field} for field in good]
    bad += [{**good, "extra": 1}, [], None, {**good, "teams": {}}, {**good, "deployments": None}]
    bad += [{**good, "teams": [*good["teams"], extra]} for extra in (
        team, {**team, "token": "x"}, {"team_id": "t3", "token": "tok-1"},
        {"team_id": "t3", "token": OPS}, {"team_id": "t3", "token": ""}, {"team_id": "t3"},
        {"team_id": "t 3", "token": "x"}, {"team_id": "", "token": "x"},
        {"team_id": "t3", "token": 5}, {"team_id": "t3", "token": "x", "more": 1}, None)]
    bad += [{**good, "deployments": [*good["deployments"], {**one, "deployment_id": "d9", **c}]}
            for c in ({"deployment_id": "d1"}, {"deployment_id": "d/9"}, {"deployment_id": 9},
                      {"team_id": "t9"}, {"criticality": 0}, {"criticality": 6},
                      {"criticality": True}, {"criticality": "3"}, {"windows": []},
                      {"windows": [7]}, {"windows": [1, 1]}, {"windows": [-1]},
                      {"windows": [True]}, {"windows": 1}, {"more": 1})]
    bad += [{**good, "feed_token": t} for t in ("", OPS, "tok-2", 5, None)]
    for body in bad:
        got = code(s.call("POST", "/_test/reset", None, body))
        assert got == INVALID, (body, got)
    assert code(s.call("POST", "/_test/reset", None, raw=b"{")) == INVALID
    assert s.everything() == before
    s.release("9.9.9", 3, key="again")
    s.reset()
    assert s.summary() == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0,
                           "risk": 0}
    assert code(s.get("/advisories/A1")) == MISSING
    assert s.get("/deployments/d1")[1]["deployment"]["last_scan_day"] is None
    assert s.release("1.0.0", 0, key="again")[0] == 201                 # keys went with the rest


def test_ruling_on_keys_of_refusals(ready):                                      # ruling 1
    """Refused before the key step: the key is unused. An unknown team is found after it."""
    s = ready
    path, token, body = REQUESTS["release"]
    assert code(s.post(path, token, {**body, "version": "9"}, "once")) == INVALID
    assert s.post(path, token, body, "once")[0] == 201
    assert code(s.flag("LATER", 5, key="flag")) == MISSING
    assert s.advise("LATER", 5)[0] == 201
    assert s.flag("LATER", 5, key="flag")[0] == 200
    unknown = s.token("given", 5, key="team", team_id="t9")
    assert code(unknown) == MISSING
    assert s.token("given", 5, key="team", team_id="t9") == unknown
    assert code(s.token("given", 5, key="team", team_id="t2")) == REUSED
