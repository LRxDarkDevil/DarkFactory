"""Ledger items 4, 5, 33 and 34: concurrent requests, kills, export and import."""
import copy
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from kit import FEED, INVALID, OPS, SCANNER, code, fleet


def together(count, act):
    """`act(i)` for each i, all released at the same moment."""
    gate = threading.Barrier(count)

    def one(i):
        gate.wait()
        return act(i)
    with ThreadPoolExecutor(count) as pool:
        return list(pool.map(one, range(count)))


def filled(s):
    for version in ("1.0.0", "1.1.0", "1.2.0"):
        assert s.release(version)[0] == 201
    for one in ("A1", "A2"):
        assert s.advise(one)[0] == 201
    for one in ("d1", "d2", "d3"):
        assert s.scan(one, 0, libz="1.0.0")[0] == 200


RACES = {
    "release": (lambda s, i, k: s.release("5.0.0", 1, key=k), "already_released"),
    "advisory": (lambda s, i, k: s.advise("A9", 1, key=k), "already_exists"),
    "flag": (lambda s, i, k: s.flag("A1", 1, key=k), "already_exploited"),
    "token": (lambda s, i, k: s.token("wanted", 1, key=k, team_id="t1"), "token_taken"),
    "yank": (lambda s, i, k: s.yank("1.2.0", 1, key=k), "already_yanked"),
    "plan": (lambda s, i, k: s.plan(3, 5, key=k), "already_planned"),
}


@pytest.mark.parametrize("name", RACES)
def test_one_winner(s, name):                                                         # item 5
    filled(s)
    act, refusal = RACES[name]
    answers = together(50, lambda i: act(s, i, f"key-{i}"))
    won = [a for a in answers if a[0] in (200, 201)]
    assert len(won) == 1, [code(a) for a in answers]
    assert {code(a) for a in answers if a[0] >= 400} == {(409, refusal)}


@pytest.mark.parametrize("name", RACES)
def test_one_key(s, name):                                                      # items 5, 33
    filled(s)
    answers = together(50, lambda i: RACES[name][0](s, i, "same"))
    assert answers[0][0] in (200, 201) and all(a == answers[0] for a in answers), \
        [code(a) for a in answers]


def test_days_rise_under_load(s):                                               # items 5, 7
    filled(s)
    for i in range(1, 51):
        assert s.release(f"3.0.{i}")[0] == 201
    answers = together(50, lambda i: s.scan("d1", i + 1, libz=f"3.0.{i + 1}"))
    assert {code(a) for a in answers} <= {(200, None), (409, "stale_time")}
    assert answers[49][0] == 200 and s.summary()["day"] == 50
    record = s.get("/deployments/d1")[1]["deployment"]
    assert record["packages"] == [{"package": "libz", "version": "3.0.50"}]
    assert record["last_scan_day"] == 50


def test_reads_see_whole_states(s):                                                   # item 5
    filled(s)
    stop, seen = threading.Event(), []

    def reader(_):
        while not stop.is_set():
            rows = s.exposures(deployment_id="d1")
            seen.append(len(rows))
            total = s.summary()
            assert total["open_exposures"] in (4, 6) and \
                total["risk"] == 75 * 2 * (6 + 3 * (total["open_exposures"] == 6)), total

    with ThreadPoolExecutor(8) as pool:
        readers = [pool.submit(reader, i) for i in range(8)]
        try:
            for i in range(80):
                assert s.scan("d1", 0, libz="1.2.0" if i % 2 else "1.0.0")[0] == 200
        finally:
            stop.set()
        for one in readers:
            one.result()
    assert set(seen) <= {0, 2} and seen, set(seen)


def test_kill_keeps_everything(killable):                                       # items 4, 33
    s = killable
    filled(s)
    plan = s.plan(3, 2, key="plan")
    refused = s.scan("d1", 3, key="refused", libz="9.9.9")
    assert s.change("d1", 3, criticality=5, windows=[1, 4])[0] == 200
    assert s.token("tok-new", 3, key="token", team_id="t1")[0] == 200
    assert s.flag("A2", 4)[0] == 200
    before = s.everything()
    s.kill()
    assert s.everything() == before
    assert s.plan(3, 2, key="plan") == plan
    assert s.scan("d1", 3, key="refused", libz="9.9.9") == refused
    assert s.get("/deployments/d1", "tok-1")[0] == 401
    assert s.get("/deployments/d1", "tok-new")[0] == 200
    assert code(s.token("tok-1", 4, team_id="t2")) == (409, "token_taken")
    assert code(s.plan(4, 2)) == (201, None) and code(s.release("1.0.0", 3))[1] == "stale_time"
    s.reset()                                                  # a reset is an answer to keep too
    s.kill()
    assert s.summary()["day"] == 0 and s.get("/advisories/A1")[0] == 404


@pytest.mark.parametrize("wait", [0.15, 0.4, 0.9])
def test_kill_under_load(killable, wait):                                   # items 4, 5, 33
    """Kill while 24 callers write. Each answered write must stand, and each write that got
    no answer must be repeatable with its key, whether or not it had been carried out."""
    s, answered, lost, stop = killable, {}, [], threading.Event()
    filled(s)

    def send(name):
        kind, who, i = name
        if kind == "release":
            return s.release(f"{who + 4}.0.{i}", 1, key=f"{name}")
        if kind == "advise":
            return s.advise(f"B{who}-{i}", 1, key=f"{name}")
        return s.scan("d1", 1, key=f"{name}", libz="1.0.0" if i % 2 else "1.2.0")

    def writer(who):
        i = 0
        while not stop.is_set():
            name = (("release", "advise", "scan")[who % 3], who, i)
            try:
                answered[name] = send(name)
            except (httpx.HTTPError, ValueError, RuntimeError):
                lost.append(name)
                return
            i += 1

    pool = ThreadPoolExecutor(24)
    writers = [pool.submit(writer, who) for who in range(24)]
    time.sleep(wait)
    s.docker("kill", "--signal", "KILL", s.container)
    stop.set()
    for one in writers:
        one.result()
    pool.shutdown()
    s.docker("start", s.container)
    s.ready()
    assert len(answered) > 24 and all(a[0] in (200, 201) for a in answered.values())
    listed = {e["advisory_id"] for e in s.exposures(deployment_id="d2")}
    if len(listed) < 500:
        assert {f"B{n[1]}-{n[2]}" for n in answered if n[0] == "advise"} <= listed
    again = together(24, lambda t: [n for n in list(answered)[t::24] if send(n) != answered[n]])
    assert not any(again), again
    for name in lost:
        assert send(name)[0] in (200, 201), name


def exported(s):
    status, document = s.call("GET", "/_test/export", None)
    assert status == 200
    return document


def test_transfer(s, other):                                                        # item 34
    filled(s)
    plan = s.plan(3, 2, key="plan")
    stale = s.release("8.0.0", 1, key="stale")
    assert s.token("tok-new", 3, team_id="t1")[0] == 200
    assert s.change("d2", 5, criticality=1, windows=[6])[0] == 200
    before, document = s.everything(), exported(s)
    assert exported(s) == document                                  # an export changes nothing
    other.reset(fleet(feed_token="else", teams=[{"team_id": "zz", "token": "zz"}],
                      deployments=[]))
    assert other.call("POST", "/_test/import", None, document)[0] == 204
    assert other.everything() == before
    assert other.plan(3, 2, key="plan") == plan
    assert other.release("8.0.0", 1, key="stale") == stale
    assert code(other.plan(3, 2)) == code(s.plan(3, 2)) == (409, "stale_time")
    assert other.get("/deployments/d1", "tok-1")[0] == 401
    assert other.get("/deployments/d1", "tok-new")[0] == 200
    assert code(other.token("tok-1", 5, team_id="t2")) == (409, "token_taken")
    assert code(other.post("/releases", "else", {"package": "a", "version": "1.0.0",
                                                 "day": 5})) == (401, "unauthenticated")
    assert s.everything() == before


def refused_import(s, document, before):
    assert code(s.call("POST", "/_test/import", None, document)) == INVALID, str(document)[:200]
    assert s.everything() == before


def test_foreign_documents(s):                                                      # item 34
    filled(s)
    before, document = s.everything(), exported(s)
    for bad in ({}, [], None, 5, "text", {"format": "other", "version": 1}, fleet(),
                {"teams": [], "deployments": []}, [document], {"export": document}):
        refused_import(s, bad, before)
    assert code(s.call("POST", "/_test/import", None, raw=b"{")) == INVALID
    for name in document:
        refused_import(s, {k: v for k, v in document.items() if k != name}, before)
        refused_import(s, {**document, name: None}, before)
    refused_import(s, {**document, "unexpected": 1}, before)
    assert s.call("POST", "/_test/import", None, document)[0] == 204


def test_altered_document(s):                                                       # item 34
    """A document changed in one place is not one the service produced."""
    filled(s)
    before, document = s.everything(), exported(s)
    text = json.dumps(document)
    altered = [json.loads(text.replace(a, b)) for a, b in
               (('"1.1.0"', '"1.1"'), ('"libz"', '"LIBZ"'), ('"d1"', '"d 1"')) if a in text]
    for bad in altered:
        refused_import(s, bad, before)
    longer = copy.deepcopy(document)
    for name, value in longer.items():
        if isinstance(value, list) and value:
            refused_import(s, {**document, name: value + ["nonsense"]}, before)


def test_import_then_kill(killable, other):                                     # items 4, 34
    filled(other)
    before, document = other.everything(), exported(other)
    assert killable.call("POST", "/_test/import", None, document)[0] == 204
    killable.kill()
    assert killable.everything() == before


def test_wrong_callers_race(s):                                                 # items 5, 32
    """The same key used by three callers at once stays three keys."""
    filled(s)
    calls = [("/releases", FEED, {"package": "libz", "version": "6.0.0", "day": 1}),
             ("/deployments/d1/scans", SCANNER, {"day": 1, "packages": []}),
             ("/plans", OPS, {"day": 1, "slots": 0})]
    answers = together(48, lambda i: s.post(*calls[i % 3], "shared"))
    assert [a[0] for a in answers] == [201, 200, 201] * 16
