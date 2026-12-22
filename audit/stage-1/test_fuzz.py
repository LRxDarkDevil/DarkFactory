"""Random runs, compared answer by answer with the reference model (all items but 31)."""
import copy
import random

import pytest

from kit import named
from model import Model
from rules import inside, parse

TEAMS, PACKAGES = ("t1", "t2", "t3"), ("liba", "lib-b", "lib0")
IDS = ("d1", "d1-a", "d1.b", "D2", "d10", "d2")


class Run:
    """One seeded run: `model` says what the service must answer."""

    def __init__(self, s, seed):
        self.s, self.rng, self.model = s, random.Random(seed), Model()
        rng = self.rng
        body = {"teams": [{"team_id": t, "token": f"tok-{t}"} for t in TEAMS],
                "deployments": [{"deployment_id": d, "team_id": rng.choice(TEAMS),
                                 "criticality": rng.randint(1, 5),
                                 "windows": rng.sample(range(7), rng.randint(1, 7))}
                                for d in IDS],
                "feed_token": "F", "scanner_token": "S", "ops_token": "O"}
        s.reset(body)
        self.model.reset(body)
        self.tokens = {"feed": "F", "scanner": "S", "ops": "O",
                       **{f"team:{t}": f"tok-{t}" for t in TEAMS}}
        self.old, self.sent, self.day, self.count = ["nobody"], [], 0, 0

    def version(self):
        return ".".join(str(self.rng.choice((0, 1, 2, 9, 10))) for _ in range(3))

    def request(self):
        """A caller, a path and a body, mostly sensible."""
        rng = self.rng
        day = max(0, self.day + rng.choice((0, 0, 0, 0, 0, 0, 1, 1, 3, 20, -1)))
        kind = rng.choices(("release", "advise", "flag", "scan", "change", "token", "plan"),
                           (5, 4, 2, 7, 2, 1, 4))[0]
        released = [(p, v) for p, vs in self.model.releases.items() for v in sorted(vs)]
        if kind == "release":
            return "feed", "/releases", {"package": rng.choice(PACKAGES),
                                         "version": self.version(), "day": day}
        if kind == "advise":
            ranges = []
            for _ in range(rng.choice((1, 1, 2, 3))):
                low, high = sorted((self.version(), self.version()), key=parse)
                low, high = rng.choice(((low, high), (None, high), (low, None), (low, high)))
                if low != high:
                    ranges.append({"introduced": low, "fixed": high})
            return "feed", "/advisories", {
                "advisory_id": f"A{rng.randint(1, 60)}", "package": rng.choice(PACKAGES),
                "ranges": ranges, "severity": rng.choice((0, 39, 40, 69, 70, 89, 90, 100)),
                "likelihood": rng.randint(0, 1000), "day": day}
        if kind == "flag":
            return "feed", f"/advisories/A{rng.randint(1, 60)}/exploited", {"day": day}
        where = f"/deployments/{rng.choice(IDS)}"
        if kind == "scan":
            running = dict(rng.sample(released, min(len(released), rng.randint(0, 5))))
            packages = [{"package": p, "version": v} for p, v in running.items()]
            if rng.random() < 0.05:
                packages = [{"package": "liba", "version": self.version()}]
            return "scanner", where + "/scans", {"day": day, "packages": packages}
        if kind == "change":
            body = {"criticality": rng.randint(1, 5),
                    "windows": rng.sample(range(7), rng.randint(1, 7))}
            body.pop(rng.choice(("criticality", "windows", "neither")), None)
            return "ops", where + "/changes", {"day": day, **body}
        if kind == "token":
            who = rng.choice(({"role": "feed"}, {"role": "scanner"}, {"team_id": rng.choice(TEAMS)},
                              {"team_id": "none"}))
            return "ops", "/tokens", {**who, "day": day, "token": rng.choice(
                self.old + [f"new-{self.count}"] * 9)} if who.get("team_id") != "none" else {
                **who, "day": day, "token": f"new-{self.count}"}
        return "ops", "/plans", {"day": day, "slots": rng.choice((0, 1, 2, 3, 10, 1000))}

    def post(self):
        rng = self.rng
        self.count += 1
        if self.sent and rng.random() < 0.15:
            who, path, body, key = rng.choice(self.sent)
            if rng.random() < 0.2:
                body = {**body, "day": body["day"] + 1}
        else:
            (who, path, body), key = self.request(), f"k{self.count}"
            if rng.random() < 0.02:
                who = rng.choice(list(self.tokens))
        token = rng.choice(self.old) if rng.random() < 0.02 else self.tokens[who]
        before = copy.deepcopy(self.model) if path == "/plans" else None
        want = self.model.answer("POST", path, token, body, key)
        got = self.s.post(path, token, body, key)
        note = f"request {self.count}: POST {path} {body} as {who}, key {key}"
        if want[0] == 201 and path == "/plans" and got[0] == 201 and \
                before.keys.get((who, key)) is None:
            self.plan(before, body, got[1]["plan"], note)
            self.model.plans[body["day"]] = got[1]["plan"]
            self.model.keys[who, key] = path, dict(body), copy.deepcopy(got)
            want = got
        self.same(got, want, note)
        if want[0] in (404, 422):
            return                                          # refused before its key was used
        self.sent.append((who, path, body, key))
        self.day = self.model.day
        if path == "/tokens" and want[0] == 200:
            caller = body.get("role") or f"team:{body['team_id']}"
            if self.tokens[caller] != body["token"] and body["token"] in self.model.callers:
                self.old.append(self.tokens[caller])
                self.tokens[caller] = body["token"]

    @staticmethod
    def same(got, want, note):
        if want[0] >= 400:
            got = got[0], got[1].get("error", {}).get("code")
            want = want[0], want[1]["error"]["code"]
        else:
            got = got[0], named(got[1], want[1])
        assert got == want, note

    def plan(self, was, body, plan, note):
        """Rules 3 and 4 of spec §1 for a new plan, given the model before it."""
        assert (plan["day"], plan["slots"]) == (body["day"], body["slots"]), note
        ups, seen = plan["upgrades"], set()
        assert len(ups) <= body["slots"], note
        for up in ups:
            row = was.deployments[up["deployment_id"]]
            assert body["day"] % 7 in row["windows"], (note, up)
            assert up["version"] in was.releases[up["package"]], (note, up)
            assert parse(up["version"]) > parse(row["packages"][up["package"]]), (note, up)
            assert (up["deployment_id"], up["package"]) not in seen, (note, up)
            seen.add((up["deployment_id"], up["package"]))
        if len(ups) < body["slots"]:
            for more in was.choose(body["day"], 10 ** 6):
                assert (more["deployment_id"], more["package"]) in seen, \
                    (note, "a slot is free and this upgrade closes an exposure", more)

    def look(self):
        """Every read of every caller that may make it."""
        rng, tokens = self.rng, self.tokens
        reads = [("/summary", "ops", {}), ("/exposures", "ops", {"limit": 500})]
        reads += [("/exposures", f"team:{t}", {"limit": rng.randint(1, 9)}) for t in TEAMS]
        reads += [("/exposures", "ops", {"limit": 5, "after": f"{rng.choice(IDS)}/A{n}"})
                  for n in (1, 3)]
        reads += [(f"/deployments/{d}", who, {}) for d in IDS for who in ("ops", "team:t1")]
        reads += [("/exposures", "team:t2", {"deployment_id": d}) for d in IDS]
        reads += [(f"/advisories/A{rng.randint(1, 60)}", "ops", {}) for _ in range(3)]
        for path, who, params in reads:
            want = self.model.answer("GET", path, tokens[who], params)
            self.same(self.s.get(path, tokens[who], **params), want,
                      f"after request {self.count}: GET {path} {params} as {who}")

    def go(self, steps, every=8):
        for _ in range(steps):
            self.post()
            if self.count % every == 0:
                self.look()
        self.look()


@pytest.mark.parametrize("seed", range(12))
def test_random_run(connection, seed):
    Run(connection, seed).go(300)
    assert connection.slowest[0] < 1, connection.slowest


def moved(run, target):
    """`run`'s service exported and imported into `target`, which then replaces it."""
    status, document = run.s.call("GET", "/_test/export", None)
    assert status == 200
    target.reset()
    got = target.call("POST", "/_test/import", None, document)
    assert got[0] == 204, got
    run.s = target


@pytest.mark.parametrize("seed", range(100, 104))
def test_random_run_across_import(connection, other, seed):                          # item 34
    run = Run(connection, seed)
    for target in (other, connection, other):
        run.go(80)
        moved(run, target)
    run.go(80)


@pytest.mark.parametrize("seed", range(200, 203))
def test_random_run_across_kills(killable, seed):                             # items 4 and 33
    run = Run(killable, seed)
    for _ in range(3):
        run.go(60)
        killable.kill()
        run.look()
    run.go(60)
