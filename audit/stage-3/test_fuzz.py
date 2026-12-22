"""Random runs, compared answer by answer with the reference model (all items but those on
load, loss and the dashboard)."""
import copy
import random

import pytest

from kit import named
from model import Model
from versions import key as order
from versions import sample, valid

TEAMS = ("t1", "t2", "t3")
PACKAGES = (("plain", "liba"), ("plain", "lib-b"), ("wren", "liba"), ("wren", "lib0"),
            ("wren", "lib-1"), ("wren", "z"), ("heron", "liba"), ("heron", "lib-b"),
            ("heron", "app"), ("crane", "lib-b"), ("crane", "liba"))
IDS = ("d1", "d1-a", "d1.b", "D2", "d10", "d2")


def respell(ecosystem, text, rng):
    """The same version written another way, where there is one."""
    core, dash, rest = text.partition("-")
    other = {"plain": [text],
             "wren": [text.split("+")[0] + "+other.7", text.split("+")[0]],
             "heron": ["0!" + text, *([text + ".0"] if text.replace(".", "").isdigit() else [])],
             "crane": ["0:" + text, text + "-0", core + "-0" + rest if dash else text + "-00"],
             }[ecosystem]
    other = [o for o in other if valid(ecosystem, o)
             and order(ecosystem, o) == order(ecosystem, text)]
    return rng.choice(other or [text])


class Run:
    """One seeded run: `model` says what the service must answer."""

    def __init__(self, s, seed, stage=3):
        self.s, self.rng, self.model = s, random.Random(seed), Model()
        self.model.stage, self.first = stage, {}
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

    def package(self):
        """A package, and how a request names it: `plain` may be left out."""
        ecosystem, name = self.rng.choice(PACKAGES[:2] if self.model.stage == 1 else PACKAGES)
        silent = self.model.stage == 1 or ecosystem == "plain" and self.rng.random() < 0.5
        return ecosystem, {**({} if silent else {"ecosystem": ecosystem}), "package": name}

    def requires(self, ecosystem, name):
        """`requires` for a release, or nothing: other packages, released or not."""
        rng = self.rng
        if self.model.stage < 3 or rng.random() < 0.4:
            return {}
        others = [p for e, p in PACKAGES + ((ecosystem, "never"),) if e == ecosystem and p != name]
        wanted = []
        for other in rng.sample(others, rng.randint(0, min(2, len(others)))):
            low, high = sorted((sample(ecosystem, rng), sample(ecosystem, rng)),
                               key=lambda v: order(ecosystem, v))
            low, high = rng.choice(((None, None), (None, high), (low, None), (low, high)))
            if None in (low, high) or order(ecosystem, low) < order(ecosystem, high):
                wanted.append({"package": other, "range": {"introduced": low, "fixed": high}})
        return {"requires": wanted}

    def request(self):
        """A caller, a path and a body, mostly sensible."""
        rng = self.rng
        day = max(0, self.day + rng.choice((0, 0, 0, 0, 0, 0, 1, 1, 3, 20, -1)))
        kind = rng.choices(("release", "advise", "flag", "scan", "change", "token", "plan",
                            "yank", "freeze"),
                           (6, 4, 2, 7, 2, 1, 4, *((0, 0) if self.model.stage == 1 else (1, 1))))[0]
        released = [(p, v) for p, vs in self.model.releases.items() for v in vs.values()]
        ecosystem, named_ = self.package()
        if kind == "release":
            return "feed", "/releases", {**named_, "version": sample(ecosystem, rng), "day": day,
                                         **self.requires(ecosystem, named_["package"])}
        if kind == "yank":
            if released and rng.random() < 0.9:
                (ecosystem, name), text = rng.choice(released)
                return "feed", "/yanks", {"ecosystem": ecosystem, "package": name, "day": day,
                                          "version": respell(ecosystem, text, rng)}
            return "feed", "/yanks", {**named_, "version": sample(ecosystem, rng), "day": day}
        if kind == "freeze":
            start = day + rng.choice((0, 0, 1, 5))
            return rng.choice(("ops", "ops", "team:t1", "team:t2")), "/freezes", {
                "deployment_id": rng.choice(IDS + ("none",)), "from": start,
                "until": start + rng.choice((0, 1, 3)), "day": day}
        if kind == "advise":
            ranges = []
            for _ in range(rng.choice((1, 1, 2, 3))):
                low, high = sorted((sample(ecosystem, rng), sample(ecosystem, rng)),
                                   key=lambda v: order(ecosystem, v))
                low, high = rng.choice(((low, high), (None, high), (low, None), (low, high)))
                if low is None or high is None or \
                        order(ecosystem, low) != order(ecosystem, high) or rng.random() < 0.1:
                    ranges.append({"introduced": low, "fixed": high})
            return "feed", "/advisories", {
                "advisory_id": f"A{rng.randint(1, 60)}", **named_,
                "ranges": ranges, "severity": rng.choice((0, 39, 40, 69, 70, 89, 90, 100)),
                "likelihood": rng.randint(0, 1000), "day": day}
        if kind == "flag":
            return "feed", f"/advisories/A{rng.randint(1, 60)}/exploited", {"day": day}
        where = f"/deployments/{rng.choice(IDS)}"
        if kind == "scan":
            running = dict(rng.sample(released, min(len(released), rng.randint(0, 5))))
            packages = [{**({} if self.model.stage == 1 else {"ecosystem": e}), "package": p,
                         "version": respell(e, v, rng) if rng.random() < 0.4 else v}
                        for (e, p), v in running.items()]
            if rng.random() < 0.05:
                packages = [{**named_, "version": sample(ecosystem, rng)}]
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
        slot = self.model.callers.get(token), key
        known = slot in self.model.keys
        want = self.model.answer("POST", path, token, body, key)
        got = self.s.post(path, token, body, key)
        if not known and slot in self.model.keys:
            self.first[slot] = got                          # the answer its key now stands for
        elif known and self.model.keys[slot][:2] == (path, body):
            assert got == self.first[slot], ("a repeat differs", path, body, key)
        note = f"request {self.count}: POST {path} {body} as {who}, key {key}"
        if want[0] == 201 and path == "/plans" and got[0] == 201 and \
                not known:
            self.plan(self.model, body, got[1]["plan"], note)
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
        """Rules 3 and 4 of spec §1 for a new plan; a plan changes nothing `was` is asked for."""
        assert (plan["day"], plan["slots"]) == (body["day"], body["slots"]), note
        ups, seen, taken = plan["upgrades"], set(), set()
        for up in ups:
            where, package = up["deployment_id"], (up.get("ecosystem", "plain"), up["package"])
            assert was.stage == 1 or "ecosystem" in up, (note, up)
            at = order(package[0], up["version"])
            assert was.open_to_plans(where, body["day"]), (note, up)
            assert was.releases[package].get(at) == up["version"], (note, up, "as released")
            assert at not in was.yanked.get(package, ()), (note, up, "yanked")
            assert at > order(package[0], was.deployments[where]["packages"][package]), (note, up)
            assert (where, package) not in seen, (note, up)
            seen.add((where, package))
            taken.add(was.slot(where, package, at))
        assert len(taken) <= body["slots"], (note, taken)
        fits = {}
        closers = list(was.closers(body["day"], fits))
        for up in ups:
            package = up.get("ecosystem", "plain"), up["package"]
            fits.setdefault(up["deployment_id"], was.fit(up["deployment_id"])).moved[package] = \
                order(package[0], up["version"])
        for where, fit in fits.items():
            assert fit.broken(fit.moved) is None, (note, where, ups, fit.broken(fit.moved))
        if len(taken) < body["slots"]:
            for _, where, advisory, package, targets in closers:
                more = fits[where].smallest(package, targets, lambda c, where=where: len(
                    taken | {was.slot(where, p, at) for p, at in c.items()}) <= body["slots"])
                assert more is None, (note, "slots are free, and this set closes", where,
                                      advisory, more)
        return max([0, *(len(fit.moved) for fit in fits.values())])

    def past(self):
        """Reads as of earlier days, and as of days that cannot be read."""
        rng, first, last = self.rng, self.model.first, self.model.day
        reads = []
        for day in {first, last, *(rng.randint(first, last) for _ in range(4))}:
            reads += [("/summary", "ops", {"as_of": day}),
                      ("/exposures", "ops", {"as_of": day, "limit": 500}),
                      ("/exposures", f"team:{rng.choice(TEAMS)}", {"as_of": day, "limit": 3}),
                      ("/exposures", "ops", {"as_of": day, "limit": rng.randint(1, 5),
                                             "after": f"{rng.choice(IDS)}/A3",
                                             "ecosystem": rng.choice(("wren", "heron"))}),
                      ("/exposures", rng.choice(("ops", "team:t2")),
                       {"as_of": day, "deployment_id": rng.choice(IDS)})]
            reads += [(f"/deployments/{d}", rng.choice(("ops", "ops", "team:t3")),
                       {"as_of": day}) for d in IDS]
        for bad in (first - 1, last + 1, "", "x", "1.5", "-1", "1e0", " 1"):
            reads.append((rng.choice(("/summary", "/exposures", "/deployments/d1")), "ops",
                          {"as_of": bad}))
        return reads

    def look(self):
        """Every read of every caller that may make it."""
        rng, tokens = self.rng, self.tokens
        reads = [("/summary", "ops", {}), ("/exposures", "ops", {"limit": 500})]
        reads += [("/exposures", f"team:{t}", {"limit": rng.randint(1, 9)}) for t in TEAMS]
        reads += [("/exposures", "ops", {"limit": 5, "after": f"{rng.choice(IDS)}/A{n}"})
                  for n in (1, 3)]
        reads += [(f"/deployments/{d}", who, {}) for d in IDS for who in ("ops", "team:t1")]
        if self.model.stage > 2:
            reads += self.past()
        if self.model.stage > 1:
            reads += [("/exposures", who, {"ecosystem": e, "limit": n}) for n in (2, 500)
                      for e in ("plain", "wren", "heron", "crane") for who in ("ops", "team:t3")]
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


@pytest.mark.parametrize("seed", range(300, 306))
def test_random_run_from_stage_1(stage_1, connection, other, seed):              # ruling 2
    upgrade(stage_1, 1, connection, other, seed)


@pytest.mark.parametrize("seed", range(400, 406))
def test_random_run_from_stage_2(stage_2, connection, other, seed):              # items 76, 77
    upgrade(stage_2, 2, connection, other, seed)


def upgrade(old, stage, connection, other, seed):
    """A run begun on an earlier stage's service and carried on here, old keys included; the
    limit on `as_of` holds after a kill and after another export and import."""
    run = Run(old, seed, stage=stage)
    run.go(150)
    moved(run, connection)
    run.model.upgraded()
    run.look()
    for who, path, body, key in run.sent:                          # every earlier answer again
        if run.model.keys.get((who, key), (None, None))[:2] == (path, body):
            assert connection.post(path, run.tokens[who], body, key) == run.first[who, key], \
                (path, body, key)
    run.go(120)
    if connection.container:
        connection.kill()
        run.look()
    moved(run, other)
    run.go(80)
