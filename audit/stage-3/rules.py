"""The specification's grammars and body checks, written from the spec alone.

Used by `model.py`, the auditor's in-process reference service. `Refused` is an error answer.
"""
from __future__ import annotations

import re

from versions import ECOSYSTEMS, key, valid

PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


class Refused(Exception):
    """An error answer: a status and a code."""

    def __init__(self, status: int, code: str):
        super().__init__(f"{status} {code}")
        self.status, self.code = status, code


def invalid() -> Refused:
    return Refused(422, "validation_failed")


def need(condition: bool) -> None:
    if not condition:
        raise invalid()


def ecosystem(body: dict) -> str:
    """The ecosystem a body names, `plain` without one."""
    found = body.get("ecosystem", "plain")
    need(isinstance(found, str) and found in ECOSYSTEMS)
    return found


def version(where: str, value) -> str:
    need(isinstance(value, str) and valid(where, value))
    return value


def integer(value, low: int, high: int | None = None) -> int:
    need(type(value) is int and value >= low and (high is None or value <= high))
    return value


def matching(pattern: re.Pattern, value) -> str:
    need(isinstance(value, str) and pattern.fullmatch(value) is not None)
    return value


def fields(value, required: set, optional: frozenset = frozenset()) -> dict:
    need(isinstance(value, dict))
    need(required <= set(value) <= required | set(optional))
    return value


def text(value) -> str:
    need(isinstance(value, str) and value != "")
    return value


def windows(value) -> list:
    need(isinstance(value, list) and len(value) > 0)
    for one in value:
        integer(one, 0, 6)
    need(len(set(value)) == len(value))
    return value


def ranges(where: str, value) -> list:
    need(isinstance(value, list) and 1 <= len(value) <= 10)
    for one in value:
        fields(one, {"introduced", "fixed"})
        for bound in one.values():
            if bound is not None:
                version(where, bound)
        if one["introduced"] is not None and one["fixed"] is not None:
            need(key(where, one["introduced"]) < key(where, one["fixed"]))
    return value


def a_yank(body, *more) -> None:
    """A release without requirements and a yank have the same fields."""
    fields(body, {"package", "version", "day"}, frozenset({"ecosystem", *more}))
    matching(PACKAGE, body["package"])
    version(ecosystem(body), body["version"])
    integer(body["day"], 0)


def release(body) -> None:
    a_yank(body, "requires")
    wanted = body.get("requires", [])
    need(isinstance(wanted, list) and len(wanted) <= 10)
    names = [body["package"]]
    for one in wanted:
        fields(one, {"package", "range"})
        names.append(matching(PACKAGE, one["package"]))
        ranges(ecosystem(body), [one["range"]])
    need(len(set(names)) == len(names))


def freeze(body) -> None:
    fields(body, {"deployment_id", "from", "until", "day"})
    matching(IDENT, body["deployment_id"])
    integer(body["day"], 0)
    integer(body["from"], body["day"])
    integer(body["until"], body["from"])


def advisory(body) -> None:
    fields(body, {"advisory_id", "package", "ranges", "severity", "likelihood", "day"},
           frozenset({"ecosystem"}))
    matching(IDENT, body["advisory_id"])
    matching(PACKAGE, body["package"])
    ranges(ecosystem(body), body["ranges"])
    integer(body["severity"], 0, 100)
    integer(body["likelihood"], 0, 1000)
    integer(body["day"], 0)


def exploited(body) -> None:
    fields(body, {"day"})
    integer(body["day"], 0)


def scan(body) -> None:
    fields(body, {"day", "packages"})
    integer(body["day"], 0)
    need(isinstance(body["packages"], list))
    seen = set()
    for one in body["packages"]:
        fields(one, {"package", "version"}, frozenset({"ecosystem"}))
        name = ecosystem(one), matching(PACKAGE, one["package"])
        version(name[0], one["version"])
        need(name not in seen)
        seen.add(name)


def change(body) -> None:
    fields(body, {"day"}, frozenset({"criticality", "windows"}))
    integer(body["day"], 0)
    need(len(body) > 1)
    if "criticality" in body:
        integer(body["criticality"], 1, 5)
    if "windows" in body:
        windows(body["windows"])


def token(body) -> None:
    fields(body, {"token", "day"}, frozenset({"role", "team_id"}))
    integer(body["day"], 0)
    text(body["token"])
    need(("role" in body) != ("team_id" in body))
    if "role" in body:
        need(body["role"] in ("feed", "scanner"))
    else:
        matching(IDENT, body["team_id"])


def plan(body) -> None:
    fields(body, {"day", "slots"})
    integer(body["day"], 0)
    integer(body["slots"], 0, 1000)


def inside(v: tuple, bounds: list) -> bool:
    """Whether version key `v` is in any of `bounds`, pairs of keys or None."""
    return any((low is None or v >= low) and (high is None or v < high) for low, high in bounds)


def days_to_fix(severity: int) -> int:
    return 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180


def reset(body) -> None:
    """The body of `POST /_test/reset` (spec §4)."""
    fields(body, {"teams", "deployments", "feed_token", "scanner_token", "ops_token"})
    need(isinstance(body["teams"], list) and isinstance(body["deployments"], list))
    tokens = [text(body[f"{role}_token"]) for role in ("feed", "scanner", "ops")]
    teams, deployments = [], []
    for one in body["teams"]:
        fields(one, {"team_id", "token"})
        teams.append(matching(IDENT, one["team_id"]))
        tokens.append(text(one["token"]))
    for one in body["deployments"]:
        fields(one, {"deployment_id", "team_id", "criticality", "windows"})
        deployments.append(matching(IDENT, one["deployment_id"]))
        need(isinstance(one["team_id"], str) and one["team_id"] in teams)
        integer(one["criticality"], 1, 5)
        windows(one["windows"])
    for ids in (tokens, teams, deployments):
        need(len(set(ids)) == len(ids))
