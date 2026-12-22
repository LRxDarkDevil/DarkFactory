"""The specification's grammars and body checks, written from the spec alone.

Used by `model.py`, the auditor's in-process reference service. `Refused` is an error answer.
"""
from __future__ import annotations

import re

VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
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


_PARSED: dict[str, tuple] = {}


def parse(text: str) -> tuple[int, int, int]:
    """A valid version as comparable numbers."""
    found = _PARSED.get(text)
    if found is None:
        found = _PARSED[text] = tuple(int(p) for p in text.split("."))
    return found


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


def ranges(value) -> list:
    need(isinstance(value, list) and 1 <= len(value) <= 10)
    for one in value:
        fields(one, {"introduced", "fixed"})
        for bound in one.values():
            if bound is not None:
                matching(VERSION, bound)
        if one["introduced"] is not None and one["fixed"] is not None:
            need(parse(one["introduced"]) < parse(one["fixed"]))
    return value


def release(body) -> None:
    fields(body, {"package", "version", "day"})
    matching(PACKAGE, body["package"])
    matching(VERSION, body["version"])
    integer(body["day"], 0)


def advisory(body) -> None:
    fields(body, {"advisory_id", "package", "ranges", "severity", "likelihood", "day"})
    matching(IDENT, body["advisory_id"])
    matching(PACKAGE, body["package"])
    ranges(body["ranges"])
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
        fields(one, {"package", "version"})
        matching(PACKAGE, one["package"])
        matching(VERSION, one["version"])
        need(one["package"] not in seen)
        seen.add(one["package"])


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
    """Whether parsed version `v` is in any of `bounds`, pairs of parsed versions or None."""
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
