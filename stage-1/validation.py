"""Strict JSON validation for the Stage 1 HTTP contract."""

import re
from functools import lru_cache


class APIError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.body = {"error": {"code": code, "message": message}}


def require(condition, message="Invalid request fields or values"):
    if not condition:
        raise APIError(422, "validation_failed", message)


def fields(value, required, optional=()):
    require(type(value) is dict)
    keys = value.keys()
    require(set(required) <= keys <= set(required).union(optional))
    return value


def integer(value, minimum=0, maximum=None):
    require(type(value) is int and value >= minimum
            and (maximum is None or value <= maximum))
    return value


def array(value, minimum=0, maximum=None):
    require(type(value) is list and len(value) >= minimum
            and (maximum is None or len(value) <= maximum))
    return value


def nonempty(value):
    require(type(value) is str and bool(value))
    return value


def unique(values):
    require(len(values) == len(set(values)))


ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")


def matching(value, pattern):
    require(type(value) is str and pattern.fullmatch(value))
    return value


@lru_cache(maxsize=8192)
def version_number(value):
    return tuple(map(int, value.split(".")))


def version(value):
    return version_number(matching(value, VERSION))


def windows(value):
    for entry in array(value, 1, 7):
        integer(entry, 0, 6)
    unique(value)


def reset(body):
    fields(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    tokens = [nonempty(body[field]) for field in ("feed_token", "scanner_token", "ops_token")]
    team_ids = []
    for team in array(body["teams"]):
        fields(team, ("team_id", "token"))
        team_ids.append(matching(team["team_id"], ID))
        tokens.append(nonempty(team["token"]))
    unique(tokens)
    unique(team_ids)

    teams = set(team_ids)
    deployment_ids = []
    for deployment in array(body["deployments"]):
        fields(deployment, ("deployment_id", "team_id", "criticality", "windows"))
        deployment_ids.append(matching(deployment["deployment_id"], ID))
        require(matching(deployment["team_id"], ID) in teams)
        integer(deployment["criticality"], 1, 5)
        windows(deployment["windows"])
    unique(deployment_ids)


def validate(operation, body):
    if operation == "release":
        fields(body, ("package", "version", "day"))
        matching(body["package"], PACKAGE)
        version(body["version"])
    elif operation == "advisory":
        fields(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
        matching(body["advisory_id"], ID)
        matching(body["package"], PACKAGE)
        integer(body["severity"], 0, 100)
        integer(body["likelihood"], 0, 1000)
        for interval in array(body["ranges"], 1, 10):
            fields(interval, ("introduced", "fixed"))
            start, end = (None if interval[key] is None else version(interval[key])
                          for key in ("introduced", "fixed"))
            require(start is None or end is None or start < end)
    elif operation == "exploited":
        fields(body, ("day",))
    elif operation == "scan":
        fields(body, ("day", "packages"))
        packages = []
        for item in array(body["packages"], maximum=30):
            fields(item, ("package", "version"))
            packages.append(matching(item["package"], PACKAGE))
            version(item["version"])
        unique(packages)
    elif operation == "change":
        fields(body, ("day",), ("criticality", "windows"))
        require(len(body) > 1)
        if "criticality" in body:
            integer(body["criticality"], 1, 5)
        if "windows" in body:
            windows(body["windows"])
    elif operation == "token":
        fields(body, ("token", "day"), ("team_id", "role"))
        require(len(body) == 3)
        nonempty(body["token"])
        if "team_id" in body:
            matching(body["team_id"], ID)
        else:
            require(body["role"] in ("feed", "scanner"))
    elif operation == "plan":
        fields(body, ("day", "slots"))
        integer(body["slots"], 0, 1000)
    integer(body["day"])
