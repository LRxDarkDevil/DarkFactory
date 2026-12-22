"""Strict JSON validation for the Stage 4 HTTP contract."""

import re
from package_versions import ECOSYSTEMS, version_key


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


def matching(value, pattern):
    require(type(value) is str and pattern.fullmatch(value))
    return value


def ecosystem(value):
    require(type(value) is str and value in ECOSYSTEMS)
    return value


def package(record):
    return ecosystem(record.get("ecosystem", "plain")), matching(record["package"], PACKAGE)


def version(kind, text):
    require(type(text) is str)
    try:
        return version_key(kind, text)
    except ValueError:
        raise APIError(422, "validation_failed", "Invalid version for ecosystem") from None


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


def validate_range(kind, interval):
    fields(interval, ("introduced", "fixed"))
    start, end = (None if interval[key] is None else version(kind, interval[key])
                  for key in ("introduced", "fixed"))
    require(start is None or end is None or start < end)


def validate(operation, body, advisory_ecosystem=None):
    if operation in ("release", "yank"):
        optional = ("ecosystem", "requires") if operation == "release" else ("ecosystem",)
        fields(body, ("package", "version", "day"), optional)
        kind, name = package(body)
        version(kind, body["version"])
        if "requires" in body:
            names = []
            for requirement in array(body["requires"], maximum=10):
                fields(requirement, ("package", "range"))
                other = matching(requirement["package"], PACKAGE)
                require(other != name)
                names.append(other)
                validate_range(kind, requirement["range"])
            unique(names)
    elif operation == "advisory":
        fields(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"), ("ecosystem",))
        matching(body["advisory_id"], ID)
        kind, _ = package(body)
        integer(body["severity"], 0, 100)
        integer(body["likelihood"], 0, 1000)
        for interval in array(body["ranges"], 1, 10):
            validate_range(kind, interval)
    elif operation == "amendment":
        fields(body, ("day",), ("ranges", "severity"))
        require(len(body) > 1)
        if "severity" in body:
            integer(body["severity"], 0, 100)
        if "ranges" in body:
            for interval in array(body["ranges"], 1, 10):
                validate_range(advisory_ecosystem, interval)
    elif operation == "withdrawal":
        fields(body, ("day",))
    elif operation == "exploited":
        fields(body, ("day",), ("since",))
        if "since" in body:
            integer(body["since"], 0, integer(body["day"]))
    elif operation == "acceptance":
        fields(body, ("deployment_id", "advisory_id", "until", "day"))
        matching(body["deployment_id"], ID)
        matching(body["advisory_id"], ID)
        integer(body["until"], integer(body["day"]))
    elif operation == "scan":
        fields(body, ("day", "packages"))
        packages = []
        for item in array(body["packages"], maximum=30):
            fields(item, ("package", "version"), ("ecosystem",))
            key = package(item)
            packages.append(key)
            version(key[0], item["version"])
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
    elif operation == "freeze":
        fields(body, ("deployment_id", "from", "until", "day"))
        matching(body["deployment_id"], ID)
        day = integer(body["day"])
        first = integer(body["from"], day)
        integer(body["until"], first)
    elif operation == "plan":
        fields(body, ("day", "slots"))
        integer(body["slots"], 0, 1000)
    integer(body["day"])
