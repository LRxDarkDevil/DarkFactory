"""Route permissions and query validation."""

import re
from dataclasses import dataclass
from urllib.parse import parse_qs, unquote, urlsplit

from validation import APIError, ID, ecosystem, integer, matching, require


@dataclass(frozen=True, slots=True)
class Route:
    name: str
    roles: tuple[str, ...] = ()
    resource: str = ""


ROUTES = {
    ("GET", "/health"): Route("health"),
    ("POST", "/_test/reset"): Route("reset"),
    ("GET", "/_test/export"): Route("export"),
    ("POST", "/_test/import"): Route("import"),
    ("POST", "/tokens"): Route("token", ("ops",)),
    ("POST", "/releases"): Route("release", ("feed",)),
    ("POST", "/yanks"): Route("yank", ("feed",)),
    ("POST", "/freezes"): Route("freeze", ("ops", "team")),
    ("POST", "/acceptances"): Route("acceptance", ("ops", "team")),
    ("POST", "/advisories"): Route("advisory", ("feed",)),
    ("GET", "/exposures"): Route("exposures", ("ops", "team")),
    ("GET", "/summary"): Route("summary", ("ops",)),
    ("POST", "/plans"): Route("plan", ("ops",)),
    ("GET", "/deployments/{}"): Route("deployment", ("ops", "team"), "deployment"),
    ("POST", "/deployments/{}/scans"): Route("scan", ("scanner",), "deployment"),
    ("POST", "/deployments/{}/changes"): Route("change", ("ops",), "deployment"),
    ("GET", "/advisories/{}"): Route("read_advisory", ("ops",), "advisory"),
    ("POST", "/advisories/{}/exploited"): Route("exploited", ("feed",), "advisory"),
    ("POST", "/advisories/{}/amendments"): Route("amendment", ("feed",), "advisory"),
    ("POST", "/advisories/{}/withdrawal"): Route("withdrawal", ("feed",), "advisory"),
}


def resolve(method, path):
    parts = path.split("/")
    target = None
    if len(parts) in (3, 4) and parts[1] in ("advisories", "deployments"):
        target = unquote(parts[2])
        parts[2] = "{}"
    return ROUTES.get((method, "/".join(parts))), target


def split(url):
    try:
        parsed = urlsplit(url)
        return parsed.path, parsed.query
    except ValueError:
        return "", ""


def exposure_args(state, caller, query):
    values = parse_qs(query, keep_blank_values=True)
    dep = values.get("deployment_id", [None])[0]
    if dep is not None:
        state.deployment(dep, caller)
    require(values.keys() <= {"deployment_id", "limit", "after", "ecosystem", "as_of", "known"})
    require(all(len(group) == 1 for key, group in values.items() if key not in ("as_of", "known")))

    limit_text = values.get("limit", ["100"])[0]
    require(re.fullmatch(r"[0-9]+", limit_text))
    limit = integer(int(limit_text), 1, 500)
    after = None
    if "after" in values:
        parts = values["after"][0].split("/")
        require(len(parts) == 2)
        after = tuple(matching(part, ID) for part in parts)
    kind = ecosystem(values["ecosystem"][0]) if "ecosystem" in values else None
    return dep, limit, after, kind, *read_time(state, values)


def requested_day(state, values):
    if "as_of" not in values:
        return state.day
    days = values["as_of"]
    require(len(days) == 1 and re.fullmatch(r"[0-9]+", days[0]))
    return integer(int(days[0]), state.history_floor, state.day)


def read_time(state, values):
    day = requested_day(state, values)
    if "known" not in values:
        return day, state.sequence
    known = values["known"]
    require("as_of" in values and len(known) == 1 and re.fullmatch(r"[0-9]+", known[0]))
    last = integer(int(known[0]), max(day, state.import_floor), state.day)
    return day, state.timeline.end(last)


def historical_day(state, query):
    values = parse_qs(query, keep_blank_values=True)
    day = requested_day(state, values)
    require("known" not in values)
    return day


def summary_time(state, query):
    return read_time(state, parse_qs(query, keep_blank_values=True))


def issue(status, code, message):
    error = APIError(status, code, message)
    return error.status, error.body
