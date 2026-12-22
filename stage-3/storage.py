"""Durable journal and portable transfer format."""

import hashlib
import hmac
import json
import sqlite3

from routes import resolve
from state import EMPTY_RESET, State
from validation import APIError, integer, require, reset


STAGE_1_FORMAT = "exposure-stage-1/journal/1"
STAGE_2_FORMAT = "exposure-stage-2/journal/1"
FORMAT = "exposure-stage-3/journal/1"


def encode(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":"), sort_keys=True)


def pairs(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Duplicate JSON member")
    return result


def invalid_constant(value):
    raise ValueError(f"Invalid JSON constant: {value}")


def decode(value):
    return json.loads(value, object_pairs_hook=pairs, parse_constant=invalid_constant)


def replay(state, event, encoded_body=None):
    caller, path, key, body, status, reply = event
    if status in (200, 201):
        route, target = resolve("POST", path)
        state.apply(route.name, target, body, reply)
    state.replies[(tuple(caller), key)] = (
        path, encode(body) if encoded_body is None else encoded_body, status, reply,
    )


def restore(initial, events, history_floor=0):
    state = State(initial, history_floor)
    for event in events:
        replay(state, event)
    return state


def checksum_journal(initial, encoded, format_name, floor):
    digest = hashlib.sha256()
    prefix = '{"format":' + encode(format_name)
    if format_name == FORMAT:
        prefix += ',"history_floor":' + encode(floor)
    digest.update((prefix + ',"journal":[').encode())
    for index, event in enumerate(encoded):
        if index:
            digest.update(b",")
        digest.update(event.encode())
    digest.update(('],"reset":' + encode(initial) + '}').encode())
    return digest.hexdigest()


def export_document(initial, events, format_name=FORMAT, history_floor=0):
    contents = {"format": format_name, "reset": initial, "journal": events}
    if format_name == FORMAT:
        contents["history_floor"] = history_floor
    checksum = checksum_journal(initial, map(encode, events), format_name, history_floor)
    return dict(contents, checksum=checksum)


def read_document(document):
    try:
        require(type(document) is dict)
        format_name = document["format"]
        require(format_name in (FORMAT, STAGE_2_FORMAT, STAGE_1_FORMAT))
        expected = {"format", "reset", "journal", "checksum"}
        if format_name == FORMAT:
            expected.add("history_floor")
        require(document.keys() == expected)
        initial, events = document["reset"], document["journal"]
        require(type(events) is list)
        floor = integer(document.get("history_floor", 0))
        checksum = document["checksum"]
        require(type(checksum) is str and checksum.isascii())
        encoded = list(map(encode, events))
        expected_checksum = checksum_journal(initial, encoded, format_name, floor)
        require(hmac.compare_digest(checksum, expected_checksum))
        if initial != EMPTY_RESET:
            reset(initial)
        candidate = restore(initial, events, floor)
        if format_name != FORMAT:
            candidate.history_floor = candidate.day
        require(candidate.history_floor <= candidate.day)
        return candidate, events, encoded
    except (AttributeError, KeyError, IndexError, ValueError, TypeError, RecursionError):
        raise APIError(422, "validation_failed", "Invalid state transfer document") from None


class Store:
    def __init__(self, filename):
        self.db = sqlite3.connect(filename, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        with self.db:
            self.db.execute("CREATE TABLE IF NOT EXISTS configuration (id INTEGER PRIMARY KEY, body TEXT)")
            self.db.execute("CREATE TABLE IF NOT EXISTS journal (id INTEGER PRIMARY KEY, event TEXT)")
        self.reload()

    def reload(self):
        row = self.db.execute("SELECT body FROM configuration WHERE id=1").fetchone()
        config = decode(row[0]) if row else {"reset": EMPTY_RESET, "history_floor": 0}
        self.events = [decode(event) for event, in self.db.execute("SELECT event FROM journal ORDER BY id")]
        self.state = restore(config["reset"], self.events, config["history_floor"])

    def record(self, event, encoded_body):
        self.db.execute("INSERT INTO journal (event) VALUES (?)", (encode(event),))
        replay(self.state, event, encoded_body)
        self.events.append(event)

    def replace(self, state, events, encoded):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO configuration (id, body) VALUES (1, ?)",
                            (encode({"reset": state.initial, "history_floor": state.history_floor}),))
            self.db.execute("DELETE FROM journal")
            self.db.executemany("INSERT INTO journal (event) VALUES (?)",
                                ((event,) for event in encoded))
        self.state = state
        self.events = events
