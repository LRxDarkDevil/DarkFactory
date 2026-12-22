"""Durable journal and portable transfer format."""

import base64
import hashlib
import hmac
import json
import sqlite3
import zlib

from follow_through import CONFIRMATION_WINDOW
from routes import resolve
from state import EMPTY_RESET, State
from validation import APIError, integer, require, reset


STAGE_1_FORMAT = "exposure-stage-1/journal/1"
STAGE_2_FORMAT = "exposure-stage-2/journal/1"
LEGACY_FORMAT = "exposure-stage-3/journal/1"
STAGE_3_FORMAT = "exposure-stage-3/journal/2"
FORMAT = "exposure-stage-4/journal/1"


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


def replay(state, event):
    caller, path, key, body, status, reply = event
    if status in (200, 201):
        route, target = resolve("POST", path)
        state.apply(route.name, target, body, reply)
    state.replies[(tuple(caller), key)] = (
        path, body, status, reply,
    )


def restore(initial, events, history_floor=0, follow_since=0):
    state = State(initial, history_floor, follow_since)
    for event in events:
        replay(state, event)
    return state


def follow_through_start(encoded):
    # The last accepted event can be a late scan, making this a lower bound.
    # No future plan or confirmation can use targets older than this window.
    for item in reversed(encoded):
        _, _, _, body, status, _ = json.loads(item)
        if status in (200, 201):
            return max(0, body["day"] - CONFIRMATION_WINDOW)
    return 0


def checksum_journal(initial, encoded, format_name, floor):
    digest = hashlib.sha256()
    prefix = '{"format":' + encode(format_name)
    if format_name == LEGACY_FORMAT:
        prefix += ',"history_floor":' + encode(floor)
    digest.update((prefix + ',"journal":[').encode())
    for index, event in enumerate(encoded):
        if index:
            digest.update(b",")
        digest.update(event.encode())
    digest.update(('],"reset":' + encode(initial) + '}').encode())
    return digest.hexdigest()


def compact_document(initial, encoded, floor, import_floor=0):
    journal = zlib.compress("\n".join(encoded).encode("ascii"), level=1)
    contents = {"format": FORMAT, "reset": initial, "history_floor": floor, "import_floor": import_floor,
                "journal": base64.b64encode(journal).decode("ascii")}
    return dict(contents, checksum=hashlib.sha256(encode(contents).encode()).hexdigest())


def export_document(initial, events, format_name=FORMAT, history_floor=0):
    if format_name == FORMAT:
        return compact_document(initial, map(encode, events), history_floor)
    contents = {"format": format_name, "reset": initial, "journal": events}
    if format_name == LEGACY_FORMAT:
        contents["history_floor"] = history_floor
    checksum = checksum_journal(initial, map(encode, events), format_name, history_floor)
    return dict(contents, checksum=checksum)


def read_document(document):
    try:
        require(type(document) is dict)
        format_name = document["format"]
        history_formats = (FORMAT, STAGE_3_FORMAT, LEGACY_FORMAT)
        require(format_name in (*history_formats, STAGE_2_FORMAT, STAGE_1_FORMAT))
        expected = {"format", "reset", "journal", "checksum"}
        if format_name in history_formats:
            expected.add("history_floor")
        if format_name == FORMAT:
            expected.add("import_floor")
        require(document.keys() == expected)
        initial, journal = document["reset"], document["journal"]
        floor = integer(document.get("history_floor", 0))
        checksum = document["checksum"]
        require(type(checksum) is str and checksum.isascii())
        if initial != EMPTY_RESET:
            reset(initial)

        if format_name in (FORMAT, STAGE_3_FORMAT):
            require(type(journal) is str)
            contents = {key: value for key, value in document.items() if key != "checksum"}
            expected_checksum = hashlib.sha256(encode(contents).encode()).hexdigest()
            require(hmac.compare_digest(checksum, expected_checksum))
            packed = base64.b64decode(journal, validate=True)
            encoded = zlib.decompress(packed).decode("ascii").splitlines()
            events = map(json.loads, encoded)
        else:
            require(type(journal) is list)
            encoded = list(map(encode, journal))
            expected_checksum = checksum_journal(initial, encoded, format_name, floor)
            require(hmac.compare_digest(checksum, expected_checksum))
            events = journal

        candidate = restore(initial, events, floor, follow_through_start(encoded))
        if format_name not in history_formats:
            candidate.history_floor = candidate.day
        candidate.import_floor = (integer(document["import_floor"], 0, candidate.day)
                                  if format_name == FORMAT else candidate.day)
        require(candidate.history_floor <= candidate.day)
        return candidate, encoded
    except (AttributeError, KeyError, IndexError, ValueError, TypeError, RecursionError, zlib.error):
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
        self.events = [event for event, in self.db.execute("SELECT event FROM journal ORDER BY id")]
        self.state = restore(config["reset"], map(json.loads, self.events), config["history_floor"],
                             follow_through_start(self.events))
        self.state.import_floor = config.get("import_floor", 0)

    def record(self, event):
        encoded = encode(event)
        self.db.execute("INSERT INTO journal (event) VALUES (?)", (encoded,))
        replay(self.state, event)
        self.events.append(encoded)

    def replace(self, state, encoded):
        config = {"reset": state.initial, "history_floor": state.history_floor,
                  "import_floor": state.import_floor}
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO configuration (id, body) VALUES (1, ?)",
                            (encode(config),))
            if encoded != self.events:
                self.db.execute("DELETE FROM journal")
                self.db.executemany("INSERT INTO journal (event) VALUES (?)",
                                    ((event,) for event in encoded))
        self.state = state
        self.events = encoded
