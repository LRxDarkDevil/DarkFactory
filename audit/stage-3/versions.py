"""Version text and order per ecosystem, written from the stage 2 specification alone.

`key` gives what a version sorts by. `compare` walks two texts by the specification's rules
without using `key`, so each checks the other.
"""
from __future__ import annotations

import functools
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
NUMBER = "(?:0|[1-9][0-9]{0,8})"
IDS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
GRAMMAR = {
    "plain": re.compile(rf"{NUMBER}\.{NUMBER}\.{NUMBER}"),
    "wren": re.compile(rf"({NUMBER}\.{NUMBER}\.{NUMBER})(?:-({IDS}))?(?:\+{IDS})?"),
    "heron": re.compile(rf"(?:({NUMBER})!)?({NUMBER}(?:\.{NUMBER}){{0,4}})"
                        rf"(?:(a|b|rc|\.post|\.dev)({NUMBER}))?"),
    "crane": re.compile(rf"(?:({NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?"),
}
SUFFIXES = (".dev", "a", "b", "rc", None, ".post")
CHARACTERS = "~\0ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz.+"     # \0 ends a run


@functools.lru_cache(maxsize=None)
def valid(ecosystem: str, text) -> bool:
    """Whether `text` is a version of `ecosystem`."""
    if not isinstance(text, str) or len(text) > 64 or not GRAMMAR[ecosystem].fullmatch(text):
        return False
    if ecosystem == "wren":
        pre = GRAMMAR["wren"].fullmatch(text)[2]
        return all(re.fullmatch(NUMBER, i) for i in (pre or "").split(".")
                   if re.fullmatch("[0-9]+", i))
    return ecosystem != "crane" or not re.search("[0-9]{10}", text)


def _dotted(text: str) -> tuple:
    return tuple(int(n) for n in text.split("."))


@functools.lru_cache(maxsize=None)
def key(ecosystem: str, text: str) -> tuple:
    """What a valid version sorts by; equal for the same version written differently."""
    found = GRAMMAR[ecosystem].fullmatch(text)
    if ecosystem == "plain":
        return _dotted(text)
    if ecosystem == "wren":
        pre = found[2]
        return _dotted(found[1]), pre is None, tuple(
            (True, int(i), "") if re.fullmatch("[0-9]+", i) else (False, 0, i)
            for i in (pre.split(".") if pre else ()))
    if ecosystem == "heron":
        release = _dotted(found[2])
        return (int(found[1] or 0), release + (0,) * (5 - len(release)),
                SUFFIXES.index(found[3]), int(found[4] or 0))
    parts = []
    for part in (found[2], found[3] or "0"):
        runs = [(tuple(CHARACTERS.index(c) for c in name + "\0"), int(digits or 0))
                for name, digits in re.findall("([^0-9]*)([0-9]*)", part) if name or digits]
        parts.append((*runs, ((1,), 0)))
    return int(found[1] or 0), *parts


def _sign(a, b) -> int:
    return (a > b) - (a < b)


def _crane_part(a: str, b: str) -> int:
    """Two crane parts, run by run from the left, consuming the texts."""
    while a or b:
        for digits in (False, True):
            runs = []
            for text in (a, b):
                size = 0
                while size < len(text) and (text[size] in "0123456789") is digits:
                    size += 1
                runs.append(text[:size])
            a, b = a[len(runs[0]):], b[len(runs[1]):]
            if digits:
                found = _sign(int(runs[0] or "0"), int(runs[1] or "0"))
            else:
                found = 0
                for i in range(max(map(len, runs))):
                    x, y = (r[i] if i < len(r) else "\0" for r in runs)
                    found = found or _sign(CHARACTERS.index(x), CHARACTERS.index(y))
            if found:
                return found
    return 0


def compare(ecosystem: str, a: str, b: str) -> int:
    """-1, 0 or 1 as `a` is older than, the same as or newer than `b`."""
    x, y = (GRAMMAR[ecosystem].fullmatch(t) for t in (a, b))
    if ecosystem == "plain":
        return _sign(_dotted(a), _dotted(b))
    if ecosystem == "wren":
        if x[1] != y[1]:
            return _sign(_dotted(x[1]), _dotted(y[1]))
        if x[2] is None or y[2] is None:
            return _sign(x[2] is None, y[2] is None)
        ids = x[2].split("."), y[2].split(".")
        for i, j in zip(*ids):
            numeric = i.isdigit(), j.isdigit()
            found = _sign(int(i), int(j)) if all(numeric) else \
                _sign(*numeric) if any(numeric) else _sign(i, j)
            if found:
                return found
        return _sign(len(ids[0]), len(ids[1]))
    if ecosystem == "crane":
        return _sign(int(x[1] or 0), int(y[1] or 0)) or _crane_part(x[2], y[2]) or \
            _crane_part(x[3] or "0", y[3] or "0")
    releases = [[int(n) for n in m[2].split(".")] for m in (x, y)]
    for one in releases:
        one += [0] * (5 - len(one))
    return _sign(int(x[1] or 0), int(y[1] or 0)) or _sign(*releases) or \
        _sign(SUFFIXES.index(x[3]), SUFFIXES.index(y[3])) or _sign(int(x[4] or 0), int(y[4] or 0))


def sample(ecosystem: str, rng) -> str:
    """A random valid version from a small space, so that near and equal pairs are common."""
    def n():
        return str(rng.choice((0, 0, 1, 1, 2, 9, 10, 999999999)))

    def core(count):
        return ".".join(n() for _ in range(count))

    if ecosystem == "plain":
        return core(3)
    if ecosystem == "wren":
        def ids():
            return ".".join(rng.choice(("0", "1", "2", "10", "a", "A", "b", "rc", "-", "0a", "1-",
                                        "alpha", "--")) for _ in range(rng.randint(1, 3)))
        return ".".join(rng.choice("01") for _ in range(3)) + \
            (f"-{ids()}" if rng.random() < .7 else "") + (f"+{ids()}" if rng.random() < .3 else "")
    if ecosystem == "heron":
        release = ".".join(rng.choice(("0", "0", "1", "10")) for _ in range(rng.randint(1, 5)))
        suffix = rng.choice((None, None, ".dev", "a", "b", "rc", ".post"))
        return rng.choice(("", "", "0!", "1!")) + release + (suffix + n() if suffix else "")

    def part(first):
        made = first + "".join(rng.choice("00119aZ.+~~") for _ in range(rng.randint(0, 5)))
        return made or "0"
    return rng.choice(("", "", "0:", "1:")) + part(rng.choice(("0", "1", "01"))) + \
        (f"-{part('')}" if rng.random() < .5 else "")
