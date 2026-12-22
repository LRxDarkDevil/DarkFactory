"""Canonical comparison keys for the four version ecosystems."""

import re
from functools import lru_cache


ECOSYSTEMS = ("plain", "wren", "heron", "crane")
NUMBER = r"(?:0|[1-9][0-9]{0,8})"
TRIPLE = rf"({NUMBER})\.({NUMBER})\.({NUMBER})"
IDENTIFIERS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
PLAIN = re.compile(TRIPLE)
WREN = re.compile(rf"{TRIPLE}(?:-({IDENTIFIERS}))?(?:\+{IDENTIFIERS})?")
HERON = re.compile(rf"(?:(?P<epoch>{NUMBER})!)?"
                   rf"(?P<release>{NUMBER}(?:\.{NUMBER}){{0,4}})"
                   rf"(?:(?P<suffix>a|b|rc|\.post|\.dev)(?P<suffix_number>{NUMBER}))?")
CRANE = re.compile(rf"(?:(?P<epoch>{NUMBER}):)?"
                   r"(?P<upstream>[0-9][0-9A-Za-z.+~]*)"
                   r"(?:-(?P<revision>[0-9A-Za-z.+~]+))?")
SUFFIX_RANK = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}
CHAR_RANK = {"~": 0, ".": 128, "+": 129}
CRANE_PAIR = re.compile(r"([^0-9]*)([0-9]*)")
CRANE_END = ((1,), 0)


def package_key(record):
    return record.get("ecosystem", "plain"), record["package"]


def describe_package(record):
    return record if "ecosystem" in record else dict(record, ecosystem="plain")


def crane_part(part):
    pairs = []
    for match in CRANE_PAIR.finditer(part):
        letters, digits = match.groups()
        if not letters and not digits:
            break
        if len(digits) > 9:
            raise ValueError("Crane digit run exceeds nine digits")
        # The end of a non-digit run sorts between tilde and any letter.
        pairs.append((tuple(CHAR_RANK.get(char, ord(char)) for char in letters) + (1,),
                      int(digits or "0")))
    # The explicit end pair compares against a remaining tilde or letter in the other part.
    return (*pairs, CRANE_END)


@lru_cache(maxsize=16384)
def version_key(ecosystem, text):
    if type(text) is not str or len(text) > 64:
        raise ValueError("Invalid version text")
    if ecosystem == "plain":
        match = PLAIN.fullmatch(text)
        if match:
            return tuple(map(int, match.groups()))
    elif ecosystem == "wren":
        match = WREN.fullmatch(text)
        if match:
            major, minor, patch, pre = match.groups()
            identifiers = []
            for item in pre.split(".") if pre is not None else ():
                if item.isdigit():
                    if len(item) > 9 or (len(item) > 1 and item.startswith("0")):
                        raise ValueError("Invalid numeric Wren identifier")
                    identifiers.append((1, int(item)))
                else:
                    identifiers.append((0, item))
            return int(major), int(minor), int(patch), pre is None, tuple(identifiers)
    elif ecosystem == "heron":
        match = HERON.fullmatch(text)
        if match:
            epoch, release, suffix, suffix_number = match.groups()
            numbers = tuple(map(int, release.split(".")))
            return (int(epoch or "0"), numbers + (0,) * (5 - len(numbers)),
                    SUFFIX_RANK[suffix], int(suffix_number or "0"))
    elif ecosystem == "crane":
        match = CRANE.fullmatch(text)
        if match:
            epoch, upstream, revision = match.groups()
            return int(epoch or "0"), crane_part(upstream), crane_part(revision or "0")
    raise ValueError("Invalid version for ecosystem")
