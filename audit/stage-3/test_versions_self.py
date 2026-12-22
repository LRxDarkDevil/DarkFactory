"""The audit's own version rules, checked three ways: `key`, `compare` and the simulator."""
import random

import pytest

import world_2
from versions import ECOSYSTEMS, compare, key, sample, valid

ORDERED = {
    "plain": "0.0.0 0.0.1 0.1.0 1.9.0 1.10.0 999999999.0.0",
    "wren": "1.0.0--- 1.0.0-A 1.0.0-a 1.0.0-a.b 1.0.0-a.1 1.0.0-b 1.0.0-rc.a 1.0.0-rc.1 1.0.0-rc.2 "
            "1.0.0-rc.10 1.0.0-0 1.0.0-1 1.0.0-1.a 1.0.0 1.0.1-0",
    "heron": "1.dev0 1.dev1 1a0 1a1 1b1 1rc1 1.0 1.post0 1.0.0.post1 1.0.0.0.1 1.1 1!0 1!0.1",
    "crane": "1.0~~ 1.0~~a 1.0~ 1.0~rc1-1 1.0-0~ 1.0 1.0-1 1.0-1A 1.0-1a 1.0-1. 1.0-1+ 1.0-2 "
             "1.0a 1.0. 1.0+dfsg 1.1 1.10 1:0"}


@pytest.mark.parametrize("ecosystem", ECOSYSTEMS)
def test_order(ecosystem):
    texts = ORDERED[ecosystem].split()
    for i, a in enumerate(texts):
        for j, b in enumerate(texts):
            assert compare(ecosystem, a, b) == (i > j) - (i < j), (a, b)
    rng = random.Random(1)
    same = 0
    for _ in range(20000):
        a, b = sample(ecosystem, rng), sample(ecosystem, rng)
        assert valid(ecosystem, a), a
        want = compare(ecosystem, a, b)
        same += want == 0 and a != b
        for make in (key, world_2.order):
            x, y = make(ecosystem, a), make(ecosystem, b)
            assert (x > y) - (x < y) == want, (a, b, make)
    assert same > 20 or ecosystem == "plain"
