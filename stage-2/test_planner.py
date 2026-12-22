import unittest

from planner import make_upgrades
from state import State


class TestPlanner(unittest.TestCase):
    def test_combined_closure_skips_a_newer_affected_release(self):
        state = State({
            "teams": [{"team_id": "t", "token": "t"}],
            "deployments": [
                {"deployment_id": "a", "team_id": "t", "criticality": 5, "windows": [1]},
                {"deployment_id": "b", "team_id": "t", "criticality": 3, "windows": [0]},
                {"deployment_id": "c", "team_id": "t", "criticality": 3, "windows": [0, 1]},
            ],
            "feed_token": "f", "scanner_token": "s", "ops_token": "o",
        })
        for release in ("1.0.0", "1.2.0", "1.9.0", "1.10.0"):
            self.apply(state, "release", None, {"package": "lib", "version": release, "day": 0})
        for deployment in state.deployments:
            self.apply(state, "scan", deployment, {
                "day": 0, "packages": [{"package": "lib", "version": "1.0.0"}],
            })
        for aid, ranges in (
            ("A", [(None, "1.2.0"), ("1.10.0", None)]),
            ("B", [(None, "1.9.0")]),
        ):
            self.apply(state, "advisory", None, {
                "advisory_id": aid, "day": 0, "package": "lib", "severity": 95,
                "likelihood": 200,
                "ranges": [{"introduced": start, "fixed": stop} for start, stop in ranges],
            })

        first, *rest = make_upgrades(state, 0, 1)
        self.assertEqual(first, {"deployment_id": "b", "ecosystem": "plain", "package": "lib", "version": "1.9.0"})
        self.assertEqual(rest, [])
        self.assertEqual(make_upgrades(state, 0, 1000), [
            first, {"deployment_id": "c", "ecosystem": "plain", "package": "lib", "version": "1.9.0"},
        ])
        self.assertEqual(state.packages["b"][("plain", "lib")], "1.0.0")

    @staticmethod
    def apply(state, operation, target, body):
        _, response = state.prepare(operation, target, body)
        state.apply(operation, target, body, response)
