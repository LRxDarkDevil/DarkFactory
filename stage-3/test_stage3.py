import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import patch
from pathlib import Path

from service import Service
from storage import STAGE_2_FORMAT, encode, export_document


RESET = {
    "teams": [{"team_id": "t", "token": "team"}],
    "deployments": [{"deployment_id": "d", "team_id": "t", "criticality": 4, "windows": [0]}],
    "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops",
}


class TestStageThree(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db = Path(directory.name) / "fleet.sqlite"
        self.open()
        self.key = 0
        self.call("POST", "/_test/reset", body=RESET)

    def open(self):
        self.service = Service(self.db)
        self.addCleanup(self.service.close)

    def call(self, method, path, token="", body=None, key=None):
        headers = {"Authorization": "Bearer " + token} if token else {}
        if key:
            headers["Idempotency-Key"] = key
        return self.service.request(method, path, headers, encode(body).encode())

    def post(self, path, token, body, status):
        self.key += 1
        result, response = self.call("POST", path, token, body, str(self.key))
        self.assertEqual(result, status, response)
        return response

    def release(self, package, version, *requirements):
        return self.post("/releases", "feed", {
            "ecosystem": "wren", "package": package, "version": version, "day": 0,
            "requires": [
                {"package": name, "range": {"introduced": start, "fixed": end}}
                for name, start, end in requirements
            ],
        }, 201)

    def scan(self, day, **packages):
        self.post("/deployments/d/scans", "scan", {"day": day, "packages": [
            {"ecosystem": "wren", "package": name, "version": version}
            for name, version in packages.items()
        ]}, 200)

    def advise(self, day):
        self.post("/advisories", "feed", {
            "advisory_id": "A", "ecosystem": "wren", "package": "lib", "day": day,
            "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 90, "likelihood": 200,
        }, 201)

    def test_historical_via_spelling_risk_and_day_order(self):
        self.release("lib", "1.0.0")
        self.release("lib", "1.1.0")
        self.release("api", "1.0.0", ("lib", None, "1.1.0"))
        self.release("worker", "1.0.0", ("api", None, None), ("lib", None, None))
        self.advise(1)
        self.scan(1, lib="1.0.0")
        self.scan(1, api="1.0.0", worker="1.0.0", lib="1.0.0+build")
        self.post("/deployments/d/changes", "ops", {"day": 9, "criticality": 5}, 200)
        self.post("/advisories/A/exploited", "feed", {"day": 10}, 200)
        self.scan(11, lib="1.0.0")
        self.assertEqual(self.call("GET", "/exposures?as_of=0", "ops")[1]["exposures"], [])
        past = self.call("GET", "/exposures?as_of=1&ecosystem=wren", "team")[1]["exposures"][0]
        self.assertEqual((past["via"], past["version"], past["fix_by"]), (["worker"], "1.0.0+build", 8))
        current = self.call("GET", "/exposures?as_of=11", "ops")[1]["exposures"][0]
        self.assertEqual((current["via"], current["exploited"], current["overdue"]), (["lib"], True, True))
        self.assertEqual(self.call("GET", "/summary?as_of=8", "ops")[1]["risk"], 360)
        self.assertEqual(self.call("GET", "/summary?as_of=9", "ops")[1]["risk"], 2250)
        self.assertEqual(self.call("GET", "/summary?as_of=10", "ops")[1]["risk"], 22500)
        self.assertEqual(self.call("GET", "/deployments/d?as_of=1", "ops")[1]
                         ["deployment"]["criticality"], 4)
        self.scan(12, lib="1.1.0")
        self.scan(13, lib="1.0.0")
        self.assertEqual(self.call("GET", "/exposures?as_of=12", "ops")[1]["exposures"], [])
        old = self.call("GET", "/exposures?as_of=11", "ops")[1]["exposures"][0]
        new = self.call("GET", "/exposures?as_of=13", "ops")[1]["exposures"][0]
        self.assertEqual((old["opened_day"], new["opened_day"]), (1, 13))
        snapshot = self.call("GET", "/_test/export")[1]
        self.assertEqual(self.call("POST", "/_test/import", body=snapshot), (204, None))
        self.open()
        self.assertEqual(self.call("GET", "/summary?as_of=9", "ops")[1]["risk"], 2250)
        self.assertEqual(self.call("GET", "/exposures?as_of=99", "ops")[0], 422)

    def test_import_floor_survives_restart_and_round_trip(self):
        request = {"package": "lib", "ecosystem": "wren", "version": "1.0.0", "day": 5}
        saved = {"release": request}
        old = export_document(RESET, [(("feed", ""), "/releases", "old", request, 201, saved)],
                              STAGE_2_FORMAT)
        self.assertEqual(self.call("POST", "/_test/import", body=old), (204, None))
        self.assertEqual(self.call("POST", "/releases", "feed", request, "old"), (201, saved))
        self.assertEqual(self.call("GET", "/summary?as_of=4", "ops")[0], 422)
        self.assertEqual(self.call("GET", "/summary?as_of=5", "ops")[0], 200)
        newer = self.call("GET", "/_test/export")[1]
        self.assertEqual(self.call("POST", "/_test/import", body=newer), (204, None))
        self.open()
        self.assertEqual(self.call("GET", "/deployments/d?as_of=4", "ops")[0], 422)

    def test_cycle_requires_a_whole_compatible_set(self):
        self.release("lib", "1.0.0", ("api", None, "2.0.0"))
        self.release("lib", "1.1.0", ("api", "2.0.0", None))
        self.release("lib", "2.0.0", ("api", "2.0.0", None))
        self.release("api", "1.0.0", ("lib", None, "1.1.0"))
        self.release("api", "2.0.0", ("lib", "1.1.0", None))
        self.release("worker", "1.0.0", ("lib", None, "1.1.0"))
        self.release("worker", "2.0.0", ("lib", "1.1.0", "2.0.0"))
        self.scan(0, api="1.0.0", lib="1.0.0", worker="1.0.0")
        self.advise(0)
        self.assertEqual(self.call("GET", "/exposures", "ops")[1]["exposures"][0]["via"], ["worker"])
        self.assertEqual(self.post("/plans", "ops", {"day": 0, "slots": 2}, 201)["plan"]["upgrades"], [])
        plan = self.post("/plans", "ops", {"day": 7, "slots": 3}, 201)["plan"]
        self.assertEqual({row["package"]: row["version"] for row in plan["upgrades"]},
                         {"api": "2.0.0", "lib": "1.1.0", "worker": "2.0.0"})


    def test_reads_can_finish_while_a_plan_search_is_running(self):
        entered, release = Event(), Event()

        def planner(_state, _day, _slots):
            entered.set()
            if not release.wait(timeout=5):
                raise TimeoutError("plan test did not release")
            return []

        with patch("state.make_upgrades", planner), ThreadPoolExecutor(max_workers=2) as pool:
            plan = pool.submit(self.call, "POST", "/plans", "ops", {"day": 2, "slots": 5}, "plan")
            try:
                self.assertTrue(entered.wait(timeout=3))
                read = pool.submit(self.call, "GET", "/summary", "ops")
                self.assertEqual(read.result(timeout=1)[1]["day"], 0)
            finally:
                release.set()
            self.assertEqual(plan.result(timeout=2)[0], 201)
        self.assertEqual(self.call("GET", "/summary", "ops")[1]["day"], 2)
