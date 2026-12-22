import unittest

from service import Service
from storage import encode


class TestStageFour(unittest.TestCase):
    def setUp(self):
        self.service = Service(":memory:")
        self.addCleanup(self.service.close)
        self.key = 0
        reset = {
            "teams": [{"team_id": "t", "token": "team"}],
            "deployments": [{"deployment_id": "d", "team_id": "t",
                             "criticality": 4, "windows": list(range(7))}],
            "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops",
        }
        self.call("POST", "/_test/reset", reset, "", 204)
        for version in ("1.0.0", "2.0.0"):
            self.post("/releases", "feed", {"package": "lib", "version": version, "day": 0}, 201)
        self.post("/advisories", "feed", {"advisory_id": "A", "package": "lib", "day": 1,
                                        "severity": 91, "likelihood": 100, "ranges": [
                                            {"introduced": None, "fixed": "2.0.0"},
                                        ]}, 201)

    def call(self, method, path, body=None, token="ops", status=200, key=None):
        headers = {"Authorization": "Bearer " + token}
        if key is not None:
            headers["Idempotency-Key"] = key
        actual, response = self.service.request(method, path, headers, encode(body).encode())
        self.assertEqual(actual, status, (path, response))
        return response

    def post(self, path, token, body, status=200):
        self.key += 1
        return self.call("POST", path, body, token, status, str(self.key))

    def scan(self, day, version):
        return self.post("/deployments/d/scans", "scan", {"day": day, "packages": [
            {"package": "lib", "version": version},
        ]})["deployment"]

    def exposure(self, args=""):
        return self.call("GET", "/exposures" + args)["exposures"]

    def risk(self, args=""):
        return self.call("GET", "/summary" + args)["risk"]

    def test_late_scan_can_close_and_reopen_a_history(self):
        self.scan(2, "1.0.0")
        self.scan(9, "1.0.0")
        self.post("/plans", "ops", {"day": 11, "slots": 0}, 201)
        reply = self.scan(6, "2.0.0")
        self.assertEqual(reply["last_scan_day"], 9)
        self.assertEqual(reply["packages"][0]["version"], "1.0.0")
        self.assertEqual(self.exposure("?as_of=7"), [])
        self.assertEqual(self.exposure("?as_of=7&known=10")[0]["opened_day"], 2)
        self.assertEqual(self.exposure("?as_of=9&known=11")[0]["opened_day"], 9)
        self.assertEqual(self.exposure()[0]["opened_day"], 9)
        self.assertEqual(self.risk("?as_of=7"), 0)
        self.assertEqual(self.risk("?as_of=7&known=10"), 364)
        self.assertEqual(self.risk("?as_of=10&known=10"), 1820)
        self.assertEqual(self.risk("?as_of=10"), 364)
        self.assertEqual(self.risk(), 364)

    def test_amendments_withdrawal_and_late_flags(self):
        self.scan(2, "1.0.0")
        self.post("/advisories/A/amendments", "feed", {"day": 10, "severity": 45})
        self.post("/advisories/A/exploited", "feed", {"day": 14, "since": 7})
        old = self.exposure("?as_of=9&known=12")[0]
        new = self.exposure("?as_of=9")[0]
        self.assertFalse(old["exploited"])
        self.assertTrue(new["exploited"])
        self.assertEqual(self.risk("?as_of=9"), 3640)
        self.assertEqual(self.risk("?as_of=9&known=12"), 364)
        self.assertEqual(self.exposure()[0]["fix_by"], 92)
        self.assertEqual(self.risk(), 1800)
        self.post("/advisories/A/withdrawal", "feed", {"day": 15})
        self.assertEqual(self.exposure(), [])
        self.assertEqual(self.risk(), 0)
        response = self.post("/advisories/A/exploited", "feed", {"day": 16}, 409)
        self.assertEqual(response["error"]["code"], "withdrawn")
        self.assertEqual(self.risk("?as_of=14"), 1800)

    def test_acceptance_survives_reopening_and_expires(self):
        self.scan(2, "1.0.0")
        body = {"deployment_id": "d", "advisory_id": "A", "until": 10, "day": 4}
        self.assertEqual(self.post("/acceptances", "team", body, 201)["acceptance"]["from"], 4)
        self.scan(5, "2.0.0")
        self.scan(6, "1.0.0")
        self.assertEqual(self.exposure()[0]["accepted_until"], 10)
        self.assertEqual(self.risk(), 0)
        plan = self.post("/plans", "ops", {"day": 10, "slots": 1}, 201)["plan"]
        self.assertEqual(plan["upgrades"], [])
        self.post("/plans", "ops", {"day": 14, "slots": 1}, 201)
        self.assertTrue(self.exposure()[0]["overdue"])
        self.assertEqual(self.risk(), 1820)
        exported = self.call("GET", "/_test/export", token="")
        self.call("POST", "/_test/import", exported, "", 204)
        self.assertEqual(self.risk(), 1820)
        self.assertEqual(self.risk("?as_of=10&known=13"), 0)
        self.call("GET", "/summary?known=12", status=422)
        self.call("GET", "/deployments/d?as_of=10&known=12", status=422)


    def test_historical_opening_skips_invisible_scan_positions(self):
        for day in range(2, 22):
            self.scan(day, "1.0.0")
        self.post("/advisories/A/amendments", "feed", {"day": 22, "severity": 75})
        self.scan(18, "2.0.0")
        before = self.exposure("?as_of=19&known=21")[0]
        after = self.exposure("?as_of=19&known=22")[0]
        self.assertEqual((before["opened_day"], after["opened_day"]), (2, 19))
        self.assertEqual((before["fix_by"], after["fix_by"]), (9, 26))
        self.assertEqual(self.exposure()[0]["fix_by"], 49)
        self.assertEqual(self.risk("?as_of=19&known=21"), 1820)
        self.assertEqual(self.risk("?as_of=19&known=22"), 364)

    def test_late_scan_uses_the_range_before_an_amendment(self):
        self.scan(2, "1.0.0")
        self.scan(9, "1.0.0")
        self.post("/advisories/A/amendments", "feed", {
            "day": 10, "ranges": [{"introduced": None, "fixed": None}],
        })
        self.scan(6, "2.0.0")
        self.assertEqual(self.risk("?as_of=7&known=9"), 364)
        self.assertEqual(self.risk("?as_of=7&known=10"), 0)
        self.assertEqual(self.exposure()[0]["opened_day"], 9)

        exported = self.call("GET", "/_test/export", token="")
        self.call("POST", "/_test/import", exported, "", 204)
        self.assertEqual(self.risk("?as_of=7&known=10"), 0)
        self.assertEqual(self.exposure()[0]["opened_day"], 9)

    def test_late_scan_can_be_the_latest_effective_scan(self):
        self.scan(2, "1.0.0")
        self.post("/plans", "ops", {"day": 12, "slots": 0}, 201)
        self.scan(10, "2.0.0")
        self.assertEqual(self.exposure(), [])
        self.scan(11, "1.0.0")
        self.assertEqual(self.exposure()[0]["opened_day"], 11)
        self.assertEqual(self.exposure("?as_of=10"), [])
        self.assertEqual(self.exposure("?as_of=10&known=11")[0]["opened_day"], 2)
