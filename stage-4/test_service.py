import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from service import Service
from storage import STAGE_1_FORMAT, encode, export_document


RESET = {
    "teams": [{"team_id": "t", "token": "team"}, {"team_id": "u", "token": "other"}],
    "deployments": [
        {"deployment_id": "d", "team_id": "t", "criticality": 4, "windows": [0, 1]},
        {"deployment_id": "e", "team_id": "u", "criticality": 2, "windows": [0]},
    ],
    "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops",
}


class TestService(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "state.db"
        self.open()
        self.key = 0
        self.assertEqual(self.call("POST", "/_test/reset", body=RESET), (204, None))

    def open(self):
        self.service = Service(self.path)
        self.addCleanup(self.service.close)

    def call(self, method, path, token="", body=None, key=None):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        if key is not None:
            headers["Idempotency-Key"] = key
        return self.service.request(method, path, headers, encode(body).encode())

    def write(self, path, token, body, expected):
        self.key += 1
        status, reply = self.call("POST", path, token, body, str(self.key))
        self.assertEqual(status, expected, reply)
        return reply

    def test_lifecycle_and_visibility(self):
        for v in ("1.2.0", "1.9.0", "1.10.0"):
            self.write("/releases", "feed", {"package": "lib", "version": v, "day": 0}, 201)
        def scan(version, day):
            packages = [{"package": "lib", "version": version}] if version else []
            self.write("/deployments/d/scans", "scan", {"packages": packages, "day": day}, 200)

        scan("1.2.0", 0)
        self.write("/advisories", "feed", {
            "advisory_id": "A", "package": "lib", "ranges": [
                {"introduced": None, "fixed": "1.10.0"},
            ], "likelihood": 0, "severity": 90, "day": 1,
        }, 201)
        scan("1.9.0", 2)
        self.write("/deployments/d/changes", "ops", {"criticality": 5, "day": 2}, 200)
        self.write("/advisories/A/exploited", "feed", {"day": 3}, 200)
        self.assertEqual(self.call("GET", "/deployments/d", "other")[0], 404)
        self.assertEqual(self.call("GET", "/exposures", "other")[1]["exposures"], [])
        exposure = self.call("GET", "/exposures", "team")[1]["exposures"][0]
        self.assertEqual((exposure["version"], exposure["opened_day"], exposure["fix_by"]),
                         ("1.9.0", 1, 8))
        self.assertEqual(self.call("GET", "/summary", "ops")[1]["risk"], 4500)
        plan = self.write("/plans", "ops", {"day": 7, "slots": 1}, 201)
        self.assertEqual(plan["plan"]["upgrades"], [
            {"deployment_id": "d", "ecosystem": "plain", "package": "lib", "version": "1.10.0"},
        ])
        self.assertEqual(self.call("GET", "/exposures", "team")[1]["exposures"][0]["version"], "1.9.0")
        scan("1.10.0", 7)
        self.assertEqual(self.call("GET", "/summary", "ops")[1]["open_exposures"], 0)
        scan("1.9.0", 8)
        self.assertEqual(self.call("GET", "/exposures", "team")[1]["exposures"][0]["fix_by"], 15)

    def test_retry_concurrency_rotation_and_transfer(self):
        body = {"package": "lib", "version": "1.0.0", "day": 1}
        first = self.call("POST", "/releases", "feed", body, "first")
        self.assertEqual(first[0], 201)
        duplicate = self.call("POST", "/releases", "feed", body, "duplicate")
        self.assertEqual(duplicate[1]["error"]["code"], "already_released")
        with ThreadPoolExecutor(max_workers=50) as pool:
            results = list(pool.map(
                lambda _: self.call("POST", "/releases", "feed", body, "first"), range(50)))
        self.assertEqual(results, [first] * 50)
        self.write("/tokens", "ops", {"role": "feed", "token": "new", "day": 2}, 200)
        self.open()
        self.assertEqual(self.call("POST", "/releases", "feed", body, "first")[0], 401)
        self.assertEqual(self.call("POST", "/releases", "new", body, "duplicate"), duplicate)
        self.assertEqual(self.call("POST", "/releases", "new", body, "first"), first)
        self.assertEqual(self.call("POST", "/releases", "new", dict(body, day=0), "first")[1]
                         ["error"]["code"], "idempotency_key_reuse")
        exported = self.call("GET", "/_test/export")[1]
        self.call("POST", "/_test/reset", body=RESET)
        self.assertEqual(self.call("POST", "/_test/import", body=exported), (204, None))
        self.assertEqual(self.call("POST", "/releases", "new", body, "duplicate"), duplicate)
        self.assertEqual(self.call("POST", "/_test/import", body=dict(exported, journal=[]))[0], 422)
        self.assertEqual(self.call("GET", "/_test/export")[1], exported)

    def test_check_order(self):
        path = "/deployments/unknown/scans"
        for token, expected in [("unknown", 401), ("ops", 403), ("scan", 404)]:
            self.assertEqual(self.call("POST", path, token, None)[0], expected)
        self.assertEqual(self.call("POST", "/deployments/d/scans", "scan", None)[0], 422)
        self.write("/plans", "ops", {"day": 22, "slots": 0}, 201)
        reply = self.write("/deployments/d/scans", "scan", {
            "day": 7, "packages": [{"package": "unknown", "version": "1.0.0"}],
        }, 409)
        self.assertEqual(reply["error"]["code"], "stale_time")


    def test_ecosystems_yank_freeze_and_shared_slot(self):
        versions = [("plain", "1.0.0"), ("heron", "1.0"), ("heron", "2.0"), ("heron", "3.0")]
        for ecosystem, version in versions:
            self.write("/releases", "feed", {"ecosystem": ecosystem, "package": "lib",
                                            "version": version, "day": 0}, 201)
        duplicate = self.write("/releases", "feed", {"ecosystem": "heron", "package": "lib",
                                                       "version": "2.0.0", "day": 0}, 409)
        self.assertEqual(duplicate["error"]["code"], "already_released")
        for dep in ("d", "e"):
            self.write(f"/deployments/{dep}/scans", "scan", {"day": 0, "packages": [
                {"package": "lib", "version": "1.0.0"},
                {"ecosystem": "heron", "package": "lib", "version": "1"},
            ]}, 200)
        self.write("/advisories", "feed", {
            "advisory_id": "A", "ecosystem": "heron", "package": "lib",
            "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 100,
            "likelihood": 400, "day": 0,
        }, 201)
        page = self.call("GET", "/exposures?ecosystem=heron&limit=1", "ops")[1]
        self.assertEqual(page["exposures"][0]["version"], "1")
        self.assertTrue(page["has_more"])
        self.assertEqual(self.call("GET", "/exposures?ecosystem=plain", "ops")[1]["exposures"], [])
        yank = self.write("/yanks", "feed", {"ecosystem": "heron", "package": "lib",
                                                "version": "3", "day": 0}, 200)
        self.assertEqual(yank["yank"]["version"], "3.0")
        plan = self.write("/plans", "ops", {"day": 0, "slots": 1}, 201)["plan"]
        self.assertEqual([(row["deployment_id"], row["version"]) for row in plan["upgrades"]],
                         [("d", "2.0"), ("e", "2.0")])
        denied = self.write("/freezes", "team", {"deployment_id": "e", "from": 7,
                                                   "until": 7, "day": 1}, 404)
        self.assertEqual(denied["error"]["code"], "not_found")
        self.write("/freezes", "team", {"deployment_id": "d", "from": 7, "until": 7, "day": 1}, 201)
        self.open()
        plan = self.write("/plans", "ops", {"day": 7, "slots": 1}, 201)["plan"]
        self.assertEqual([row["deployment_id"] for row in plan["upgrades"]], ["e"])

    def test_stage_one_transfer_preserves_original_responses(self):
        body = {"package": "lib", "version": "1.0.0", "day": 1}
        packages = [{"package": "lib", "version": "1.0.0"}]
        old_deployment = dict(RESET["deployments"][0], packages=packages, last_scan_day=2)
        events = [
            (("feed", ""), "/releases", "r", body, 201, {"release": body}),
            (("scanner", ""), "/deployments/d/scans", "s", {"day": 2, "packages": packages},
             200, {"deployment": old_deployment}),
        ]
        document = export_document(RESET, events, STAGE_1_FORMAT)
        self.assertEqual(self.call("POST", "/_test/import", body=document), (204, None))
        self.open()
        self.assertEqual(self.call("POST", "/releases", "feed", body, "r"), (201, {"release": body}))
        self.assertEqual(self.call("POST", "/releases", "feed", dict(body, ecosystem="plain"), "r")[1]
                         ["error"]["code"], "idempotency_key_reuse")
        current = self.call("GET", "/deployments/d", "ops")[1]["deployment"]
        self.assertEqual(current["packages"], [dict(packages[0], ecosystem="plain")])


if __name__ == "__main__":
    unittest.main()
