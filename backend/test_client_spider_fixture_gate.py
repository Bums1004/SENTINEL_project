import importlib.util
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

import database

TARGET = "http://127.0.0.1:3002/"


class FixtureGateTests(TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        self.addCleanup(self.engine.dispose)
        spec = importlib.util.spec_from_file_location("sentinel_fixture_gate_test", Path(__file__).with_name("main.py"))
        self.app_module = importlib.util.module_from_spec(spec)
        with patch.object(database, "engine", self.engine):
            spec.loader.exec_module(self.app_module)

        def test_db():
            with Session(self.engine) as session:
                yield session

        self.app_module.app.dependency_overrides[self.app_module.get_db] = test_db
        self.client = self.enterContext(TestClient(self.app_module.app))
        self.enterContext(patch.object(self.app_module, "start_spider", create=True, side_effect=AssertionError("legacy start must not be used")))
        self.active_start = self.enterContext(patch.object(self.app_module, "start_active_scan", create=True, side_effect=AssertionError("unwanted active scan")))

    def make_assessment(self, target):
        project = self.client.post("/projects", json={"name": "Read-only fixture", "target_url": target}).json()["project"]
        assessment = self.client.post(f"/projects/{project['id']}/assessments").json()["assessment"]
        return project, assessment

    def test_disabled_by_default_creates_no_scan(self):
        _, assessment = self.make_assessment(TARGET)
        latest = self.client.get(f"/assessments/{assessment['id']}/scans/latest")
        self.assertEqual((latest.status_code, latest.json()), (200, {"scan": None}))
        with patch.dict("os.environ", {"SENTINEL_ENABLE_CLIENT_SPIDER_FIXTURE": "0"}):
            response = self.client.post(f"/assessments/{assessment['id']}/scan")
        self.assertEqual(response.status_code, 503)
        with Session(self.engine) as session:
            self.assertEqual(session.query(database.ScanJob).count(), 0)

    def test_enabled_still_rejects_any_other_target(self):
        for target in ("http://localhost:3000", "https://example.test/", TARGET + "?x=1"):
            with self.subTest(target=target):
                _, assessment = self.make_assessment(target)
                with patch.dict("os.environ", {"SENTINEL_ENABLE_CLIENT_SPIDER_FIXTURE": "1"}):
                    response = self.client.post(f"/assessments/{assessment['id']}/scan")
                self.assertEqual(response.status_code, 403)

    def completed_result(self, alert_list, *, active_scan_id="test-not-a-real-scan"):
        _, assessment = self.make_assessment(TARGET)
        with Session(self.engine) as session:
            session.add(database.ScanJob(
                id="completed-local-row", project_id=assessment["project_id"], assessment_id=assessment["id"],
                target_url=TARGET, status="Completed", phase="Completed", active_scan_id=active_scan_id,
                discovered_urls=[TARGET + "#/about"], total_urls=1, zap_alerts=alert_list,
                total_alerts=len(alert_list or []),
            ))
            session.commit()
        return self.client.get("/scans/completed-local-row/results")

    def test_missing_stored_alerts_are_not_reported_as_zero(self):
        response = self.completed_result(None)
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {"detail": "ZAP alert results were not stored"})

    def test_saved_empty_alert_list_is_a_successful_zero(self):
        response = self.completed_result([])
        self.assertEqual(response.status_code, 200)
        self.assertEqual((response.json()["zap_alerts"], response.json()["total_alerts"]), ([], 0))

    def test_legacy_result_without_active_scan_id_remains_readable(self):
        response = self.completed_result(None, active_scan_id=None)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["discovered_urls"], [TARGET + "#/about"])

    def test_saved_alert_fields_are_returned_without_claiming_confirmation(self):
        alert = {"alert": "Manual example", "risk": "Low", "url": TARGET, "description": "Example",
                 "evidence": "Synthetic marker", "cweid": "0"}
        response = self.completed_result([alert])
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["zap_alerts"], [alert])
        self.assertEqual(response.json()["total_alerts"], 1)

    def test_fixture_results_saved_without_ending_assessment(self):
        project, assessment = self.make_assessment(TARGET)
        link = TARGET + "#/help"
        with (
            patch.dict("os.environ", {"SENTINEL_ENABLE_CLIENT_SPIDER_FIXTURE": "1"}),
            patch.object(self.app_module, "run_fixture_discovery", create=True, return_value={"scan_id": "0", "urls": [link], "total_urls": 1}),
        ):
            response = self.client.post(f"/assessments/{assessment['id']}/scan")
        self.assertEqual(response.status_code, 200)
        scan = response.json()["scan"]
        self.assertEqual((scan["zap_scan_id"], scan["status"], scan["progress"]), ("0", "Running", 50))
        status = self.client.get(f"/scans/{scan['id']}/status").json()
        self.assertEqual((status["phase"], status["active_scan_progress"]), ("Spider Completed", 0))
        result = self.client.get(f"/scans/{scan['id']}/results")
        self.assertEqual((result.status_code, result.json()["discovered_urls"]), (200, [link]))
        listing = self.client.get(f"/projects/{project['id']}/assessments").json()
        self.assertEqual(listing["assessments"][0]["status"], "Running")
        with Session(self.engine) as session:
            self.assertIsNone(session.get(database.ScanJob, scan["id"]).active_scan_id)
