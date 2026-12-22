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


class SpiderPhaseTests(TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
        )
        self.addCleanup(self.engine.dispose)
        spec = importlib.util.spec_from_file_location(
            "sentinel_test_app", Path(__file__).with_name("main.py")
        )
        self.backend = importlib.util.module_from_spec(spec)
        with patch.object(database, "engine", self.engine):
            spec.loader.exec_module(self.backend)

        def test_db():
            with Session(self.engine) as session:
                yield session

        self.backend.app.dependency_overrides[self.backend.get_db] = test_db
        self.client = self.enterContext(TestClient(self.backend.app))
        self.active_start = self.enterContext(patch.object(
            self.backend, "start_active_scan", create=True,
            side_effect=AssertionError("discovery must not start an Active Scan"),
        ))
        project = self.client.post("/projects", json={"name": "Fixture", "target_url": TARGET})
        self.assertEqual(project.status_code, 200)
        self.project_id = project.json()["project"]["id"]
        assessment = self.client.post(f"/projects/{self.project_id}/assessments")
        self.assertEqual(assessment.status_code, 200)
        self.assertEqual(assessment.json()["assessment"]["status"], "Pending")
        self.assessment_id = assessment.json()["assessment"]["id"]
        # A job that was already running before the Client Spider handover.
        self.scan_id = "legacy-ajax-job"
        with Session(self.engine) as session:
            session.get(database.Assessment, self.assessment_id).status = "Running"
            session.add(database.ScanJob(
                id=self.scan_id, project_id=self.project_id, assessment_id=self.assessment_id,
                target_url=TARGET, zap_scan_id="ajax_spider", status="Running", phase="Spider",
            ))
            session.commit()

    def complete_with(self, urls):
        with (
            patch.object(self.backend, "get_ajax_spider_status", return_value={"progress": 100, "completed": True}) as status,
            patch.object(self.backend, "get_ajax_spider_results", return_value={"urls": urls, "total_urls": len(urls)}),
        ):
            response = self.client.get(f"/scans/{self.scan_id}/status")
            status.assert_called_once_with("ajax_spider")
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual((body["status"], body["phase"], body["progress"]), ("Running", "Spider Completed", 50))
        self.assertEqual(body["active_scan_progress"], 0)
        self.active_start.assert_not_called()
        return body

    def test_persisted_discovery_is_readable_without_completing_assessment(self):
        path = f"/scans/{self.scan_id}/results"
        early = self.client.get(path)
        self.assertEqual(early.status_code, 409)
        self.assertEqual(early.json()["detail"], "Scan has not completed yet")
        link = TARGET + "#/about"
        self.complete_with([link, link, "http://127.0.0.1:3003/outside"])
        with Session(self.engine) as session:
            row = session.get(database.ScanJob, self.scan_id)
            self.assertEqual((row.discovered_urls, row.total_urls, row.active_scan_id), ([link], 1, None))
            self.assertIsNone(row.completed_at)
        with patch.object(self.backend, "get_ajax_spider_status", side_effect=AssertionError("already saved")):
            repeated = self.client.get(f"/scans/{self.scan_id}/status")
        self.assertEqual(repeated.status_code, 200)
        self.assertEqual(repeated.json()["phase"], "Spider Completed")
        results = self.client.get(path)
        self.assertEqual(results.status_code, 200)
        self.assertEqual(results.json()["discovered_urls"], [link])
        self.assertEqual(results.json()["total_urls"], 1)
        self.assertIsNone(results.json()["completed_at"])
        assessments = self.client.get(f"/projects/{self.project_id}/assessments").json()
        self.assertEqual(assessments["assessments"][0]["status"], "Running")
        self.assertEqual(set(assessments["assessments"][0]), {"id", "project_id", "status", "created_at"})
        with patch.object(self.backend, "analyze_urls", side_effect=AssertionError("premature validation")):
            guarded = self.client.post(f"/scans/{self.scan_id}/controlled-validation")
        self.assertEqual(guarded.status_code, 400)

    def test_empty_persisted_discovery_is_a_readable_result(self):
        self.complete_with([])
        results = self.client.get(f"/scans/{self.scan_id}/results")
        self.assertEqual(results.status_code, 200)
        self.assertEqual((results.json()["discovered_urls"], results.json()["total_urls"]), ([], 0))

    def test_failure_does_not_make_results_available(self):
        with Session(self.engine) as session:
            row = session.get(database.ScanJob, self.scan_id)
            row.status = "Failed"
            row.discovered_urls = [TARGET]
            session.commit()
        self.assertEqual(self.client.get(f"/scans/{self.scan_id}/results").status_code, 409)
