"""Opt-in Client Spider smoke runner for a server-owned, immutable fixture only."""
import logging
import os
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic, sleep
from uuid import uuid4

import requests

import zap_client
from zap_client import ZAPConnectionError, get_client_spider_results

FIXTURE_TARGET = "http://127.0.0.1:3002/"
FIXTURE_ZAP_URL = "http://127.0.0.1:18091"
PROFILE_MARKER = ".sentinel-read-only-fixture"
PAGES = {
    "/": '<a href="/guide">Guide</a><a href="/contact">Contact</a>'
         '<a href="#/about">About</a><a href="#/help">Help</a>',
    "/guide": '<a href="/">Home</a>',
    "/contact": '<a href="/">Home</a>',
}
LOGGER = logging.getLogger(__name__)


def fixture_enabled():
    return os.getenv("SENTINEL_ENABLE_CLIENT_SPIDER_FIXTURE") == "1"


class _FixtureServer(ThreadingHTTPServer):
    allow_reuse_address = False

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


class _FixtureHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def _serve(self, body):
        content = PAGES.get(self.path)
        if content is None:
            self.send_error(404)
            return
        document = ('<!doctype html><html lang="en"><meta charset="utf-8">'
                    '<title>SENTINEL read-only fixture</title><main>' + content + '</main></html>').encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(document)))
        self.send_header("Content-Security-Policy", "default-src 'none'; form-action 'none'; base-uri 'none'")
        self.end_headers()
        if body:
            self.wfile.write(document)
            if self.path == "/":
                self.server.seed_fetched.set()

    def do_GET(self):
        self._serve(True)

    def do_HEAD(self):
        self._serve(False)

    def do_POST(self):
        self.send_error(405)

    do_PUT = do_PATCH = do_DELETE = do_POST


def _api(session, endpoint, **params):
    response = session.get(f"{FIXTURE_ZAP_URL}/JSON/{endpoint}/", params=params, timeout=5, allow_redirects=False)
    if response.status_code != 200:
        raise ZAPConnectionError(f"Fixture ZAP {endpoint}: HTTP {response.status_code}")
    data = response.json()
    if not isinstance(data, dict) or "code" in data:
        raise ZAPConnectionError(f"Fixture ZAP {endpoint}: invalid response")
    return data


def _id(data, field):
    value = data.get(field)
    if not isinstance(value, str) or not value.isascii() or not value.isdecimal():
        raise ZAPConnectionError(f"Fixture ZAP did not return a valid {field}")
    return value


def _export(session, workspace, label):
    from yaml import safe_dump

    context = "SENTINEL-read-only-" + uuid4().hex
    result = workspace / f"{label}.clientmap.yaml"
    plan = workspace / f"{label}.plan.yaml"
    plan.write_text(safe_dump({
        "env": {"contexts": [{"name": context, "urls": [FIXTURE_TARGET]}]},
        "jobs": [{"type": "export", "parameters": {
            "context": context, "source": "clientmap", "type": "yaml", "fileName": str(result),
        }}],
    }), encoding="utf-8")
    plan_id = _id(_api(session, "automation/action/runPlan", filePath=str(plan)), "planId")
    deadline = monotonic() + 20
    while monotonic() < deadline:
        data = _api(session, "automation/view/planProgress", planId=plan_id)
        progress = data.get("planProgress", data)
        if str(progress.get("planId")) != plan_id:
            raise ZAPConnectionError("Fixture export plan ID mismatch")
        if progress.get("finished"):
            try:
                if progress.get("error") or not result.is_file():
                    raise ZAPConnectionError("Fixture Client Map export failed")
                return result
            finally:
                _api(session, "context/action/removeContext", contextName=context)
        sleep(0.25)
    raise ZAPConnectionError("Fixture Client Map export timed out")


def _crawl_fixture(session):
    response = _api(session, "clientSpider/action/scan", browser="chrome-headless", url=FIXTURE_TARGET,
                    maxCrawlDepth=1, pageLoadTime=0, numberOfBrowsers=1, scopeCheck="STRICT", subtreeOnly="true")
    scan_id = _id(response, "scan")
    LOGGER.info("Fixture Client Spider start: %s", {"scan": scan_id})
    deadline = monotonic() + 40
    completed = False
    previous = None
    try:
        while monotonic() < deadline:
            payload = _api(session, "clientSpider/view/status", scanId=scan_id)
            status = payload.get("status")
            if not isinstance(status, str) or not status.isascii() or not status.isdecimal() or not 0 <= int(status) <= 100:
                raise ZAPConnectionError("Fixture Client Spider returned invalid progress")
            if status != previous:
                LOGGER.info("Fixture Client Spider %s status: %s", scan_id, status)
                previous = status
            if int(status) == 100:
                completed = True
                return scan_id
            sleep(0.25)
        raise ZAPConnectionError("Fixture Client Spider timed out")
    finally:
        if not completed:
            try:
                _api(session, "clientSpider/action/stop", scanId=scan_id)
            except (ZAPConnectionError, requests.RequestException, ValueError):
                LOGGER.warning("Could not stop isolated fixture scan %s", scan_id)


def run_fixture_discovery(target_url):
    """Run a single shallow, bounded crawl of HTML served by this process."""
    if not fixture_enabled() or target_url != FIXTURE_TARGET:
        raise ValueError("Client Spider only supports the explicitly enabled read-only fixture")
    if zap_client.ZAP_BASE_URL != FIXTURE_ZAP_URL:
        raise ZAPConnectionError("An isolated fixture ZAP endpoint is required")
    home = Path(os.getenv("SENTINEL_CLIENT_SPIDER_FIXTURE_HOME", ""))
    if not home.is_absolute() or not (home / PROFILE_MARKER).is_file():
        raise ZAPConnectionError("A dedicated, marked fixture ZAP profile is required")
    try:
        with zap_client._get_session() as session:
            session.trust_env = False
            if _api(session, "core/view/version").get("version") != "2.17.1":
                raise ZAPConnectionError("The fixture requires ZAP 2.17.1")
            reported = _api(session, "core/view/zapHomePath").get("zapHomePath")
            if not isinstance(reported, str) or Path(reported).resolve() != home.resolve():
                raise ZAPConnectionError("Fixture ZAP profile mismatch")
            # Owning the listener prevents a differently configured app on this port from being crawled.
            with _FixtureServer(("127.0.0.1", 3002), _FixtureHandler) as server, TemporaryDirectory(dir=home) as workspace:
                server.seed_fetched = Event()
                thread = Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    before = _export(session, Path(workspace), "before")
                    scan_id = _crawl_fixture(session)
                    if not server.seed_fetched.is_set():
                        raise ZAPConnectionError("Client Spider did not fetch the read-only fixture")
                    after = _export(session, Path(workspace), "after")
                    result = get_client_spider_results(before, after, target_url)
                    return {"scan_id": scan_id, **result}
                finally:
                    server.shutdown()
                    thread.join(timeout=2)
    except (requests.RequestException, OSError, ImportError, ValueError) as exc:
        raise ZAPConnectionError("The isolated Client Spider fixture could not complete") from exc
