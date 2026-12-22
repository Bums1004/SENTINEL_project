import os
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv

load_dotenv()

ZAP_BASE_URL = os.getenv(
    "ZAP_BASE_URL",
    "http://127.0.0.1:8080"
).rstrip("/")

ZAP_API_KEY = os.getenv("ZAP_API_KEY")

TIMEOUT = 10


class ZAPConnectionError(Exception):
    """ZAP API 연결 또는 응답 오류"""
    pass


def _get_session():
    if not ZAP_API_KEY:
        raise ZAPConnectionError(
            "ZAP_API_KEY가 .env에 설정되지 않았습니다."
        )

    session = requests.Session()
    session.headers.update({
        "X-ZAP-API-Key": ZAP_API_KEY
    })
    return session


def get_zap_version():
    """ZAP 버전 확인"""

    try:
        with _get_session() as session:
            response = session.get(
                f"{ZAP_BASE_URL}/JSON/core/view/version/",
                timeout=TIMEOUT
            )
            response.raise_for_status()
            data = response.json()

        version = data.get("version")

        if not version:
            raise ZAPConnectionError(
                "ZAP 버전 정보가 응답에 없습니다."
            )

        return {
            "connected": True,
            "version": version
        }

    except requests.RequestException as e:
        raise ZAPConnectionError(
            f"ZAP API 요청 실패: {e}"
        ) from e


def check_target(target_url):
    """허용된 로컬 테스트 대상의 접근 가능 여부 확인"""

    parsed = urlparse(target_url)

    if (
        parsed.scheme not in ("http", "https")
        or parsed.hostname not in ("localhost", "127.0.0.1")
    ):
        raise ValueError(
            "현재는 localhost 또는 127.0.0.1 대상만 허용합니다."
        )

    try:
        response = requests.get(
            target_url,
            timeout=TIMEOUT,
            allow_redirects=False
        )

        return {
            "reachable": True,
            "status_code": response.status_code,
            "target": target_url
        }

    except requests.RequestException as e:
        return {
            "reachable": False,
            "target": target_url,
            "error": str(e)
        }


def _validate_spider_target(target_url):
    """허용된 로컬 테스트 사이트만 Spider 대상으로 허용."""

    if not isinstance(target_url, str) or not target_url.strip():
        raise ValueError("유효한 대상 URL을 입력해야 합니다.")

    parsed = urlparse(target_url.strip())

    # Juice Shop과 SENTINEL 로컬 더미 사이트만 허용합니다.
    allowed_ports = {3000, 8311, 8312, 8313, 8314, 8315}

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("대상 URL의 포트가 올바르지 않습니다.") from exc

    if (
        parsed.scheme not in ("http", "https")
        or parsed.hostname not in ("localhost", "127.0.0.1")
        or port not in allowed_ports
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
        or parsed.username
        or parsed.password
    ):
        raise ValueError(
            "Spider는 localhost 또는 127.0.0.1의 허용된 로컬 포트 "
            "(3000, 8311~8315)만 대상으로 허용합니다."
        )


def start_spider(target_url, max_children=50):
    """제한된 범위에서 ZAP Spider 실행"""

    _validate_spider_target(target_url)

    if not isinstance(max_children, int) or not 1 <= max_children <= 50:
        raise ValueError("max_children은 1~50 사이여야 합니다.")

    try:
        with _get_session() as session:

            '''# Spider 탐색 제한 설정
            session.get(
                f"{ZAP_BASE_URL}/JSON/spider/action/setOptionMaxDepth/",
                params={"Integer": 5},
                timeout=TIMEOUT
            ).raise_for_status()

            session.get(
                f"{ZAP_BASE_URL}/JSON/spider/action/setOptionMaxDuration/",
                params={"Integer": 10},
                timeout=TIMEOUT
            ).raise_for_status()'''

            # Spider 실행
            response = session.get(
                f"{ZAP_BASE_URL}/JSON/spider/action/scan/",
                params={
                    "url": target_url,
                    "maxChildren": max_children,
                    "recurse": "true",
                    "subtreeOnly": "true"
                },
                timeout=TIMEOUT
            )
            response.raise_for_status()
            data = response.json()

            scan_id = data.get("scan")

        if scan_id is None:
            raise ZAPConnectionError(
                f"Spider 시작 응답에 scan ID가 없습니다: {data}"
            )

        return {
            "started": True,
            "scan_id": str(scan_id),
            "target": target_url
        }

    except requests.RequestException as e:
        raise ZAPConnectionError(
            f"Spider 시작 실패: {e}"
        ) from e


def get_spider_status(scan_id):
    """Spider 진행률 조회"""

    try:
        with _get_session() as session:
            response = session.get(
                f"{ZAP_BASE_URL}/JSON/spider/view/status/",
                params={"scanId": str(scan_id)},
                timeout=TIMEOUT
            )
            response.raise_for_status()
            data = response.json()

        status = int(data["status"])

        return {
            "scan_id": str(scan_id),
            "progress": status,
            "completed": status >= 100
        }

    except (requests.RequestException, KeyError, ValueError) as e:
        raise ZAPConnectionError(
            f"Spider 상태 조회 실패: {e}"
        ) from e


def get_spider_results(scan_id):
    """Spider가 발견한 URL 목록 조회"""

    try:
        with _get_session() as session:
            response = session.get(
                f"{ZAP_BASE_URL}/JSON/spider/view/results/",
                params={"scanId": str(scan_id)},
                timeout=TIMEOUT
            )
            response.raise_for_status()
            data = response.json()

        urls = data.get("results", [])

        return {
            "scan_id": str(scan_id),
            "total_urls": len(urls),
            "urls": urls
        }

    except requests.RequestException as e:
        raise ZAPConnectionError(
            f"Spider 결과 조회 실패: {e}"
        ) from e


def stop_spider(scan_id):
    """실행 중인 Spider 중단"""

    try:
        with _get_session() as session:
            response = session.get(
                f"{ZAP_BASE_URL}/JSON/spider/action/stop/",
                params={"scanId": str(scan_id)},
                timeout=TIMEOUT
            )
            response.raise_for_status()
            data = response.json()

        return {
            "stopped": True,
            "scan_id": str(scan_id),
            "response": data
        }

    except requests.RequestException as e:
        raise ZAPConnectionError(
            f"Spider 중단 실패: {e}"
        ) from e


def start_active_scan(target_url):
    """허용된 로컬 Juice Shop 대상에 대해 ZAP Active Scan 시작"""

    _validate_spider_target(target_url)

    try:
        with _get_session() as session:
            response = session.get(
                f"{ZAP_BASE_URL}/JSON/ascan/action/scan/",
                params={
                    "url": target_url,
                    "recurse": "false",
                    "inScopeOnly": "false"
                },
                timeout=TIMEOUT
            )
            response.raise_for_status()
            data = response.json()

        scan_id = data.get("scan")

        if scan_id is None or str(scan_id) == "-1":
            raise ZAPConnectionError(
                f"Active Scan 시작 응답이 올바르지 않습니다: {data}"
            )

        return {
            "started": True,
            "scan_id": str(scan_id),
            "target": target_url
        }

    except requests.RequestException as e:
        raise ZAPConnectionError(
            f"Active Scan 시작 실패: {e}"
        ) from e


def get_active_scan_status(scan_id):
    """Active Scan 진행률 조회"""

    try:
        with _get_session() as session:
            response = session.get(
                f"{ZAP_BASE_URL}/JSON/ascan/view/status/",
                params={"scanId": str(scan_id)},
                timeout=TIMEOUT
            )
            response.raise_for_status()
            data = response.json()

        status = int(data["status"])

        return {
            "scan_id": str(scan_id),
            "progress": status,
            "completed": status >= 100
        }

    except (requests.RequestException, KeyError, ValueError) as e:
        raise ZAPConnectionError(
            f"Active Scan 상태 조회 실패: {e}"
        ) from e


def stop_active_scan(scan_id):
    """실행 중인 Active Scan 중단"""

    try:
        with _get_session() as session:
            response = session.get(
                f"{ZAP_BASE_URL}/JSON/ascan/action/stop/",
                params={"scanId": str(scan_id)},
                timeout=TIMEOUT
            )
            response.raise_for_status()
            data = response.json()

        return {
            "stopped": True,
            "scan_id": str(scan_id),
            "response": data
        }

    except requests.RequestException as e:
        raise ZAPConnectionError(
            f"Active Scan 중단 실패: {e}"
        ) from e

def get_zap_alerts(target_url, start=0, count=5000):
    """ZAP에서 수집한 Alert 중 허용된 로컬 대상의 결과만 반환"""

    _validate_spider_target(target_url)

    if not isinstance(start, int) or start < 0:
        raise ValueError("start는 0 이상의 정수여야 합니다.")

    if not isinstance(count, int) or not 1 <= count <= 5000:
        raise ValueError("count는 1~5000 사이여야 합니다.")

    target = urlparse(target_url)

    try:
        with _get_session() as session:
            response = session.get(
                f"{ZAP_BASE_URL}/JSON/core/view/alerts/",
                params={
                    "start": start,
                    "count": count
                },
                timeout=TIMEOUT
            )
            response.raise_for_status()
            data = response.json()

        raw_alerts = data.get("alerts", [])

        if not isinstance(raw_alerts, list):
            raise ZAPConnectionError(
                "ZAP Alert 응답 형식이 올바르지 않습니다."
            )

        allowed_alerts = []

        for alert in raw_alerts:
            alert_url = alert.get("url")

            if not isinstance(alert_url, str):
                continue

            try:
                parsed = urlparse(alert_url)

                # 요청한 대상과 동일한 Origin의 Alert만 수집합니다.
                target_port = target.port or (443 if target.scheme == "https" else 80)
                alert_port = parsed.port or (443 if parsed.scheme == "https" else 80)

                if (
                    parsed.scheme != target.scheme
                    or parsed.hostname != target.hostname
                    or alert_port != target_port
                    or parsed.username
                    or parsed.password
                ):
                    continue

                allowed_alerts.append({
                    "alert": alert.get("alert"),
                    "name": alert.get("name"),
                    "risk": alert.get("risk"),
                    "confidence": alert.get("confidence"),
                    "url": alert_url,
                    "method": alert.get("method"),
                    "param": alert.get("param"),
                    "attack": alert.get("attack"),
                    "evidence": alert.get("evidence"),
                    "description": alert.get("description"),
                    "solution": alert.get("solution"),
                    "reference": alert.get("reference"),
                    "cweid": alert.get("cweid"),
                    "wascid": alert.get("wascid"),
                    "pluginId": alert.get("pluginId")
                })

            except ValueError:
                continue

        return {
            "target": target_url,
            "total_alerts": len(allowed_alerts),
            "alerts": allowed_alerts
        }

    except requests.RequestException as e:
        raise ZAPConnectionError(
            f"ZAP Alert 조회 실패: {e}"
        ) from e


def start_client_spider(target_url):
    """ZAP Client Spider 시작 (ZAP 2.17.1)."""
    _validate_spider_target(target_url)

    try:
        with _get_session() as session:
            response = session.get(
                f"{ZAP_BASE_URL}/JSON/clientSpider/action/scan/",
                params={
                    "browser": "chrome-headless",
                    "url": target_url,
                    "maxCrawlDepth": 1,
                    "pageLoadTime": 0,
                    "numberOfBrowsers": 1,
                    "scopeCheck": "FLEXIBLE",
                    "subtreeOnly": "true",
                },
                timeout=TIMEOUT,
            )
            response.raise_for_status()
            data = response.json()

        scan_id = data.get("scan")
        if scan_id is None or not str(scan_id).isascii() or not str(scan_id).isdecimal():
            raise ZAPConnectionError(
                f"Client Spider 시작 응답에 유효한 scan ID가 없습니다: {data}"
            )

        return {"started": True, "scan_id": str(scan_id), "target": target_url}

    except requests.RequestException as exc:
        raise ZAPConnectionError(f"Client Spider 시작 실패: {exc}") from exc


def get_client_spider_status(scan_id):
    """Client Spider 진행률 조회."""
    try:
        with _get_session() as session:
            response = session.get(
                f"{ZAP_BASE_URL}/JSON/clientSpider/view/status/",
                params={"scanId": str(scan_id)},
                timeout=TIMEOUT,
            )
            response.raise_for_status()
            data = response.json()

        raw_status = data.get("status")
        if (
            not isinstance(raw_status, (str, int))
            or not str(raw_status).isascii()
            or not str(raw_status).isdecimal()
        ):
            raise ValueError(f"잘못된 Client Spider 진행률: {raw_status}")

        progress = int(raw_status)
        if not 0 <= progress <= 100:
            raise ValueError(f"범위를 벗어난 Client Spider 진행률: {progress}")

        return {
            "scan_id": str(scan_id),
            "progress": progress,
            "completed": progress == 100,
        }

    except (requests.RequestException, KeyError, ValueError) as exc:
        raise ZAPConnectionError(f"Client Spider 상태 조회 실패: {exc}") from exc


def stop_client_spider(scan_id):
    """실행 중인 Client Spider 중단."""
    try:
        with _get_session() as session:
            response = session.get(
                f"{ZAP_BASE_URL}/JSON/clientSpider/action/stop/",
                params={"scanId": str(scan_id)},
                timeout=TIMEOUT,
            )
            response.raise_for_status()
            data = response.json()

        return {"stopped": True, "scan_id": str(scan_id), "response": data}

    except requests.RequestException as exc:
        raise ZAPConnectionError(f"Client Spider 중단 실패: {exc}") from exc


def export_client_map_snapshot(target_url, output_path):
    """Automation Framework export job으로 Client Map YAML 스냅샷 저장."""
    from pathlib import Path
    from time import monotonic, sleep
    from uuid import uuid4
    import yaml

    _validate_spider_target(target_url)

    output = Path(output_path).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    plan_path = output.with_suffix(".plan.yaml")
    context_name = "SENTINEL-clientmap-" + uuid4().hex
    context_created = False

    try:
        with _get_session() as session:
            plan = {
                "env": {"contexts": [{
                    "name": context_name,
                    "urls": [target_url],
                }]},
                "jobs": [{
                    "type": "export",
                    "parameters": {
                        "context": context_name,
                        "source": "clientmap",
                        "type": "yaml",
                        "fileName": str(output),
                    },
                }],
            }
            plan_path.write_text(yaml.safe_dump(plan, sort_keys=False), encoding="utf-8")

            run_response = session.get(
                f"{ZAP_BASE_URL}/JSON/automation/action/runPlan/",
                params={"filePath": str(plan_path)},
                timeout=TIMEOUT,
            )
            run_response.raise_for_status()
            run_data = run_response.json()
            plan_id = run_data.get("planId")
            if plan_id is None or not str(plan_id).isascii() or not str(plan_id).isdecimal():
                raise ZAPConnectionError(f"Client Map export plan ID 오류: {run_data}")
            context_created = True

            deadline = monotonic() + 30
            while monotonic() < deadline:
                progress_response = session.get(
                    f"{ZAP_BASE_URL}/JSON/automation/view/planProgress/",
                    params={"planId": str(plan_id)},
                    timeout=TIMEOUT,
                )
                progress_response.raise_for_status()
                progress_data = progress_response.json()
                progress = progress_data.get("planProgress", progress_data)

                if str(progress.get("planId")) != str(plan_id):
                    raise ZAPConnectionError("Client Map export plan ID 불일치")

                if progress.get("finished"):
                    if progress.get("error") or not output.is_file():
                        raise ZAPConnectionError("Client Map YAML export 실패")
                    return str(output)

                sleep(0.25)

            raise ZAPConnectionError("Client Map YAML export 시간 초과")

    except requests.RequestException as exc:
        raise ZAPConnectionError(f"Client Map export API 요청 실패: {exc}") from exc
    finally:
        if context_created:
            try:
                with _get_session() as session:
                    session.get(
                        f"{ZAP_BASE_URL}/JSON/context/action/removeContext/",
                        params={"contextName": context_name},
                        timeout=TIMEOUT,
                    ).raise_for_status()
            except requests.RequestException:
                pass
        try:
            plan_path.unlink(missing_ok=True)
        except OSError:
            pass


def get_client_spider_results(before_snapshot, after_snapshot, target_url):
    """Return the same-origin URL inventory from the post-spider snapshot.

    The before snapshot is retained in the function signature for compatibility
    with the existing call site, but URL collection intentionally uses the
    complete after snapshot. A persistent ZAP Client Map may already contain
    URLs before a scan, so a before/after difference can incorrectly be empty.
    """
    from pathlib import Path

    from client_map_inventory import collect_client_map_inventory

    try:
        after_yaml = Path(after_snapshot).read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError) as exc:
        raise ZAPConnectionError("Client Map 스냅샷 파일을 읽을 수 없습니다.") from exc

    return collect_client_map_inventory(after_yaml, target_url)
