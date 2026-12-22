import hashlib
import re
from urllib.parse import urlparse

import requests


MAX_BODY_BYTES = 32 * 1024
REQUEST_TIMEOUT = 5

ALLOWED_HOSTS = {"localhost", "127.0.0.1"}
ALLOWED_PORT = 3000


def _validate_target(target_url: str) -> tuple[str, str, int]:
    parsed = urlparse(target_url)

    if (
        parsed.scheme != "http"
        or parsed.hostname not in ALLOWED_HOSTS
        or parsed.port != ALLOWED_PORT
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("허용되지 않은 분석 대상입니다.")

    return parsed.scheme, parsed.hostname, parsed.port


def _validate_candidate(url: str, target_origin: tuple[str, str, int]) -> None:
    parsed = urlparse(url)

    if (
        parsed.scheme,
        parsed.hostname,
        parsed.port or 80,
    ) != target_origin:
        raise ValueError("대상 서버 외부의 URL은 분석할 수 없습니다.")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("인증 정보가 포함된 URL은 허용되지 않습니다.")


def _detect_file_signature(body: bytes) -> dict:
    # KeePass KDBX 파일의 대표적인 시작 바이트
    if body.startswith(bytes.fromhex("03 D9 A2 9A")):
        return {
            "detected": True,
            "type": "KeePass KDBX",
            "reason": "KDBX 파일 시그니처와 일치합니다.",
        }

    if body.startswith(b"PK\x03\x04"):
        return {
            "detected": True,
            "type": "ZIP",
            "reason": "ZIP 파일 시그니처와 일치합니다.",
        }

    if body.startswith(b"\x7fELF"):
        return {
            "detected": True,
            "type": "ELF",
            "reason": "ELF 실행 파일 시그니처와 일치합니다.",
        }

    if body.startswith(b"MZ"):
        return {
            "detected": True,
            "type": "Windows PE candidate",
            "reason": "Windows 실행 파일의 DOS 헤더와 일치합니다.",
        }

    return {
        "detected": False,
        "type": None,
        "reason": "검출된 대표 파일 시그니처가 없습니다.",
    }


def _analyze_html(body: bytes) -> dict:
    text = body.decode("utf-8", errors="ignore").lower()

    directory_markers = [
        "index of /",
        "<title>index of",
        "<h1>index of",
    ]

    possible_listing = any(marker in text for marker in directory_markers)

    return {
        "possible_directory_listing": possible_listing,
        "reason": (
            "디렉터리 목록 페이지에서 자주 나타나는 표시가 확인되었습니다."
            if possible_listing
            else "일반 HTML 응답이거나 디렉터리 목록 여부를 판단할 수 없습니다."
        ),
    }


def _detect_sensitive_indicators(body: bytes) -> dict:
    text = body.decode("utf-8", errors="ignore")

    patterns = {
        "private_key_marker": r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        "password_field": r"(?i)\b(password|passwd|pwd)\s*[:=]",
        "api_key_field": r"(?i)\b(api[_-]?key|access[_-]?token)\s*[:=]",
    }

    # 실제 값은 저장하거나 출력하지 않고 패턴 존재 여부만 기록합니다.
    return {
        name: bool(re.search(pattern, text))
        for name, pattern in patterns.items()
    }


def analyze_candidate(url: str, target_url: str) -> dict:
    target_origin = _validate_target(target_url)
    _validate_candidate(url, target_origin)

    result = {
        "url": url,
        "access_status": "inconclusive",
        "http_status": None,
        "content_type": None,
        "content_length_header": None,
        "response_bytes_checked": 0,
        "truncated": False,
        "sha256": None,
        "hash_scope": None,
        "file_signature": None,
        "html_analysis": None,
        "sensitive_indicators": None,
        "findings_recommended": False,
        "reason": "",
    }

    try:
        response = requests.get(
            url,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
            stream=True,
            headers={"User-Agent": "SENTINEL-Evidence-Analyzer/1.0"},
        )

        result["http_status"] = response.status_code
        result["content_type"] = response.headers.get("Content-Type")
        result["content_length_header"] = response.headers.get("Content-Length")

        if response.status_code == 403:
            result["access_status"] = "forbidden"
            result["reason"] = "서버가 접근을 거부했습니다."
            response.close()
            return result

        if response.status_code == 404:
            result["access_status"] = "not_found"
            result["reason"] = "요청한 리소스를 찾을 수 없습니다."
            response.close()
            return result

        if 300 <= response.status_code < 400:
            result["access_status"] = "redirect"
            result["reason"] = "리다이렉트 응답입니다. 자동으로 따라가지 않았습니다."
            response.close()
            return result

        if not 200 <= response.status_code < 300:
            result["access_status"] = "http_error"
            result["reason"] = "정상적인 성공 응답이 아닙니다."
            response.close()
            return result

        body = bytearray()

        for chunk in response.iter_content(chunk_size=4096):
            if not chunk:
                continue

            remaining = MAX_BODY_BYTES + 1 - len(body)
            body.extend(chunk[:remaining])

            if len(body) > MAX_BODY_BYTES:
                break

        response.close()

        truncated = len(body) > MAX_BODY_BYTES
        body = bytes(body[:MAX_BODY_BYTES])

        result["access_status"] = "accessible_candidate"
        result["response_bytes_checked"] = len(body)
        result["truncated"] = truncated

        if not truncated:
            result["sha256"] = hashlib.sha256(body).hexdigest()
            result["hash_scope"] = "complete_checked_response"
        else:
            result["sha256"] = hashlib.sha256(body).hexdigest()
            result["hash_scope"] = "first_32KB_only"

        result["file_signature"] = _detect_file_signature(body)

        content_type = (result["content_type"] or "").lower()

        if "text/html" in content_type:
            result["html_analysis"] = _analyze_html(body)

        if (
            "text/" in content_type
            or "json" in content_type
            or "xml" in content_type
        ):
            result["sensitive_indicators"] = _detect_sensitive_indicators(body)

        result["reason"] = (
            "HTTP 성공 응답을 확인했습니다. 파일 형식과 응답 특성을 추가 검토해야 합니다."
        )

        # HTTP 200 또는 파일 확장자만으로 Finding을 자동 생성하지 않습니다.
        result["findings_recommended"] = False

    except requests.RequestException as exc:
        result["reason"] = f"요청 처리 중 오류가 발생했습니다: {type(exc).__name__}"

    return result



def analyze_candidates(urls: list[str], target_url: str) -> dict:
    results = []
    status_counts = {}

    for url in urls:
        try:
            if not isinstance(url, str):
                raise ValueError(
                    f"URL은 문자열이어야 합니다. 전달된 타입: {type(url).__name__}"
                )

            result = analyze_candidate(url, target_url)

        except (ValueError, requests.RequestException) as exc:
            result = {
                "url": str(url)[:500],
                "access_status": "rejected",
                "reason": str(exc),
                "findings_recommended": False,
            }

        except Exception as exc:
            result = {
                "url": str(url)[:500],
                "access_status": "error",
                "reason": f"분석 중 예외 발생: {type(exc).__name__}",
                "findings_recommended": False,
            }

        results.append(result)

        status = result["access_status"]
        status_counts[status] = status_counts.get(status, 0) + 1

    return {
        "total_checked": len(results),
        "status_counts": status_counts,
        "results": results,
        "notice": (
            "분석 결과는 증거 후보입니다. 자동으로 취약점을 확정하거나 "
            "Finding을 생성하지 않습니다."
        ),
    }

