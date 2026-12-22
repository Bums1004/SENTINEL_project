import hashlib
from typing import Any
from urllib.parse import urlparse

import requests


# =========================================================
# SENTINEL Validation Controller
# 목적:
# Finding Engine이 생성한 취약점 후보를 안전한 방식으로 재검증
#
# 보안 제한:
# - 사전에 지정한 로컬 테스트 사이트만 허용
# - GET 요청만 사용
# - 외부 리다이렉트 금지
# - 응답 본문 최대 32KB까지만 확인
# - 원본 파일 내용이나 민감정보를 출력하지 않음
# - 검증 결과만으로 취약점을 확정하지 않음
# =========================================================


ALLOWED_HOSTS = {"localhost", "127.0.0.1"}
ALLOWED_PORTS = {3000, 8311, 8312, 8313, 8314, 8315}

REQUEST_TIMEOUT = 5
MAX_RESPONSE_BYTES = 32 * 1024


class ValidationError(Exception):
    """검증 과정에서 발생한 오류"""


def _validate_target(target_url: str) -> str:
    """
    허용된 테스트 대상인지 확인하고 origin 반환
    """

    parsed = urlparse(target_url)

    try:
        port = parsed.port
    except ValueError:
        raise ValidationError("허용되지 않은 테스트 대상입니다.")

    if (
        parsed.scheme != "http"
        or parsed.hostname not in ALLOWED_HOSTS
        or port not in ALLOWED_PORTS
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise ValidationError("허용되지 않은 테스트 대상입니다.")

    return f"http://{parsed.hostname}:{port}"


def _validate_candidate_url(url: str, target_origin: str) -> str:
    """
    후보 URL이 테스트 대상과 동일한 origin인지 확인
    """

    parsed = urlparse(url)
    target = urlparse(target_origin)

    if (
        parsed.scheme != "http"
        or parsed.hostname != target.hostname
        or parsed.port != target.port
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise ValidationError("허용되지 않은 후보 URL입니다.")

    return url


def _read_limited_body(
    response: requests.Response
) -> tuple[bytes, bool]:
    """
    응답 본문을 최대 32KB까지만 읽음.

    반환값:
        body: 읽은 응답 데이터
        complete: 응답 스트림을 끝까지 읽었는지 여부
    """

    body = bytearray()

    for chunk in response.iter_content(chunk_size=4096):
        if not chunk:
            continue

        remaining = MAX_RESPONSE_BYTES - len(body)

        # 제한을 초과하는 데이터가 들어온 경우
        if len(chunk) > remaining:
            body.extend(chunk[:remaining])
            return bytes(body), False

        body.extend(chunk)

        # 정확히 32KB에 도달했더라도
        # 다음 청크가 있는지 확인하기 위해 계속 읽음

    # 스트림이 정상적으로 종료됨
    return bytes(body), True


def _detect_file_signature(body: bytes) -> str | None:
    """
    파일 시그니처 확인
    파일 형식만 판별하며 내부 데이터는 추출하지 않음
    """

    if body.startswith(bytes.fromhex("03 D9 A2 9A")):
        return "KeePass KDBX"

    if body.startswith(b"PK\x03\x04"):
        return "ZIP"

    if body.startswith(b"\x7fELF"):
        return "ELF"

    if body.startswith(b"MZ"):
        return "PE candidate"

    return None


def _check_directory_listing(body: bytes) -> bool:
    """
    디렉터리 목록 표시를 의심할 수 있는 HTML 표식 확인
    단독으로 취약점 확정 불가
    """

    text = body[:MAX_RESPONSE_BYTES].decode(
        "utf-8",
        errors="ignore"
    ).lower()

    markers = [
        "<title>index of",
        "<h1>index of",
        "directory listing for",
    ]

    return any(marker in text for marker in markers)


def _perform_checks(url: str) -> dict[str, Any]:
    """
    허용된 URL에 대해 제한적인 HTTP 검증 수행
    """

    result = {
        "url": url,
        "checks_performed": [
            "HTTP GET status",
            "Content-Type",
            "File signature",
            "Directory listing markers",
            "Response SHA-256",
        ],
        "http_status": None,
        "content_type": None,
        "response_bytes_checked": 0,
        "response_complete": False,
        "file_signature": None,
        "possible_directory_listing": False,
        "response_sha256": None,
        "hash_scope": None,
        "evidence_status": "inconclusive",
        "validation_status": "inconclusive",
        "vulnerability_confirmed": False,
        "observed_facts": [],
        "limitations": [],
    }

    response = None

    try:
        response = requests.get(
            url,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
            stream=True,
            headers={
                "User-Agent": "SENTINEL-Validation-Controller/1.0"
            },
        )

        result["http_status"] = response.status_code
        result["content_type"] = response.headers.get("Content-Type")

        if 300 <= response.status_code < 400:
            result["evidence_status"] = "redirect"
            result["observed_facts"].append(
                "리다이렉트 응답이 확인되었습니다."
            )
            result["limitations"].append(
                "리다이렉트 목적지는 요청하지 않았습니다."
            )
            return result

        if response.status_code == 403:
            result["evidence_status"] = "forbidden"
            result["observed_facts"].append(
                "HTTP 403 Forbidden 응답이 확인되었습니다."
            )
            result["limitations"].append(
                "접근이 거부되었지만 파일의 존재 여부나 안전성이 확인된 것은 아닙니다."
            )
            return result

        if response.status_code == 404:
            result["evidence_status"] = "not_found"
            result["observed_facts"].append(
                "HTTP 404 Not Found 응답이 확인되었습니다."
            )
            return result

        if not 200 <= response.status_code < 300:
            result["evidence_status"] = "http_error"
            result["observed_facts"].append(
                f"HTTP {response.status_code} 응답이 확인되었습니다."
            )
            return result

        body, response_complete = _read_limited_body(response)

        content_length = response.headers.get("Content-Length")

        content_length_matches = None

        if content_length is not None and content_length.isdigit():
            content_length_matches = (
                int(content_length) == len(body)
            )

        result["response_bytes_checked"] = len(body)
        result["response_complete"] = response_complete
        result["response_sha256"] = hashlib.sha256(body).hexdigest()
        result["hash_scope"] = (
            "complete_response"
            if response_complete
            else "first_32KB_truncated"
        )

        result["content_length_matches"] = content_length_matches

        signature = _detect_file_signature(body)
        directory_listing = _check_directory_listing(body)

        result["file_signature"] = signature
        result["possible_directory_listing"] = directory_listing
        result["evidence_status"] = "accessible_candidate"

        result["observed_facts"].append(
            f"HTTP {response.status_code} 응답이 확인되었습니다."
        )

        if result["content_type"]:
            result["observed_facts"].append(
                f"Content-Type: {result['content_type']}"
            )

        if signature:
            result["observed_facts"].append(
                f"파일 시그니처가 {signature} 형식과 일치합니다."
            )

        if directory_listing:
            result["observed_facts"].append(
                "디렉터리 목록을 의심할 수 있는 HTML 표식이 확인되었습니다."
            )

        result["validation_status"] = "needs_manual_review"

        result["limitations"].append(
            "HTTP 접근 가능 여부만으로 보안 취약점이 확정되지는 않습니다."
        )

        if signature:
            result["limitations"].append(
                "파일 시그니처는 형식만 나타내며 내부에 민감정보가 있는지는 확인하지 않았습니다."
            )

        if directory_listing:
            result["limitations"].append(
                "HTML 표식만으로 실제 디렉터리 목록 노출을 확정할 수 없습니다."
            )

        return result

    except requests.RequestException as exc:
        result["evidence_status"] = "request_failed"
        result["validation_status"] = "inconclusive"
        result["observed_facts"].append(
            f"HTTP 요청 중 오류가 발생했습니다: {type(exc).__name__}"
        )
        return result

    finally:
        if response is not None:
            response.close()


def validate_candidate(
    candidate: dict[str, Any],
    target_url: str
) -> dict[str, Any]:
    """
    단일 Finding Engine 후보 검증
    """

    target_origin = _validate_target(target_url)

    candidate_url = candidate.get("url")

    if not isinstance(candidate_url, str) or not candidate_url:
        raise ValidationError("후보 URL이 올바르지 않습니다.")

    validated_url = _validate_candidate_url(
        candidate_url,
        target_origin
    )

    result = _perform_checks(validated_url)

    result["candidate_title"] = candidate.get("title")
    result["candidate_category"] = candidate.get("category")
    result["candidate_severity"] = candidate.get("severity", "미평가")

    return result


def run_validations(
    candidates: list[dict[str, Any]],
    target_url: str
) -> dict[str, Any]:
    """
    Finding Engine 후보 전체 검증
    """

    target_origin = _validate_target(target_url)

    results = []

    for candidate in candidates:
        try:
            results.append(
                validate_candidate(candidate, target_origin)
            )

        except ValidationError as exc:
            results.append({
                "candidate_title": candidate.get("title"),
                "url": candidate.get("url"),
                "evidence_status": "rejected",
                "validation_status": "inconclusive",
                "vulnerability_confirmed": False,
                "error": str(exc),
            })

    status_counts = {}

    for item in results:
        status = item.get("evidence_status", "unknown")
        status_counts[status] = status_counts.get(status, 0) + 1

    return {
        "target": target_origin,
        "total_candidates": len(candidates),
        "total_validated": len(results),
        "status_counts": status_counts,
        "vulnerability_confirmed_count": 0,
        "results": results,
    }