import requests
from urllib.parse import urlparse, urljoin

TIMEOUT = 5
MAX_RESPONSE_BYTES = 32 * 1024

ALLOWED_HOSTS = {"localhost", "127.0.0.1"}
ALLOWED_PORTS = {3000, 8311, 8312, 8313, 8314, 8315}

SENSITIVE_EXTENSIONS = {
    ".bak", ".backup", ".old", ".orig", ".sql",
    ".db", ".sqlite", ".kdbx", ".env", ".pem",
    ".key", ".p12", ".pfx", ".log", ".conf",
    ".config", ".zip", ".tar", ".gz"
}


def _is_allowed_url(url: str, target_url: str) -> bool:
    parsed = urlparse(url)
    target = urlparse(target_url)

    try:
        port = parsed.port or 80
        target_port = target.port or 80
    except ValueError:
        return False

    return (
        parsed.scheme == "http"
        and parsed.hostname in ALLOWED_HOSTS
        and port in ALLOWED_PORTS
        and target.scheme == "http"
        and target.hostname in ALLOWED_HOSTS
        and target_port in ALLOWED_PORTS
        and parsed.hostname == target.hostname
        and port == target_port
    )


def validate_url(url: str, target_url: str) -> dict:
    if not _is_allowed_url(url, target_url):
        return {
            "url": url,
            "status": "inconclusive",
            "reason": "허용된 로컬 대상이 아닙니다."
        }

    try:
        # Redirect를 따라가지 않고, 응답 크기도 제한합니다.
        with requests.get(
            url,
            timeout=TIMEOUT,
            allow_redirects=False,
            stream=True,
            headers={"User-Agent": "SENTINEL-EvidenceValidator/1.0"}
        ) as response:

            body = b""
            for chunk in response.iter_content(chunk_size=4096):
                if not chunk:
                    continue

                remaining = MAX_RESPONSE_BYTES - len(body)
                body += chunk[:remaining]

                if len(body) >= MAX_RESPONSE_BYTES:
                    break

            content_type = response.headers.get(
                "Content-Type", ""
            )
            parsed = urlparse(url)
            path = parsed.path.lower()

            is_sensitive_extension = any(
                path.endswith(ext)
                for ext in SENSITIVE_EXTENSIONS
            )

            result_status = "inconclusive"
            reason = "응답만으로 민감정보 노출을 확인할 수 없습니다."

            if response.status_code in (401, 403, 404):
                result_status = "not_accessible"
                reason = "인증 거부 또는 리소스를 찾을 수 없습니다."

            elif 300 <= response.status_code < 400:
                result_status = "inconclusive"
                reason = "리다이렉트 응답입니다. 자동으로 따라가지 않았습니다."

            elif 200 <= response.status_code < 300:
                result_status = "accessible_candidate"
                reason = "HTTP 응답이 확인됐습니다. 내용 검증이 필요합니다."

                if is_sensitive_extension:
                    reason += " 민감 파일 확장자에 대한 접근이 확인됐습니다."

            return {
                "url": url,
                "status": result_status,
                "http_status": response.status_code,
                "content_type": content_type,
                "response_bytes_checked": len(body),
                "truncated": len(body) >= MAX_RESPONSE_BYTES,
                "reason": reason
            }

    except requests.Timeout:
        return {
            "url": url,
            "status": "inconclusive",
            "reason": "요청 시간이 초과됐습니다."
        }

    except requests.RequestException as exc:
        return {
            "url": url,
            "status": "inconclusive",
            "reason": f"요청 오류: {type(exc).__name__}"
        }


def validate_candidates(urls: list[str], target_url: str) -> dict:
    results = []

    for url in urls:
        results.append(validate_url(url, target_url))

    counts = {}

    for item in results:
        status = item["status"]
        counts[status] = counts.get(status, 0) + 1

    return {
        "total_checked": len(results),
        "status_counts": counts,
        "results": results
    }
