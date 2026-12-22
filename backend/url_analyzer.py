from urllib.parse import urlparse, unquote
from collections import Counter
from pathlib import PurePosixPath


SENSITIVE_EXTENSIONS = {
    ".bak", ".backup", ".old", ".orig", ".sql",
    ".db", ".sqlite", ".kdbx", ".env", ".pem",
    ".key", ".p12", ".pfx", ".log", ".conf",
    ".config", ".zip", ".tar", ".gz"
}

STATIC_EXTENSIONS = {
    ".js", ".css", ".png", ".jpg", ".jpeg",
    ".gif", ".svg", ".ico", ".woff", ".woff2",
    ".ttf", ".map", ".mp4", ".webp"
}

SENSITIVE_PATH_KEYWORDS = {
    "backup", "backups", "admin", "config",
    "configuration", "database", "db",
    "private", "secret", "secrets",
    "credential", "credentials", "quarantine"
}


def classify_url(url: str) -> dict:
    parsed = urlparse(url)
    path = unquote(parsed.path).lower()
    segments = [part for part in path.split("/") if part]
    extension = PurePosixPath(path).suffix.lower()

    reasons = []

    # 1. 크롤링 노이즈 판별
    repeated_segments = Counter(segments)

    if "node_modules" in segments:
        reasons.append("node_modules 경로 포함")

    if len(segments) > 18:
        reasons.append("경로 깊이가 지나치게 깊음")

    if any(count >= 4 for count in repeated_segments.values()):
        reasons.append("동일 경로 요소가 반복됨")

    if any(":" in segment for segment in segments):
        reasons.append("스택 트레이스 형태의 경로 포함")

    if reasons:
        return {
            "url": url,
            "category": "crawl_noise",
            "reasons": reasons
        }

    # 2. 민감 파일 후보 판별
    sensitive_reasons = []

    if extension in SENSITIVE_EXTENSIONS:
        sensitive_reasons.append(
            f"민감 파일 확장자 후보: {extension}"
        )

    if any(
        keyword in segments
        for keyword in SENSITIVE_PATH_KEYWORDS
    ):
        sensitive_reasons.append("민감 경로 키워드 포함")

    if "ftp" in segments:
        sensitive_reasons.append("FTP 경로 포함")

    if sensitive_reasons:
        return {
            "url": url,
            "category": "sensitive_candidate",
            "reasons": sensitive_reasons
        }

    # 3. 정적 리소스 판별
    if extension in STATIC_EXTENSIONS:
        return {
            "url": url,
            "category": "static_resource",
            "reasons": [f"정적 리소스 확장자: {extension}"]
        }

    # 4. 일반 페이지
    return {
        "url": url,
        "category": "normal_page",
        "reasons": ["특이 패턴이 발견되지 않음"]
    }


def analyze_urls(urls: list[str]) -> dict:
    results = [classify_url(url) for url in urls]

    counts = Counter(
        item["category"] for item in results
    )

    categories = {
        "sensitive_candidate": [],
        "normal_page": [],
        "static_resource": [],
        "crawl_noise": []
    }

    for item in results:
        categories[item["category"]].append(item)

    return {
        "total_urls": len(results),
        "category_counts": {
            category: len(items)
            for category, items in categories.items()
        },
        "categories": categories
    }
