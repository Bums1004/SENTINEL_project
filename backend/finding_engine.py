def _build_candidate(
    rule_id: str,
    title: str,
    category: str,
    url: str,
    confidence: str,
    evidence: dict,
    reason: str,
    recommended_checks: list,
) -> dict:
    """
    공통 취약점 후보 구조를 생성합니다.
    증거 관찰과 취약점 확정은 별개로 관리합니다.
    """

    return {
        "rule_id": rule_id,
        "title": title,
        "category": category,

        # 증거 및 취약점 판정 상태
        "evidence_status": "observed",
        "vulnerability_status": "unconfirmed",

        # 검증 전에는 심각도를 평가하지 않습니다.
        "severity": "미평가",

        # 근거가 충분하지 않으므로 CWE를 임의로 지정하지 않습니다.
        "cwe_candidates": [],
        "cwe_confidence": "none",

        "url": url,
        "confidence": confidence,
        "evidence": evidence,
        "reason": reason,
        "recommended_checks": recommended_checks,

        "validation_status": "needs_manual_review",
        "vulnerability_confirmed": False,
    }


def generate_finding_candidates(
    evidence_analysis: dict,
    zap_alerts: list[dict] = None
) -> dict:
    """
    Evidence Analyzer 결과와 ZAP Alert를 기반으로 취약점 후보를 생성합니다.

    - 증거 기반 후보만 생성합니다.
    - 취약점을 자동 확정하지 않습니다.
    - CWE와 심각도를 임의로 확정하지 않습니다.
    - DB에 저장하지 않습니다.
    """

    if not isinstance(evidence_analysis, dict):
        raise ValueError("evidence_analysis must be a dictionary")

    if zap_alerts is None:
        zap_alerts = evidence_analysis.get("zap_alerts", [])

    results = evidence_analysis.get("results", [])

    if not isinstance(results, list):
        raise ValueError("evidence_analysis.results must be a list")

    candidates = []

    for item in results:

        if not isinstance(item, dict):
            continue

        # 접근 가능한 응답만 분석합니다.
        if item.get("access_status") != "accessible_candidate":
            continue

        url = item.get("url", "")

        if not isinstance(url, str) or not url.strip():
            continue

        signature = item.get("file_signature") or {}
        html_analysis = item.get("html_analysis") or {}
        indicators = item.get("sensitive_indicators") or {}

        if not isinstance(signature, dict):
            signature = {}

        if not isinstance(html_analysis, dict):
            html_analysis = {}

        if not isinstance(indicators, dict):
            indicators = {}

        # --------------------------------------------------
        # Rule 1. KeePass KDBX 파일 접근 가능성
        # --------------------------------------------------

        if (
            signature.get("detected") is True
            and signature.get("type") == "KeePass KDBX"
        ):

            candidates.append(
                _build_candidate(
                    rule_id="KEE_PASS_FILE_EXPOSURE",
                    title="KeePass 데이터베이스 파일 외부 접근 가능성",
                    category="Sensitive File Exposure",
                    url=url,
                    confidence="파일 형식 및 접근 상태 확인",
                    evidence={
                        "http_status": item.get("http_status"),
                        "content_type": item.get("content_type"),
                        "response_bytes_checked": item.get(
                            "response_bytes_checked"
                        ),
                        "file_signature": "KeePass KDBX",
                        "sha256": item.get("sha256"),
                        "hash_scope": item.get("hash_scope"),
                    },
                    reason=(
                        "웹 서버에서 접근 가능한 응답이 "
                        "KeePass KDBX 파일 시그니처와 일치합니다. "
                        "해당 파일이 공개되어서는 안 되는 파일인지는 "
                        "추가 확인이 필요합니다."
                    ),
                    recommended_checks=[
                        "해당 파일이 공개되어야 하는 파일인지 확인",
                        "파일에 실제 인증정보가 포함되어 있는지 승인된 절차로 확인",
                        "파일 접근 권한 및 배포 경로 확인",
                        "불필요한 공개 파일이라면 접근 차단 및 제거 검토",
                    ],
                )
            )

        # --------------------------------------------------
        # Rule 2. 디렉터리 목록 노출 가능성
        # --------------------------------------------------

        if html_analysis.get("possible_directory_listing") is True:

            candidates.append(
                _build_candidate(
                    rule_id="DIRECTORY_LISTING",
                    title="디렉터리 목록 노출 가능성",
                    category="Information Disclosure",
                    url=url,
                    confidence="디렉터리 목록 표시 패턴 확인",
                    evidence={
                        "http_status": item.get("http_status"),
                        "content_type": item.get("content_type"),
                        "response_bytes_checked": item.get(
                            "response_bytes_checked"
                        ),
                        "possible_directory_listing": True,
                    },
                    reason=(
                        "HTML 응답에서 디렉터리 목록 페이지의 "
                        "대표적인 표시 패턴이 확인되었습니다. "
                        "실제 디렉터리 목록이 노출되는지는 "
                        "추가 검증이 필요합니다."
                    ),
                    recommended_checks=[
                        "실제 파일 목록이 노출되는지 수동 확인",
                        "노출된 파일에 민감정보가 있는지 확인",
                        "서버의 디렉터리 인덱싱 설정 검토",
                    ],
                )
            )

        # --------------------------------------------------
        # Rule 3. 민감정보 패턴 탐지
        # --------------------------------------------------

        matched_indicators = [
            name
            for name, detected in indicators.items()
            if detected is True
        ]

        if matched_indicators:

            candidates.append(
                _build_candidate(
                    rule_id="SENSITIVE_INFORMATION",
                    title="응답 내 민감정보 패턴 노출 가능성",
                    category="Sensitive Information Exposure",
                    url=url,
                    confidence="민감정보 관련 패턴 일치",
                    evidence={
                        "http_status": item.get("http_status"),
                        "content_type": item.get("content_type"),
                        "matched_indicators": matched_indicators,
                    },
                    reason=(
                        "응답 데이터에서 민감정보와 관련된 패턴이 "
                        "확인되었습니다. 실제 비밀정보인지, "
                        "단순 문자열인지 별도 검토가 필요합니다."
                    ),
                    recommended_checks=[
                        "실제 비밀정보인지 승인된 절차로 확인",
                        "응답에 비밀정보가 포함되는 원인 조사",
                        "노출된 자격증명이라면 교체 및 접근 통제 검토",
                    ],
                )
            )

    # --------------------------------------------------
    # Rule 4. ZAP Security Alert
    # --------------------------------------------------
    if isinstance(zap_alerts, list):
        seen_zap_keys = set()
        for alert in zap_alerts:
            if not isinstance(alert, dict):
                continue

            plugin_id = alert.get("pluginId")
            url = alert.get("url", "")
            param = alert.get("param", "")
            method = alert.get("method", "")

            if not isinstance(url, str) or not url.strip():
                continue

            # 중복 방지 키 (pluginId, url, method, param)
            dedup_key = (str(plugin_id), url, method, param)
            if dedup_key in seen_zap_keys:
                continue
            seen_zap_keys.add(dedup_key)

            alert_name = alert.get("alert") or alert.get("name") or "ZAP Security Alert"
            risk = alert.get("risk", "Informational")
            confidence = alert.get("confidence", "Medium")
            cweid = alert.get("cweid")

            cwe_candidates = []
            if cweid and str(cweid).isdigit() and int(cweid) > 0:
                cwe_candidates.append({
                    "cwe_id": f"CWE-{cweid}",
                    "name": f"CWE-{cweid} (ZAP Alert)",
                    "confidence": "candidate",
                    "confirmed": False,
                })

            candidates.append({
                "rule_id": "ZAP_ALERT",
                "title": f"[ZAP {risk}] {alert_name}",
                "category": f"ZAP Security Alert ({risk})",
                "evidence_status": "observed",
                "vulnerability_status": "unconfirmed",
                "severity": "미평가",
                "cwe_candidates": cwe_candidates,
                "cwe_confidence": "candidate" if cwe_candidates else "none",
                "url": url,
                "confidence": f"ZAP Confidence: {confidence} (Risk: {risk})",
                "evidence": {
                    "pluginId": plugin_id,
                    "risk": risk,
                    "confidence": confidence,
                    "method": method,
                    "param": param,
                    "attack": alert.get("attack"),
                    "evidence_snippet": alert.get("evidence"),
                    "cweid": cweid,
                    "wascid": alert.get("wascid"),
                    "description": alert.get("description"),
                    "solution": alert.get("solution"),
                    "reference": alert.get("reference"),
                },
                "reason": (
                    f"OWASP ZAP 스캐너가 '{alert_name}' 취약점(Risk: {risk}, Confidence: {confidence})을 탐지했습니다. "
                    "자동 탐지된 결과이며 수동 확인 및 검증이 필요합니다."
                ),
                "recommended_checks": [
                    alert.get("solution") or "ZAP 탐지된 취약점에 대한 보안 조치 수행",
                    "오탐(False Positive) 여부 수동 확인",
                    "요청/응답 파라미터 및 공격 페이로드 검증",
                ],
                "validation_status": "needs_manual_review",
                "vulnerability_confirmed": False,
            })

    return {
        "total_evidence": len(results),
        "candidate_count": len(candidates),
        "candidates": candidates,
        "notice": (
            "이 결과는 증거 기반 취약점 후보입니다. "
            "증거 관찰과 취약점 확정은 별개이며, "
            "심각도 및 CWE는 추가 검증 후 결정해야 합니다."
        ),
    }
