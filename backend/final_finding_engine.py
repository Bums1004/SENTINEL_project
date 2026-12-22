import json
from typing import Any


def _safe_dict(value: Any) -> dict:
    """딕셔너리 형식이 아닌 입력은 빈 딕셔너리로 처리합니다."""
    return value if isinstance(value, dict) else {}


def _extract_ai_response(ai_analysis: Any) -> str | None:
    """
    Hermes 결과에서 분석 텍스트를 추출합니다.
    AI 분석은 참고 자료로만 저장하며 판정에는 사용하지 않습니다.
    """

    if isinstance(ai_analysis, str):
        return ai_analysis

    if not isinstance(ai_analysis, dict):
        return None

    response = ai_analysis.get("response")

    if isinstance(response, str):
        return response

    task = ai_analysis.get("task")

    if isinstance(task, dict):
        response = task.get("response")

        if isinstance(response, str):
            return response

    return None


def _find_validation(
    candidate: dict,
    validation_results: list[dict],
) -> dict | None:
    """후보 URL과 제목을 기준으로 검증 결과를 연결합니다."""

    candidate_url = candidate.get("url")
    candidate_title = candidate.get("title")

    for result in validation_results:
        if not isinstance(result, dict):
            continue

        same_url = result.get("url") == candidate_url

        same_title = (
            result.get("candidate_title") == candidate_title
        )

        if same_url and same_title:
            return result

    return None


def _get_cwe_candidates(
    candidate: dict,
    validation: dict,
) -> list[dict]:
    """
    검증 결과를 참고해 CWE 후보를 제안합니다.
    CWE는 확정값이 아닌 검토 후보입니다.
    """

    results = []

    if (
        candidate.get("rule_id") == "DIRECTORY_LISTING"
        and validation.get("possible_directory_listing") is True
    ):
        results.append({
            "cwe_id": "CWE-548",
            "name": "Exposure of Information Through Directory Listing",
            "confidence": "candidate",
            "confirmed": False,
        })

    if candidate.get("rule_id") == "ZAP_ALERT":
        cwe_cands = candidate.get("cwe_candidates", [])
        for cwe in cwe_cands:
            if isinstance(cwe, dict) and cwe not in results:
                results.append(cwe)

    return results


def build_final_findings(
    finding_analysis: dict,
    validation_analysis: dict,
    ai_analysis: Any = None,
) -> dict:
    """
    Finding 후보, Validation 결과, AI 분석을 결합합니다.

    주의:
    - AI 분석만으로 취약점을 확정하지 않습니다.
    - Validation 결과만으로도 취약점을 자동 확정하지 않습니다.
    - CWE와 CVE는 근거가 있는 경우에만 후보로 기록합니다.
    - DB 저장은 수행하지 않습니다.
    """

    finding_analysis = _safe_dict(finding_analysis)
    validation_analysis = _safe_dict(validation_analysis)

    candidates = finding_analysis.get("candidates", [])
    validation_results = validation_analysis.get("results", [])

    if not isinstance(candidates, list):
        candidates = []

    if not isinstance(validation_results, list):
        validation_results = []

    ai_response = _extract_ai_response(ai_analysis)

    final_findings = []

    for candidate in candidates:
        if not isinstance(candidate, dict):
            continue

        validation = _find_validation(
            candidate,
            validation_results,
        )

        if validation is None:
            validation = {}

        cwe_candidates = _get_cwe_candidates(
            candidate,
            validation,
        )

        evidence = {
            "candidate_evidence": candidate.get("evidence", {}),
            "validation_evidence": validation,
        }

        final_findings.append({
            "rule_id": candidate.get("rule_id"),
            "title": candidate.get("title", "Untitled Finding"),
            "category": candidate.get("category", "Unclassified"),

            "url": candidate.get("url"),

            "evidence_status": (
                validation.get("evidence_status")
                or candidate.get("evidence_status")
                or "inconclusive"
            ),

            "vulnerability_status": "unconfirmed",
            "validation_status": (
                validation.get("validation_status")
                or candidate.get("validation_status")
                or "needs_manual_review"
            ),

            "vulnerability_confirmed": False,

            "severity": "미평가",

            "cwe_candidates": cwe_candidates,
            "cve_ids": [],

            "confidence": candidate.get("confidence"),
            "description": candidate.get("reason", ""),
            "recommended_checks": candidate.get(
                "recommended_checks", []
            ),

            "evidence": evidence,

            "ai_analysis_included": ai_response is not None,
        })

    return {
        "total_candidates": len(candidates),
        "total_final_findings": len(final_findings),
        "vulnerability_confirmed_count": 0,
        "manual_review_required": len(final_findings),
        "final_findings": final_findings,
        "notice": (
            "최종 Finding은 증거와 검증 결과를 결합한 결과입니다. "
            "AI 분석은 참고 자료이며, 취약점 확정 및 심각도 평가는 "
            "별도의 검증과 승인이 필요합니다."
        ),
    }


def serialize_finding_evidence(final_finding: dict) -> str:
    """최종 Finding의 전체 증거를 DB 저장용 JSON 문자열로 변환합니다."""

    return json.dumps(
        final_finding.get("evidence", {}),
        ensure_ascii=False,
        separators=(",", ":"),
    )
