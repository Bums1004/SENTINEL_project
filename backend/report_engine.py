import json
from datetime import datetime


def _parse_evidence(evidence):
    """DB에 저장된 JSON 증거 데이터를 안전하게 파싱합니다."""
    if not evidence:
        return {}

    try:
        parsed = json.loads(evidence)
        return parsed if isinstance(parsed, dict) else {}
    except (json.JSONDecodeError, TypeError):
        return {}


def _get_status(evidence, key, default="unknown"):
    validation = evidence.get("validation_evidence", {})

    if isinstance(validation, dict) and validation.get(key) is not None:
        return validation[key]

    candidate = evidence.get("candidate_evidence", {})

    if isinstance(candidate, dict) and candidate.get(key) is not None:
        return candidate[key]

    return default


def _resolve_severity(finding_severity, evidence, candidate):
    """DB 심각도를 우선 사용하고, 미평가인 경우 ZAP 증거의 risk를 반영합니다."""
    severity_aliases = {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "info": "Info",
        "informational": "Info",
    }

    raw_severity = finding_severity

    if raw_severity and str(raw_severity).strip() not in {"미평가", "unknown", "Unknown"}:
        normalized = severity_aliases.get(str(raw_severity).strip().lower())
        if normalized:
            return normalized
        return str(raw_severity).strip()

    # ZAP 원본 alert 정보가 candidate_evidence 또는 최상위 evidence에
    # 저장된 경우를 지원합니다. 검증 상태에는 영향을 주지 않습니다.
    for source in (candidate, evidence):
        if not isinstance(source, dict):
            continue

        for key in ("risk", "severity"):
            value = source.get(key)
            if value is None:
                continue

            normalized = severity_aliases.get(str(value).strip().lower())
            if normalized:
                return normalized

    return "미평가"


def _get_finding_url(evidence):
    """Finding 증거에서 발견 URL을 추출합니다."""

    if not isinstance(evidence, dict):
        return None

    validation = evidence.get("validation_evidence", {})
    candidate = evidence.get("candidate_evidence", {})

    if not isinstance(validation, dict):
        validation = {}

    if not isinstance(candidate, dict):
        candidate = {}

    url = (
        validation.get("url")
        or candidate.get("url")
        or evidence.get("url")
    )

    if not isinstance(url, str):
        return None

    url = url.strip()

    return url if url else None


def build_report(assessment, findings, target_url=None):
    """Assessment와 Finding을 종합하여 보고서 데이터를 생성합니다."""

    severity_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Info": 0,
        "미평가": 0
    }

    vulnerability_counts = {
        "confirmed": 0,
        "unconfirmed": 0
    }

    finding_details = []

    for finding in findings:
        evidence = _parse_evidence(finding.evidence)

        validation = evidence.get("validation_evidence", {})
        candidate = evidence.get("candidate_evidence", {})

        if not isinstance(validation, dict):
            validation = {}

        if not isinstance(candidate, dict):
            candidate = {}

        severity = _resolve_severity(finding.severity, evidence, candidate)

        if severity not in severity_counts:
            severity_counts[severity] = 0

        severity_counts[severity] += 1

        vulnerability_confirmed = (
            validation.get("vulnerability_confirmed") is True
            or candidate.get("vulnerability_confirmed") is True
        )

        if vulnerability_confirmed:
            vulnerability_counts["confirmed"] += 1
        else:
            vulnerability_counts["unconfirmed"] += 1

        finding_details.append({
            "finding_id": finding.id,
            "title": finding.title,
            "severity": severity,
            "description": finding.description,
            "evidence_status": _get_status(
                evidence, "evidence_status"
            ),
            "validation_status": _get_status(
                evidence, "validation_status"
            ),
            "vulnerability_confirmed": vulnerability_confirmed,
            "candidate_evidence": candidate,
            "validation_evidence": validation,
            "ai_analysis": evidence.get("ai_analysis"),
        })


    # PDF 보고서용 취약점 그룹 생성
    vulnerability_groups = {}

    for finding in finding_details:
        # 우선 실제 Finding 제목을 기준으로 그룹화
        group_name = finding["title"] or "기타 취약점"

        if group_name not in vulnerability_groups:
            vulnerability_groups[group_name] = {
                "title": group_name,
                "total_count": 0,
                "confirmed_count": 0,
                "unconfirmed_count": 0,
                "finding_ids": [],
                "severities": {},
                "descriptions": [],
                "urls": [],
                "evidence": []
            }

        group = vulnerability_groups[group_name]

        group["total_count"] += 1
        group["finding_ids"].append(finding["finding_id"])

        severity = finding["severity"]
        group["severities"][severity] = (
            group["severities"].get(severity, 0) + 1
        )

        if finding["vulnerability_confirmed"]:
            group["confirmed_count"] += 1
        else:
            group["unconfirmed_count"] += 1

        description = finding.get("description")
        if description and description not in group["descriptions"]:
            group["descriptions"].append(description)

        # 발견 URL 통합 및 중복 제거
        finding_url = _get_finding_url({
            "candidate_evidence": finding["candidate_evidence"],
            "validation_evidence": finding["validation_evidence"]
        })

        if finding_url and finding_url not in group["urls"]:
            group["urls"].append(finding_url)

        # 기존 원본 증거 데이터는 보존
        group["evidence"].append({
            "finding_id": finding["finding_id"],
            "candidate_evidence": finding["candidate_evidence"],
            "validation_evidence": finding["validation_evidence"]
        })


    vulnerability_groups = list(vulnerability_groups.values())


    report = {
        "report_type": "SENTINEL Security Assessment Report",
        "generated_at": datetime.now().isoformat(),

        "assessment": {
            "assessment_id": assessment.id,
            "project_id": assessment.project_id,
            "target_url": target_url,
            "status": assessment.status,
            "created_at": (
                assessment.created_at.isoformat()
                if assessment.created_at else None
            )
        },

        "summary": {
            "total_findings": len(findings),
            "severity_counts": severity_counts,
            "vulnerability_counts": vulnerability_counts
        },

        "findings": finding_details,
        "vulnerability_groups": vulnerability_groups,
    }

    return report


def serialize_report(report):
    """보고서 데이터를 JSON 문자열로 변환합니다."""
    return json.dumps(
        report,
        ensure_ascii=False,
        indent=2,
        default=str
    )
