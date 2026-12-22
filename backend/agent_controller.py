from uuid import uuid4
from datetime import datetime

from sqlalchemy.orm import Session

from database import AgentTask
from hermes_client import run_hermes, HermesExecutionError


TASK_TYPES = {
    "chat": "일반적인 보안 관련 질의응답",
    "planning": "보안 진단 작업 계획 수립",
    "analysis": "수집된 보안 증거 및 취약점 분석",
    "report": "보안 진단 결과 보고서 작성",
}


class AgentControllerError(Exception):
    """Agent Controller execution error."""


def build_agent_prompt(
    task_type: str,
    user_request: str,
    project_context: str | None = None
) -> str:

    if task_type not in TASK_TYPES:
        raise ValueError(f"Unsupported task type: {task_type}")

    context = project_context or "제공된 프로젝트 정보 없음"

    return f"""
당신은 SENTINEL의 중앙 AI 에이전트입니다.

[플랫폼 정보]
SENTINEL은 AI 자율 보안 진단 플랫폼입니다.

[현재 역할]
{TASK_TYPES[task_type]}

[프로젝트 정보]
{context}

[작업 원칙]
1. 모든 답변은 한국어로 작성합니다.
2. 확인된 사실과 추측을 구분합니다.
3. 근거 없는 취약점을 발견했다고 주장하지 않습니다.
4. CVE, CWE, XSS 등의 기술 식별자는 원문을 유지합니다.
5. 정보가 부족하면 부족하다고 명시합니다.
6. 실제 수행하지 않은 작업을 수행했다고 주장하지 않습니다.
7. 외부 도구를 실행하거나 대상 시스템에 접근하지 않습니다.

[분석 작업 추가 원칙]
1. analysis 작업에서는 제공된 증거 데이터만을 근거로 판단합니다.
2. HTTP 200은 접근 가능성을 의미할 뿐, 취약점 확정을 의미하지 않습니다.
3. 파일 시그니처 일치는 파일 형식에 대한 근거이지, 악성 여부나 정보 민감도의 증거가 아닙니다.
4. 확인된 사실, 추론, 추가 검증 필요 사항을 구분합니다.
5. 심각도를 판단할 근거가 부족하면 미평가로 표시합니다.
6. 실제로 실행하지 않은 공격이나 검증을 성공했다고 주장하지 않습니다.
7. 증거에 포함된 URL과 파일 정보를 임의로 변경하지 않습니다.

[analysis 응답 형식]
1. 분석 대상
2. 확인된 사실
3. 보안상 의미
4. 취약점 성립 조건
5. 추가 검증 계획
6. 현재 판단 및 한계

[사용자 요청]
{user_request}

요청의 목적에 맞게 구조화된 답변을 작성하세요.
"""


def execute_agent_task(
    task_type: str,
    user_request: str,
    project_context: str | None = None,
    project_id: str | None = None,
    assessment_id: str | None = None,
    db: Session | None = None
) -> dict:

    if db is None:
        raise ValueError("Database session is required.")

    if not isinstance(user_request, str) or not user_request.strip():
        raise ValueError("User request must not be empty.")

    prompt = build_agent_prompt(
        task_type,
        user_request,
        project_context
    )

    task_id = str(uuid4())

    task = AgentTask(
        id=task_id,
        project_id=project_id,
        assessment_id=assessment_id,
        task_type=task_type,
        status="Pending",
        user_request=user_request,
        project_context=project_context
    )

    try:
        db.add(task)
        db.commit()

        task.status = "Running"
        db.commit()

    except Exception as exc:
        db.rollback()
        raise AgentControllerError(
            f"Failed to create agent task: {exc}"
        ) from exc

    try:
        result = run_hermes(prompt)

        task.status = "Completed"
        task.response = result["response"]
        task.model = result["model"]
        task.usage = result["usage"]
        task.completed_at = datetime.utcnow()

        db.commit()
        db.refresh(task)

    except Exception as exc:
        db.rollback()

        try:
            failed_task = db.query(AgentTask).filter(
                AgentTask.id == task_id
            ).first()

            if failed_task:
                failed_task.status = "Failed"
                failed_task.completed_at = datetime.utcnow()
                db.commit()

        except Exception:
            db.rollback()

        raise AgentControllerError(
            f"Agent task execution failed: {exc}"
        ) from exc

    return {
        "task_id": task.id,
        "project_id": task.project_id,
        "status": task.status,
        "task_type": task.task_type,
        "task_description": TASK_TYPES[task.task_type],
        "response": task.response,
        "model": task.model,
        "usage": task.usage,
        "created_at": task.created_at,
        "assessment_id": task.assessment_id,
        "completed_at": task.completed_at
        
    }
