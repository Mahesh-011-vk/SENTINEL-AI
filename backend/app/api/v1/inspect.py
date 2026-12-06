from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from sqlalchemy.orm import Session

from app.agents.reporting_agent import reporting_agent
from app.agents.inspection_agent import ToolCallingSecurityAgent
from app.api.deps import get_current_user, get_db, require_roles
from app.core.permissions import verify_tenant_isolation
from app.models.finding import Finding
from app.models.project import Project
from app.models.universal_inspection import UniversalInspection
from app.models.user import User, UserRole
from app.schemas.inspect import (
    AIDeepReviewRequest,
    InspectPreviewRequest,
    InspectPreviewResponse,
    UniversalInspectionDetail,
    UniversalInspectionSummary,
)
from app.services.inspect_orchestrator import InspectAnythingOrchestrator

router = APIRouter()


@router.post("/preview", response_model=InspectPreviewResponse)
def preview_inspection_target(
    payload: InspectPreviewRequest,
    current_user: User = Depends(get_current_user),
):
    """Automatically classify what the user pasted/selected before running inspection."""
    info = InspectAnythingOrchestrator.classify_input(
        input_value=payload.input_value,
        filename=payload.filename,
    )
    return InspectPreviewResponse(
        supported=bool(info.get("supported")),
        input_kind=info["input_kind"],
        detected_type=info["detected_type"],
        inspection_mode=info["inspection_mode"],
        summary=info["summary"],
        planned_stages=info.get("planned_stages", []),
        selected_engines=info.get("selected_engines", []),
        unsupported_reason=info.get("unsupported_reason"),
        recommended_alternative=info.get("recommended_alternative"),
    )


@router.post("", response_model=UniversalInspectionDetail, status_code=status.HTTP_201_CREATED)
async def execute_universal_inspection(
    request: Request,
    project_id: Optional[str] = Form(default=None),
    input_value: Optional[str] = Form(default=None),
    file: Optional[UploadFile] = File(default=None),
    current_user: User = Depends(require_roles([UserRole.ENGINEER, UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db),
):
    """
    Central 'Inspect Anything' endpoint accepting either multipart form (URL, GitHub link, or uploaded file)
    or JSON payload ({project_id, input_value}).
    """
    ctype = (request.headers.get("content-type") or "").lower()
    raw_file_bytes: Optional[bytes] = None
    filename: Optional[str] = None

    if "application/json" in ctype:
        body = await request.json()
        project_id = body.get("project_id")
        input_value = body.get("input_value")
    elif file is not None:
        filename = file.filename
        raw_file_bytes = await file.read()

    if not project_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="project_id is required")

    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    verify_tenant_isolation(current_user, project.tenant_id)

    try:
        inspection = InspectAnythingOrchestrator.run_inspection(
            db=db,
            project=project,
            actor=current_user,
            input_value=input_value,
            uploaded_filename=filename,
            uploaded_bytes=raw_file_bytes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    return get_universal_inspection(inspection.id, current_user=current_user, db=db)


@router.get("", response_model=List[UniversalInspectionSummary])
def list_universal_inspections(
    project_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    verify_tenant_isolation(current_user, project.tenant_id)
    return (
        db.query(UniversalInspection)
        .filter(UniversalInspection.project_id == project_id)
        .order_by(UniversalInspection.created_at.desc())
        .limit(50)
        .all()
    )


@router.get("/{inspection_id}", response_model=UniversalInspectionDetail)
def get_universal_inspection(
    inspection_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    inspection = db.query(UniversalInspection).filter(UniversalInspection.id == inspection_id).first()
    if not inspection:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Inspection record not found")
    verify_tenant_isolation(current_user, inspection.tenant_id)

    findings = (
        db.query(Finding)
        .filter(Finding.project_id == inspection.project_id, Finding.asset_id == inspection.asset_id)
        .order_by(Finding.internal_risk_score.desc())
        .all()
    )
    return UniversalInspectionDetail(
        id=inspection.id,
        project_id=inspection.project_id,
        asset_id=inspection.asset_id,
        scan_job_id=inspection.scan_job_id,
        input_kind=inspection.input_kind,
        submitted_input=inspection.submitted_input,
        detected_type=inspection.detected_type,
        inspection_mode=inspection.inspection_mode,
        status=inspection.status,
        error_message=inspection.error_message,
        scores_json=inspection.scores_json,
        started_at=inspection.started_at,
        completed_at=inspection.completed_at,
        created_at=inspection.created_at,
        application_model_json=inspection.application_model_json,
        planned_stages_json=inspection.planned_stages_json,
        stage_progress_json=inspection.stage_progress_json,
        action_plan_json=inspection.action_plan_json,
        coverage_json=inspection.coverage_json,
        executions=inspection.scan_job.executions if inspection.scan_job else [],
        findings=findings,
    )


@router.post("/{inspection_id}/reverify", response_model=UniversalInspectionDetail)
def reverify_universal_inspection(
    inspection_id: str,
    current_user: User = Depends(require_roles([UserRole.ENGINEER, UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db),
):
    prev = db.query(UniversalInspection).filter(UniversalInspection.id == inspection_id).first()
    if not prev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Inspection record not found")
    verify_tenant_isolation(current_user, prev.tenant_id)
    if prev.input_kind == "FILE_UPLOAD":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file archives are deleted after sandbox analysis; re-upload the updated file to verify fixes.",
        )

    new_insp = InspectAnythingOrchestrator.run_inspection(
        db=db,
        project=prev.project,
        actor=current_user,
        input_value=prev.submitted_input,
    )
    return get_universal_inspection(new_insp.id, current_user=current_user, db=db)


@router.get("/{inspection_id}/report")
def export_universal_report(
    inspection_id: str,
    format: str = Query(default="json", pattern="^(json|pdf)$"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Any:
    inspection = db.query(UniversalInspection).filter(UniversalInspection.id == inspection_id).first()
    if not inspection:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Inspection record not found")
    verify_tenant_isolation(current_user, inspection.tenant_id)

    if format == "pdf":
        pdf_bytes = reporting_agent.generate_universal_pdf_report(db, inspection.id)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="sentinel-inspection-{inspection.id[:8]}.pdf"'},
        )
    data: Dict[str, Any] = reporting_agent.generate_universal_json_report(db, inspection.id)
    return data


@router.post("/{inspection_id}/ai-deep-review")
def run_ai_deep_review(
    inspection_id: str,
    payload: AIDeepReviewRequest,
    current_user: User = Depends(require_roles([UserRole.ENGINEER, UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """
    Bounded tool-calling multi-model cross-verification review.
    Optional write-only API key is used transiently in RAM and NEVER persisted or logged.
    """
    inspection = db.query(UniversalInspection).filter(UniversalInspection.id == inspection_id).first()
    if not inspection:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Inspection record not found")
    verify_tenant_isolation(current_user, inspection.tenant_id)

    findings = (
        db.query(Finding)
        .filter(Finding.project_id == inspection.project_id, Finding.asset_id == inspection.asset_id)
        .order_by(Finding.internal_risk_score.desc())
        .all()
    )
    return ToolCallingSecurityAgent.run_deep_review(
        inspection=inspection,
        findings=findings,
        provider=payload.provider,
        api_key=payload.api_key,
        model_name=payload.model_name,
    )
