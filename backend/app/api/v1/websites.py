from datetime import datetime, timezone
from typing import Any, Dict, List
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy.orm import Session

from app.agents.reporting_agent import reporting_agent
from app.api.deps import get_client_ip, get_current_user, get_db, get_user_agent, require_roles
from app.core.crypto import encrypt_credentials_payload
from app.core.permissions import verify_tenant_isolation
from app.core.ssrf import SSRFValidationError, TargetSecurityValidator
from app.database import SessionLocal
from app.models.asset import Asset, AssetAuthorization, AssetExposure, AssetType, BusinessCriticality, EnvironmentType
from app.models.finding import Finding
from app.models.project import Project
from app.models.scan import AssessmentMode, ScanJob, ScanStatus, ScanType
from app.models.user import User, UserRole
from app.models.website_assessment import (
    OwnershipVerificationStatus,
    TargetOwnershipVerification,
    WebsiteAssessment,
    WebsiteAssessmentType,
    WebsiteScanProfile,
    WebsiteTarget,
)
from app.schemas.website import (
    OwnershipChallengeRequest,
    OwnershipVerificationResponse,
    WebsiteAssessmentCreateRequest,
    WebsiteAssessmentDetailResponse,
    WebsiteAssessmentSummaryResponse,
    WebsiteTargetCreateRequest,
    WebsiteTargetResponse,
)
from app.services.audit_service import AuditService
from app.services.ownership_verification import OwnershipVerificationService
from app.services.website_orchestrator import website_orchestrator

router = APIRouter()


def _run_website_assessment_bg(assessment_id: str) -> None:
    db = SessionLocal()
    try:
        website_orchestrator.execute_assessment(db, assessment_id)
    finally:
        db.close()


def _get_or_create_target(
    db: Session,
    project: Project,
    actor: User,
    url: str,
    display_name: str | None = None,
    business_description: str | None = None,
) -> WebsiteTarget:
    try:
        normalized_url, origin, hostname = TargetSecurityValidator.normalize_website_url(url)
        TargetSecurityValidator.resolve_and_validate(normalized_url)
    except SSRFValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    existing = (
        db.query(WebsiteTarget)
        .filter(
            WebsiteTarget.project_id == project.id,
            WebsiteTarget.canonical_origin == origin,
        )
        .first()
    )
    if existing:
        if business_description and not existing.business_description:
            existing.business_description = business_description
        db.commit()
        db.refresh(existing)
        return existing

    asset = Asset(
        project_id=project.id,
        name=display_name or hostname,
        asset_type=AssetType.WEB_APPLICATION,
        target_locator=normalized_url,
        environment=EnvironmentType.PRODUCTION,
        business_criticality=BusinessCriticality.HIGH,
        exposure=AssetExposure.INTERNET_FACING,
    )
    db.add(asset)
    db.flush()

    target = WebsiteTarget(
        tenant_id=project.tenant_id,
        project_id=project.id,
        asset_id=asset.id,
        url=normalized_url,
        canonical_origin=origin,
        hostname=hostname,
        display_name=display_name or hostname,
        business_description=business_description,
        created_by_id=actor.id,
    )
    db.add(target)
    db.commit()
    db.refresh(target)
    return target


def _to_summary(a: WebsiteAssessment) -> WebsiteAssessmentSummaryResponse:
    return WebsiteAssessmentSummaryResponse(
        id=a.id,
        project_id=a.project_id,
        website_target_id=a.website_target_id,
        asset_id=a.asset_id,
        scan_job_id=a.scan_job_id,
        url=a.website_target.url,
        canonical_origin=a.website_target.canonical_origin,
        display_name=a.website_target.display_name,
        assessment_type=a.assessment_type,
        scan_profile=a.scan_profile,
        authorization_state=a.authorization_state,
        scan_status=a.scan_job.status.value if a.scan_job else "PENDING",
        kill_switched=a.kill_switched,
        posture_summary_json=a.posture_summary_json,
        started_at=a.started_at,
        completed_at=a.completed_at,
        created_at=a.created_at,
    )


@router.get("/targets", response_model=List[WebsiteTargetResponse])
def list_website_targets(
    project_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    verify_tenant_isolation(current_user, project.tenant_id)
    return (
        db.query(WebsiteTarget)
        .filter(WebsiteTarget.project_id == project_id)
        .order_by(WebsiteTarget.created_at.desc())
        .all()
    )


@router.post("/targets", response_model=WebsiteTargetResponse, status_code=status.HTTP_201_CREATED)
def register_website_target(
    payload: WebsiteTargetCreateRequest,
    request: Request,
    current_user: User = Depends(require_roles([UserRole.ENGINEER, UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db),
):
    project = db.query(Project).filter(Project.id == payload.project_id).first()
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    verify_tenant_isolation(current_user, project.tenant_id)

    target = _get_or_create_target(
        db=db,
        project=project,
        actor=current_user,
        url=payload.url,
        display_name=payload.display_name,
        business_description=payload.business_description,
    )
    AuditService.log_event(
        db=db,
        tenant_id=current_user.tenant_id,
        actor=current_user,
        action="WEBSITE_TARGET_REGISTERED",
        resource_type="WEBSITE_TARGET",
        resource_id=target.id,
        client_ip=get_client_ip(request),
        user_agent=get_user_agent(request),
        details={"url": target.canonical_origin},
    )
    return target


@router.post("/targets/{target_id}/ownership/challenge", response_model=OwnershipVerificationResponse, status_code=status.HTTP_201_CREATED)
def create_ownership_challenge(
    target_id: str,
    payload: OwnershipChallengeRequest,
    current_user: User = Depends(require_roles([UserRole.ENGINEER, UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db),
):
    target = db.query(WebsiteTarget).filter(WebsiteTarget.id == target_id).first()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Website target not found")
    verify_tenant_isolation(current_user, target.tenant_id)
    return OwnershipVerificationService.create_challenge(db, target, payload.verification_method)


@router.post("/targets/{target_id}/ownership/verify", response_model=OwnershipVerificationResponse)
def verify_ownership_challenge(
    target_id: str,
    verification_id: str = Query(...),
    request: Request = None,
    current_user: User = Depends(require_roles([UserRole.ENGINEER, UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db),
):
    target = db.query(WebsiteTarget).filter(WebsiteTarget.id == target_id).first()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Website target not found")
    verify_tenant_isolation(current_user, target.tenant_id)

    verification = (
        db.query(TargetOwnershipVerification)
        .filter(
            TargetOwnershipVerification.id == verification_id,
            TargetOwnershipVerification.website_target_id == target.id,
        )
        .first()
    )
    if not verification:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Verification challenge not found")

    res = OwnershipVerificationService.verify_challenge(db, verification, target, current_user)
    if request:
        AuditService.log_event(
            db=db,
            tenant_id=current_user.tenant_id,
            actor=current_user,
            action="WEBSITE_OWNERSHIP_VERIFIED" if res.status == OwnershipVerificationStatus.VERIFIED else "WEBSITE_OWNERSHIP_FAILED",
            resource_type="WEBSITE_TARGET",
            resource_id=target.id,
            client_ip=get_client_ip(request),
            user_agent=get_user_agent(request),
            details={"method": res.verification_method.value, "status": res.status.value},
        )
    return res


@router.get("/assessments", response_model=List[WebsiteAssessmentSummaryResponse])
def list_website_assessments(
    project_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    verify_tenant_isolation(current_user, project.tenant_id)
    rows = (
        db.query(WebsiteAssessment)
        .filter(WebsiteAssessment.project_id == project_id)
        .order_by(WebsiteAssessment.created_at.desc())
        .limit(50)
        .all()
    )
    return [_to_summary(a) for a in rows]


@router.post("/assessments", response_model=WebsiteAssessmentDetailResponse, status_code=status.HTTP_201_CREATED)
def submit_website_assessment(
    payload: WebsiteAssessmentCreateRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    execute_sync: bool = Query(default=True),
    current_user: User = Depends(require_roles([UserRole.ENGINEER, UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db),
):
    project = db.query(Project).filter(Project.id == payload.project_id).first()
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    verify_tenant_isolation(current_user, project.tenant_id)

    # Strict Separation: Public assessment can ONLY run PASSIVE profile
    if payload.assessment_type == WebsiteAssessmentType.PUBLIC_PASSIVE and payload.scan_profile != WebsiteScanProfile.PASSIVE:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Public Website Assessment is restricted to PASSIVE profile only. Verify ownership for active testing.",
        )

    target = _get_or_create_target(
        db=db,
        project=project,
        actor=current_user,
        url=payload.url,
        display_name=payload.display_name,
        business_description=payload.business_description,
    )

    now = datetime.now(timezone.utc)
    authorization_state = "UNVERIFIED_PUBLIC"
    verified_record_id = None

    if payload.assessment_type == WebsiteAssessmentType.AUTHORIZED:
        # Check whether target has an explicit verified ownership challenge or valid AssetAuthorization
        ver = None
        if payload.verification_id:
            ver = (
                db.query(TargetOwnershipVerification)
                .filter(
                    TargetOwnershipVerification.id == payload.verification_id,
                    TargetOwnershipVerification.website_target_id == target.id,
                    TargetOwnershipVerification.status == OwnershipVerificationStatus.VERIFIED,
                )
                .first()
            )
        if not ver:
            ver = (
                db.query(TargetOwnershipVerification)
                .filter(
                    TargetOwnershipVerification.website_target_id == target.id,
                    TargetOwnershipVerification.status == OwnershipVerificationStatus.VERIFIED,
                )
                .order_by(TargetOwnershipVerification.verified_at.desc())
                .first()
            )
        active_asset_auth = (
            db.query(AssetAuthorization)
            .filter(
                AssetAuthorization.asset_id == target.asset_id,
                AssetAuthorization.is_revoked.is_(False),
                AssetAuthorization.expires_at > now,
            )
            .first()
        )

        if ver or active_asset_auth:
            authorization_state = "OWNERSHIP_VERIFIED"
            verified_record_id = ver.id if ver else None
        elif payload.ownership_declaration_confirmed:
            # Checkbox/declaration alone may NOT execute STANDARD or ADVANCED active scans
            if payload.scan_profile in (WebsiteScanProfile.STANDARD, WebsiteScanProfile.ADVANCED):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Checkbox declaration alone cannot authorize STANDARD or ADVANCED active DAST. Complete DNS TXT, .well-known, or Admin authorization first.",
                )
            authorization_state = "DECLARATION_ONLY"
        else:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Authorized assessment requires confirmed ownership verification.",
            )

        if payload.scan_profile == WebsiteScanProfile.ADVANCED and not payload.allowed_domains:
            # Default to explicit canonical hostname only if user explicitly verified ownership, still bounded strictly
            pass

    allowed_domains = [d.strip().lower() for d in (payload.allowed_domains or [target.hostname]) if d.strip()]
    # Never expand allowed_domains beyond verified target hostname unless explicitly matching subdomains of verified hostname
    for dom in allowed_domains:
        if dom != target.hostname and not dom.endswith("." + target.hostname):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Out-of-scope domain '{dom}' does not belong to verified target '{target.hostname}'.",
            )

    enc_creds = None
    if payload.test_credentials and payload.assessment_type == WebsiteAssessmentType.AUTHORIZED:
        enc_creds = encrypt_credentials_payload(payload.test_credentials.model_dump(exclude_none=True))

    scan_type = ScanType.CONFIG if payload.scan_profile == WebsiteScanProfile.PASSIVE else ScanType.DAST
    mode = AssessmentMode.BLACK_BOX if payload.scan_profile == WebsiteScanProfile.PASSIVE else AssessmentMode.GRAY_BOX
    job = ScanJob(
        project_id=project.id,
        asset_id=target.asset_id,
        triggered_by_id=current_user.id,
        scan_type=scan_type,
        assessment_mode=mode,
        status=ScanStatus.PENDING,
    )
    db.add(job)
    db.flush()

    assessment = WebsiteAssessment(
        tenant_id=project.tenant_id,
        project_id=project.id,
        website_target_id=target.id,
        asset_id=target.asset_id,
        scan_job_id=job.id,
        triggered_by_id=current_user.id,
        assessment_type=payload.assessment_type,
        scan_profile=payload.scan_profile,
        authorization_state=authorization_state,
        verification_id=verified_record_id,
        scope_json={
            "allowed_domains": allowed_domains,
            "in_scope_paths": payload.in_scope_paths or [],
            "excluded_paths": payload.excluded_paths or [],
            "rate_limit_rps": payload.rate_limit_rps,
            "max_pages": payload.max_pages,
            "timeout_seconds": payload.timeout_seconds,
            "testing_window_note": payload.testing_window_note,
            "has_test_credentials": bool(enc_creds),
        },
        encrypted_credentials_blob=enc_creds,
    )
    db.add(assessment)
    db.commit()
    db.refresh(assessment)

    AuditService.log_event(
        db=db,
        tenant_id=current_user.tenant_id,
        actor=current_user,
        action="WEBSITE_ASSESSMENT_STARTED",
        resource_type="WEBSITE_ASSESSMENT",
        resource_id=assessment.id,
        client_ip=get_client_ip(request),
        user_agent=get_user_agent(request),
        details={
            "url": target.canonical_origin,
            "type": payload.assessment_type.value,
            "profile": payload.scan_profile.value,
            "authorization_state": authorization_state,
        },
    )

    if execute_sync:
        assessment = website_orchestrator.execute_assessment(db, assessment.id)
    else:
        background_tasks.add_task(_run_website_assessment_bg, assessment.id)

    return get_website_assessment(assessment.id, current_user=current_user, db=db)


@router.get("/assessments/{assessment_id}", response_model=WebsiteAssessmentDetailResponse)
def get_website_assessment(
    assessment_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    assessment = db.query(WebsiteAssessment).filter(WebsiteAssessment.id == assessment_id).first()
    if not assessment:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Website assessment not found")
    verify_tenant_isolation(current_user, assessment.tenant_id)

    findings = (
        db.query(Finding)
        .filter(Finding.project_id == assessment.project_id, Finding.asset_id == assessment.asset_id)
        .order_by(Finding.internal_risk_score.desc())
        .all()
    )
    summary = _to_summary(assessment)
    return WebsiteAssessmentDetailResponse(
        **summary.model_dump(),
        scope_json=assessment.scope_json,
        category_matrix_json=assessment.category_matrix_json,
        coverage_json=assessment.coverage_json,
        executions=assessment.scan_job.executions if assessment.scan_job else [],
        findings=findings,
    )


@router.post("/assessments/{assessment_id}/kill", response_model=WebsiteAssessmentSummaryResponse)
def kill_website_assessment(
    assessment_id: str,
    request: Request,
    current_user: User = Depends(require_roles([UserRole.ENGINEER, UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db),
):
    """Emergency kill switch to halt a running website assessment immediately."""
    assessment = db.query(WebsiteAssessment).filter(WebsiteAssessment.id == assessment_id).first()
    if not assessment:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Website assessment not found")
    verify_tenant_isolation(current_user, assessment.tenant_id)

    assessment.kill_switched = True
    if assessment.scan_job and assessment.scan_job.status in (ScanStatus.PENDING, ScanStatus.RUNNING):
        assessment.scan_job.status = ScanStatus.CANCELLED
        assessment.scan_job.error_message = "Halted via emergency kill switch"
        assessment.scan_job.completed_at = datetime.now(timezone.utc)
        assessment.completed_at = assessment.scan_job.completed_at
    db.commit()
    db.refresh(assessment)

    AuditService.log_event(
        db=db,
        tenant_id=current_user.tenant_id,
        actor=current_user,
        action="WEBSITE_ASSESSMENT_KILLED",
        resource_type="WEBSITE_ASSESSMENT",
        resource_id=assessment.id,
        client_ip=get_client_ip(request),
        user_agent=get_user_agent(request),
    )
    return _to_summary(assessment)


@router.post("/assessments/{assessment_id}/reassess", response_model=WebsiteAssessmentDetailResponse)
def reassess_website(
    assessment_id: str,
    request: Request,
    current_user: User = Depends(require_roles([UserRole.ENGINEER, UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db),
):
    """Re-run a website assessment with the same verified target & scope to verify fixes."""
    prev = db.query(WebsiteAssessment).filter(WebsiteAssessment.id == assessment_id).first()
    if not prev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Website assessment not found")
    verify_tenant_isolation(current_user, prev.tenant_id)

    job = ScanJob(
        project_id=prev.project_id,
        asset_id=prev.asset_id,
        triggered_by_id=current_user.id,
        scan_type=ScanType.CONFIG if prev.scan_profile == WebsiteScanProfile.PASSIVE else ScanType.DAST,
        assessment_mode=AssessmentMode.CONTINUOUS,
        status=ScanStatus.PENDING,
    )
    db.add(job)
    db.flush()

    new_a = WebsiteAssessment(
        tenant_id=prev.tenant_id,
        project_id=prev.project_id,
        website_target_id=prev.website_target_id,
        asset_id=prev.asset_id,
        scan_job_id=job.id,
        triggered_by_id=current_user.id,
        assessment_type=prev.assessment_type,
        scan_profile=prev.scan_profile,
        authorization_state=prev.authorization_state,
        verification_id=prev.verification_id,
        scope_json=prev.scope_json,
        encrypted_credentials_blob=prev.encrypted_credentials_blob,
    )
    db.add(new_a)
    db.commit()
    db.refresh(new_a)

    website_orchestrator.execute_assessment(db, new_a.id)
    AuditService.log_event(
        db=db,
        tenant_id=current_user.tenant_id,
        actor=current_user,
        action="WEBSITE_REASSESSMENT_EXECUTED",
        resource_type="WEBSITE_ASSESSMENT",
        resource_id=new_a.id,
        client_ip=get_client_ip(request),
        user_agent=get_user_agent(request),
        details={"previous_assessment_id": prev.id},
    )
    return get_website_assessment(new_a.id, current_user=current_user, db=db)


@router.get("/assessments/{assessment_id}/report")
def export_website_report(
    assessment_id: str,
    format: str = Query(default="json", pattern="^(json|pdf)$"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Any:
    assessment = db.query(WebsiteAssessment).filter(WebsiteAssessment.id == assessment_id).first()
    if not assessment:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Website assessment not found")
    verify_tenant_isolation(current_user, assessment.tenant_id)

    if format == "pdf":
        pdf_bytes = reporting_agent.generate_website_pdf_report(db, assessment.id)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="website-assessment-{assessment.id[:8]}.pdf"'},
        )
    data: Dict[str, Any] = reporting_agent.generate_website_json_report(db, assessment.id)
    return data
