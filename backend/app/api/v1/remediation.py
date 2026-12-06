from typing import List
from fastapi import APIRouter, Depends, HTTPException, status, Request, Query
from sqlalchemy.orm import Session
from app.api.deps import get_db, get_current_user, get_client_ip, get_user_agent, require_roles
from app.models.user import User, UserRole
from app.models.project import Project
from app.models.finding import Finding, FindingStatus
from app.models.scan import ScanJob
from app.models.remediation import RemediationRecord, PatchReviewStatus
from app.schemas.remediation import RemediationCreate, RemediationResponse, PatchReviewRequest
from app.agents.patch_sandbox import PatchVerificationSandbox
from app.agents.verification_agent import verification_agent
from app.core.permissions import verify_tenant_isolation, require_role_permission
from app.services.audit_service import AuditService

router = APIRouter()


@router.get("/projects/{project_id}/remediations", response_model=List[RemediationResponse])
def list_project_remediations(
    project_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List remediation records for a project."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    verify_tenant_isolation(current_user, project.tenant_id)
    return (
        db.query(RemediationRecord)
        .join(Finding, Finding.id == RemediationRecord.finding_id)
        .filter(Finding.project_id == project_id)
        .order_by(RemediationRecord.created_at.desc())
        .all()
    )


@router.post("/findings/{finding_id}/remediations", response_model=RemediationResponse, status_code=status.HTTP_201_CREATED)
def create_remediation(
    finding_id: str,
    payload: RemediationCreate,
    request: Request,
    current_user: User = Depends(require_roles([UserRole.ENGINEER, UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db)
):
    """Assign an engineer within the same tenant to remediate a finding."""
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    verify_tenant_isolation(current_user, finding.project.tenant_id)

    assignee = db.query(User).filter(User.id == payload.assigned_to_id).first()
    if not assignee:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assigned user not found")
    if assignee.tenant_id != finding.project.tenant_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot assign remediation across tenants")

    finding.status = FindingStatus.REMEDIATION_IN_PROGRESS

    remediation = RemediationRecord(
        finding_id=finding.id,
        assigned_to_id=assignee.id,
        proposed_patch=payload.proposed_patch,
        patch_review_status=PatchReviewStatus.PROPOSED,
        remediation_notes=payload.remediation_notes,
        target_completion_date=payload.target_completion_date
    )
    db.add(remediation)
    db.commit()
    db.refresh(remediation)

    AuditService.log_event(
        db=db,
        tenant_id=current_user.tenant_id,
        actor=current_user,
        action="REMEDIATION_ASSIGNED",
        resource_type="REMEDIATION_RECORD",
        resource_id=remediation.id,
        client_ip=get_client_ip(request),
        user_agent=get_user_agent(request),
        details={"finding_id": finding.id, "assigned_to": assignee.id}
    )

    return remediation


@router.patch("/remediations/{remediation_id}/review", response_model=RemediationResponse)
def review_proposed_patch(
    remediation_id: str,
    payload: PatchReviewRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Review a proposed remediation patch.
    Requires SECURITY_ADMIN or SUPERADMIN role.
    """
    require_role_permission(current_user, [UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])

    remediation = db.query(RemediationRecord).filter(RemediationRecord.id == remediation_id).first()
    if not remediation:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remediation record not found")
    verify_tenant_isolation(current_user, remediation.finding.project.tenant_id)

    remediation.patch_review_status = payload.patch_review_status
    if payload.review_notes:
        remediation.remediation_notes = (remediation.remediation_notes or "") + f"\nReview Notes: {payload.review_notes}"

    db.commit()
    db.refresh(remediation)

    AuditService.log_event(
        db=db,
        tenant_id=current_user.tenant_id,
        actor=current_user,
        action="PATCH_REVIEWED",
        resource_type="REMEDIATION_RECORD",
        resource_id=remediation.id,
        client_ip=get_client_ip(request),
        user_agent=get_user_agent(request),
        details={"status": payload.patch_review_status.value}
    )

    return remediation


@router.post("/findings/{finding_id}/verify")
def verify_finding_fix(
    finding_id: str,
    verification_scan_id: str,
    request: Request,
    current_user: User = Depends(require_roles([UserRole.ENGINEER, UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db)
):
    """
    Verify whether a previous finding has been resolved using evidence from a verification scan
    against the same project and asset.
    """
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    verify_tenant_isolation(current_user, finding.project.tenant_id)

    scan = db.query(ScanJob).filter(ScanJob.id == verification_scan_id).first()
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Verification scan job not found")
    verify_tenant_isolation(current_user, scan.project.tenant_id)

    if scan.project_id != finding.project_id or scan.asset_id != finding.asset_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Verification scan must belong to the same project and target asset as the finding"
        )

    record = verification_agent.verify_finding(
        db=db,
        finding_id=finding_id,
        verification_scan_id=verification_scan_id
    )

    AuditService.log_event(
        db=db,
        tenant_id=current_user.tenant_id,
        actor=current_user,
        action="FINDING_VERIFIED",
        resource_type="VERIFICATION_RECORD",
        resource_id=record.id,
        client_ip=get_client_ip(request),
        user_agent=get_user_agent(request),
        details={"outcome": record.outcome.value, "finding_id": finding.id}
    )

    return {
        "finding_id": finding.id,
        "verification_record_id": record.id,
        "outcome": record.outcome.value,
        "comparison_notes": record.comparison_notes,
        "new_finding_status": finding.status.value,
        "verified_at": record.verified_at.isoformat()
    }


@router.post("/remediations/{remediation_id}/apply-and-verify")
def apply_and_verify_remediation(
    remediation_id: str,
    request: Request,
    workspace_path: str = Query(..., description="Authorized local workspace path for isolated sandbox copy"),
    current_user: User = Depends(require_roles([UserRole.ENGINEER, UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db),
):
    """Apply an APPROVED remediation patch inside an ephemeral sandbox copy and verify via re-scan."""
    remediation = db.query(RemediationRecord).filter(RemediationRecord.id == remediation_id).first()
    if not remediation:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remediation record not found")
    verify_tenant_isolation(current_user, remediation.finding.project.tenant_id)

    try:
        record = PatchVerificationSandbox.apply_and_verify(
            db=db,
            remediation=remediation,
            actor_id=current_user.id,
            workspace_path=workspace_path,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    AuditService.log_event(
        db=db,
        tenant_id=current_user.tenant_id,
        actor=current_user,
        action="PATCH_SANDBOX_VERIFIED",
        resource_type="VERIFICATION_RECORD",
        resource_id=record.id,
        client_ip=get_client_ip(request),
        user_agent=get_user_agent(request),
        details={"remediation_id": remediation.id, "outcome": record.outcome.value},
    )

    return {
        "remediation_id": remediation.id,
        "finding_id": remediation.finding_id,
        "verification_record_id": record.id,
        "outcome": record.outcome.value,
        "comparison_notes": record.comparison_notes,
        "new_finding_status": remediation.finding.status.value,
    }
