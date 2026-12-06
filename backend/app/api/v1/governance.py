import hashlib
import hmac
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Header, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_current_user, get_client_ip, get_user_agent, require_roles
from app.core.permissions import verify_tenant_isolation
from app.models.asset import Asset
from app.models.finding import Finding, FindingStatus, RiskLevel
from app.models.governance import (
    IntegrationConfig,
    NotificationEvent,
    PolicyDefinition,
    PostureSnapshot,
    ScanSchedule,
)
from app.models.project import Project
from app.models.scan import AssessmentMode, ScanJob, ScanStatus, ScanType
from app.models.tenant import Tenant
from app.models.user import User, UserRole
from app.schemas.auth import TenantResponse, UserResponse
from app.scanners.manager import scanner_manager
from app.services.audit_service import AuditService
from app.services.policy_engine import policy_engine, PolicyConfig

router = APIRouter()


class PolicyCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=255)
    max_critical_findings: int = 0
    max_high_findings: int = 2
    max_risk_score: float = 60.0
    allow_unresolved_secrets: bool = False
    max_cvss_threshold: float = 8.5
    enforce_production_tls: bool = True


class PolicyDefinitionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    project_id: str
    name: str
    max_critical_findings: int
    max_high_findings: int
    max_risk_score: float
    allow_unresolved_secrets: bool
    max_cvss_threshold: float
    enforce_production_tls: bool
    is_active: bool
    created_at: datetime


class ScheduleCreateRequest(BaseModel):
    asset_id: str
    scan_type: ScanType = ScanType.FULL
    assessment_mode: AssessmentMode = AssessmentMode.CONTINUOUS
    cron_expression: str = "0 2 * * *"


class ScheduleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    project_id: str
    asset_id: str
    scan_type: str
    assessment_mode: str
    cron_expression: str
    is_active: bool
    last_run_at: Optional[datetime] = None
    created_at: datetime


class IntegrationCreateRequest(BaseModel):
    provider: str = Field(..., description="GITHUB, GITLAB, BITBUCKET, SLACK, TEAMS, JIRA")
    name: str = Field(..., min_length=2, max_length=255)
    endpoint_url: Optional[str] = None
    webhook_secret: Optional[str] = None
    config_json: Optional[Dict[str, Any]] = None


class IntegrationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    provider: str
    name: str
    endpoint_url: Optional[str] = None
    has_webhook_secret: bool = False
    is_active: bool
    created_at: datetime


class PostureSnapshotResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    project_id: str
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    avg_risk_score: float
    policy_status: str
    captured_at: datetime


class NotificationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    project_id: Optional[str] = None
    severity: str
    channel: str
    title: str
    message: str
    is_read: bool
    created_at: datetime


class RoleUpdateRequest(BaseModel):
    role: UserRole


@router.get("/orgs/current", response_model=TenantResponse)
def get_current_org(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    tenant = db.query(Tenant).filter(Tenant.id == current_user.tenant_id).first()
    if not tenant:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")
    return tenant


@router.get("/orgs/users", response_model=List[UserResponse])
def list_org_users(
    current_user: User = Depends(require_roles([UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db),
):
    return db.query(User).filter(User.tenant_id == current_user.tenant_id).all()


@router.patch("/orgs/users/{user_id}/role", response_model=UserResponse)
def update_org_user_role(
    user_id: str,
    payload: RoleUpdateRequest,
    request: Request,
    current_user: User = Depends(require_roles([UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db),
):
    target_user = db.query(User).filter(User.id == user_id).first()
    if not target_user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    verify_tenant_isolation(current_user, target_user.tenant_id)
    if payload.role == UserRole.SUPERADMIN and current_user.role != UserRole.SUPERADMIN:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only SUPERADMIN may grant SUPERADMIN")

    target_user.role = payload.role
    db.commit()
    db.refresh(target_user)
    AuditService.log_event(
        db=db,
        tenant_id=current_user.tenant_id,
        actor=current_user,
        action="USER_ROLE_UPDATED",
        resource_type="USER",
        resource_id=target_user.id,
        client_ip=get_client_ip(request),
        user_agent=get_user_agent(request),
        details={"new_role": payload.role.value},
    )
    return target_user


@router.get("/projects/{project_id}/policies", response_model=List[PolicyDefinitionResponse])
def list_project_policies(
    project_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    verify_tenant_isolation(current_user, project.tenant_id)
    return db.query(PolicyDefinition).filter(PolicyDefinition.project_id == project_id).all()


@router.post("/projects/{project_id}/policies", response_model=PolicyDefinitionResponse, status_code=status.HTTP_201_CREATED)
def create_project_policy(
    project_id: str,
    payload: PolicyCreateRequest,
    current_user: User = Depends(require_roles([UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db),
):
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    verify_tenant_isolation(current_user, project.tenant_id)

    policy = PolicyDefinition(
        tenant_id=project.tenant_id,
        project_id=project.id,
        **payload.model_dump(),
    )
    db.add(policy)
    db.commit()
    db.refresh(policy)
    return policy


@router.get("/projects/{project_id}/schedules", response_model=List[ScheduleResponse])
def list_scan_schedules(
    project_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    verify_tenant_isolation(current_user, project.tenant_id)
    return db.query(ScanSchedule).filter(ScanSchedule.project_id == project_id).all()


@router.post("/projects/{project_id}/schedules", response_model=ScheduleResponse, status_code=status.HTTP_201_CREATED)
def create_scan_schedule(
    project_id: str,
    payload: ScheduleCreateRequest,
    current_user: User = Depends(require_roles([UserRole.ENGINEER, UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db),
):
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    verify_tenant_isolation(current_user, project.tenant_id)
    asset = db.query(Asset).filter(Asset.id == payload.asset_id, Asset.project_id == project_id).first()
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found in project")

    schedule = ScanSchedule(
        tenant_id=project.tenant_id,
        project_id=project.id,
        asset_id=asset.id,
        scan_type=payload.scan_type.value,
        assessment_mode=payload.assessment_mode.value,
        cron_expression=payload.cron_expression,
    )
    db.add(schedule)
    db.commit()
    db.refresh(schedule)
    return schedule


@router.post("/projects/{project_id}/posture/snapshot", response_model=PostureSnapshotResponse, status_code=status.HTTP_201_CREATED)
def capture_posture_snapshot(
    project_id: str,
    current_user: User = Depends(require_roles([UserRole.ENGINEER, UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db),
):
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    verify_tenant_isolation(current_user, project.tenant_id)

    active = db.query(Finding).filter(
        Finding.project_id == project_id,
        Finding.status.in_([FindingStatus.OPEN, FindingStatus.TRIAGED, FindingStatus.REOPENED]),
    ).all()
    scores = [f.internal_risk_score for f in active if f.internal_risk_score is not None]
    avg_score = round(sum(scores) / len(scores), 2) if scores else 0.0

    saved_policy = db.query(PolicyDefinition).filter(
        PolicyDefinition.project_id == project_id, PolicyDefinition.is_active.is_(True)
    ).first()
    cfg = PolicyConfig(
        max_critical_findings=saved_policy.max_critical_findings,
        max_high_findings=saved_policy.max_high_findings,
        max_risk_score=saved_policy.max_risk_score,
        allow_unresolved_secrets=saved_policy.allow_unresolved_secrets,
        max_cvss_threshold=saved_policy.max_cvss_threshold,
        enforce_production_tls=saved_policy.enforce_production_tls,
    ) if saved_policy else PolicyConfig()
    policy_res = policy_engine.evaluate(db, project_id, cfg)

    snap = PostureSnapshot(
        tenant_id=project.tenant_id,
        project_id=project.id,
        total_findings=len(active),
        critical_count=sum(1 for f in active if f.internal_risk_level == RiskLevel.CRITICAL),
        high_count=sum(1 for f in active if f.internal_risk_level == RiskLevel.HIGH),
        medium_count=sum(1 for f in active if f.internal_risk_level == RiskLevel.MEDIUM),
        low_count=sum(1 for f in active if f.internal_risk_level == RiskLevel.LOW),
        avg_risk_score=avg_score,
        policy_status=policy_res.overall_status.value,
        captured_at=datetime.now(timezone.utc),
    )
    db.add(snap)

    if policy_res.overall_status.value == "FAILED":
        db.add(NotificationEvent(
            tenant_id=project.tenant_id,
            project_id=project.id,
            severity="CRITICAL",
            channel="IN_APP",
            title=f"Policy Gate Failed for {project.name}",
            message=policy_res.summary,
        ))

    db.commit()
    db.refresh(snap)
    return snap


@router.get("/projects/{project_id}/posture/history", response_model=List[PostureSnapshotResponse])
def get_posture_history(
    project_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    verify_tenant_isolation(current_user, project.tenant_id)
    return (
        db.query(PostureSnapshot)
        .filter(PostureSnapshot.project_id == project_id)
        .order_by(PostureSnapshot.captured_at.desc())
        .limit(30)
        .all()
    )


@router.get("/notifications", response_model=List[NotificationResponse])
def list_notifications(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return (
        db.query(NotificationEvent)
        .filter(NotificationEvent.tenant_id == current_user.tenant_id)
        .order_by(NotificationEvent.created_at.desc())
        .limit(50)
        .all()
    )


@router.patch("/notifications/{notification_id}/read", response_model=NotificationResponse)
def mark_notification_read(
    notification_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    notif = db.query(NotificationEvent).filter(NotificationEvent.id == notification_id).first()
    if not notif:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found")
    verify_tenant_isolation(current_user, notif.tenant_id)
    notif.is_read = True
    db.commit()
    db.refresh(notif)
    return notif


@router.get("/integrations", response_model=List[IntegrationResponse])
def list_integrations(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = db.query(IntegrationConfig).filter(IntegrationConfig.tenant_id == current_user.tenant_id).all()
    return [
        IntegrationResponse(
            id=r.id,
            provider=r.provider,
            name=r.name,
            endpoint_url=r.endpoint_url,
            has_webhook_secret=bool(r.webhook_secret),
            is_active=r.is_active,
            created_at=r.created_at,
        )
        for r in rows
    ]


@router.post("/integrations", response_model=IntegrationResponse, status_code=status.HTTP_201_CREATED)
def create_integration(
    payload: IntegrationCreateRequest,
    current_user: User = Depends(require_roles([UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db),
):
    cfg = IntegrationConfig(
        tenant_id=current_user.tenant_id,
        provider=payload.provider.upper(),
        name=payload.name,
        endpoint_url=payload.endpoint_url,
        webhook_secret=payload.webhook_secret,
        config_json=payload.config_json,
    )
    db.add(cfg)
    db.commit()
    db.refresh(cfg)
    return IntegrationResponse(
        id=cfg.id,
        provider=cfg.provider,
        name=cfg.name,
        endpoint_url=cfg.endpoint_url,
        has_webhook_secret=bool(cfg.webhook_secret),
        is_active=cfg.is_active,
        created_at=cfg.created_at,
    )


@router.post("/webhooks/ci/{integration_id}", status_code=status.HTTP_202_ACCEPTED)
async def receive_ci_webhook(
    integration_id: str,
    request: Request,
    x_hub_signature_256: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
):
    """
    HMAC-SHA256 verified CI/CD webhook receiver (GitHub/GitLab/Bitbucket).
    Triggers CONTINUOUS reassessment for matching repository assets.
    """
    integration = db.query(IntegrationConfig).filter(
        IntegrationConfig.id == integration_id,
        IntegrationConfig.is_active.is_(True),
    ).first()
    if not integration or not integration.webhook_secret:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Active webhook integration not found")

    raw_body = await request.body()
    expected_sig = "sha256=" + hmac.new(
        integration.webhook_secret.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()

    if not x_hub_signature_256 or not hmac.compare_digest(expected_sig, x_hub_signature_256):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid webhook HMAC signature")

    payload = await request.json()
    repo_url = (payload.get("repository", {}) or {}).get("html_url") or (payload.get("repository", {}) or {}).get("clone_url") or ""

    # Find tenant admin/actor to attribute triggered continuous scan
    actor = db.query(User).filter(User.tenant_id == integration.tenant_id, User.is_active.is_(True)).first()
    triggered_jobs: List[str] = []
    if repo_url and actor:
        matching_assets = (
            db.query(Asset)
            .join(Project, Project.id == Asset.project_id)
            .filter(Project.tenant_id == integration.tenant_id, Asset.target_locator.contains(repo_url.removesuffix(".git")))
            .all()
        )
        for asset in matching_assets:
            job = ScanJob(
                project_id=asset.project_id,
                asset_id=asset.id,
                triggered_by_id=actor.id,
                scan_type=ScanType.SAST,
                assessment_mode=AssessmentMode.CONTINUOUS,
                status=ScanStatus.PENDING,
            )
            db.add(job)
            db.commit()
            db.refresh(job)
            scanner_manager.execute_scan_job(db, job.id)
            triggered_jobs.append(job.id)

    AuditService.log_event(
        db=db,
        tenant_id=integration.tenant_id,
        action="CI_WEBHOOK_RECEIVED",
        resource_type="INTEGRATION",
        resource_id=integration.id,
        details={"provider": integration.provider, "triggered_scans": triggered_jobs},
    )
    return {"status": "accepted", "triggered_scans": triggered_jobs}
