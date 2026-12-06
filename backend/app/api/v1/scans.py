import os
import shutil
import tempfile
from datetime import datetime, timezone
from typing import List
from fastapi import APIRouter, Depends, HTTPException, status, Request, BackgroundTasks, UploadFile, File, Form
from sqlalchemy.orm import Session
from app.config import settings
from app.api.deps import get_db, get_current_user, get_client_ip, get_user_agent, require_roles
from app.database import SessionLocal
from app.models.user import User, UserRole
from app.models.project import Project
from app.models.asset import Asset, AssetType, AssetAuthorization
from app.models.scan import ScanJob, ScanType, AssessmentMode, ScanStatus
from app.schemas.scan import ScanJobCreate, ScanJobResponse
from app.core.permissions import verify_tenant_isolation
from app.core.archive_validator import ArchiveSecurityValidator, ArchiveSecurityError
from app.services.assessment_modes import validate_scan_mode_compatibility
from app.services.audit_service import AuditService
from app.scanners.manager import scanner_manager
from app.worker.tasks import execute_scan_job_task

router = APIRouter()


def run_background_scan(scan_job_id: str):
    """Fallback background task executing scanner orchestration in isolated DB session."""
    db = SessionLocal()
    try:
        scanner_manager.execute_scan_job(db, scan_job_id)
    finally:
        db.close()


@router.post("/projects/{project_id}/scans", response_model=ScanJobResponse, status_code=status.HTTP_202_ACCEPTED)
def trigger_scan(
    project_id: str,
    payload: ScanJobCreate,
    request: Request,
    background_tasks: BackgroundTasks,
    execute_sync: bool = False,
    current_user: User = Depends(require_roles([UserRole.ENGINEER, UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db)
):
    """
    Trigger a security assessment job.
    Enforces authorization check for web/DAST/API scans.
    Dispatches via Celery/Redis when USE_CELERY_WORKER is enabled, or BackgroundTasks otherwise.
    """
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    verify_tenant_isolation(current_user, project.tenant_id)

    asset = db.query(Asset).filter(Asset.id == payload.asset_id, Asset.project_id == project_id).first()
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target asset not found in project")

    # Determine assessment mode based on asset type if omitted
    mode = payload.assessment_mode
    if mode is None:
        if asset.asset_type in (AssetType.WEB_APPLICATION, AssetType.API_ENDPOINT):
            mode = AssessmentMode.BLACK_BOX
        else:
            mode = AssessmentMode.WHITE_BOX

    if not validate_scan_mode_compatibility(mode, payload.scan_type):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Scan type {payload.scan_type.value} is not permitted under assessment mode {mode.value}"
        )

    if payload.scan_type in (ScanType.DAST, ScanType.FULL) and asset.asset_type in (AssetType.WEB_APPLICATION, AssetType.API_ENDPOINT):
        now = datetime.now(timezone.utc)
        valid_auth = db.query(AssetAuthorization).filter(
            AssetAuthorization.asset_id == asset.id,
            AssetAuthorization.is_revoked.is_(False),
            AssetAuthorization.expires_at > now
        ).first()

        if not valid_auth:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Web application assessment requires a valid, unexpired AssetAuthorizationRecord signed by a Security Admin"
            )

    job = ScanJob(
        project_id=project_id,
        asset_id=asset.id,
        triggered_by_id=current_user.id,
        scan_type=payload.scan_type,
        assessment_mode=mode,
        status=ScanStatus.PENDING,
        started_at=datetime.now(timezone.utc)
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    AuditService.log_event(
        db=db,
        tenant_id=current_user.tenant_id,
        actor=current_user,
        action="SCAN_TRIGGERED",
        resource_type="SCAN_JOB",
        resource_id=job.id,
        client_ip=get_client_ip(request),
        user_agent=get_user_agent(request),
        details={"scan_type": job.scan_type.value, "asset_id": asset.id}
    )

    if execute_sync:
        job = scanner_manager.execute_scan_job(db, job.id)
    elif settings.USE_CELERY_WORKER:
        execute_scan_job_task.delay(job.id)
    else:
        background_tasks.add_task(run_background_scan, job.id)

    return job


@router.post("/projects/{project_id}/scans/upload", response_model=ScanJobResponse, status_code=status.HTTP_201_CREATED)
async def upload_and_scan_archive(
    project_id: str,
    request: Request,
    asset_id: str = Form(...),
    scan_type: ScanType = Form(ScanType.SAST),
    archive: UploadFile = File(...),
    current_user: User = Depends(require_roles([UserRole.ENGINEER, UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db),
):
    """
    Upload a source code .zip archive, validate against Zip Slip/symlinks/Zip Bombs,
    and run static/secret/SCA scanners against the extracted isolated workspace.
    """
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    verify_tenant_isolation(current_user, project.tenant_id)

    asset = db.query(Asset).filter(Asset.id == asset_id, Asset.project_id == project_id).first()
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target asset not found in project")

    tmp_dir = tempfile.mkdtemp(prefix="sentinel_upload_")
    archive_path = os.path.join(tmp_dir, "upload.zip")
    extract_dir = os.path.join(tmp_dir, "src")

    try:
        total_written = 0
        with open(archive_path, "wb") as out_f:
            while True:
                chunk = await archive.read(65536)
                if not chunk:
                    break
                total_written += len(chunk)
                if total_written > settings.MAX_ARCHIVE_SIZE_BYTES:
                    raise HTTPException(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        detail=f"Uploaded archive exceeds maximum size ({settings.MAX_ARCHIVE_SIZE_BYTES} bytes)"
                    )
                out_f.write(chunk)

        try:
            ArchiveSecurityValidator.validate_and_extract_zip(archive_path, extract_dir)
        except ArchiveSecurityError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

        job = ScanJob(
            project_id=project_id,
            asset_id=asset.id,
            triggered_by_id=current_user.id,
            scan_type=scan_type,
            status=ScanStatus.PENDING,
            started_at=datetime.now(timezone.utc),
        )
        db.add(job)
        db.commit()
        db.refresh(job)

        AuditService.log_event(
            db=db,
            tenant_id=current_user.tenant_id,
            actor=current_user,
            action="SCAN_ARCHIVE_UPLOADED",
            resource_type="SCAN_JOB",
            resource_id=job.id,
            client_ip=get_client_ip(request),
            user_agent=get_user_agent(request),
            details={"scan_type": scan_type.value, "asset_id": asset.id, "bytes": total_written},
        )

        job = scanner_manager.execute_scan_job(db, job.id, options={"workspace_override": extract_dir})
        return job
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


@router.get("/projects/{project_id}/scans", response_model=List[ScanJobResponse])
def list_project_scans(
    project_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """List scan jobs for a project."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    verify_tenant_isolation(current_user, project.tenant_id)
    return db.query(ScanJob).filter(ScanJob.project_id == project_id).order_by(ScanJob.created_at.desc()).limit(50).all()


@router.get("/scans/{scan_id}", response_model=ScanJobResponse)
def get_scan_status(
    scan_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Retrieve scan status and per-scanner execution records."""
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if not job:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found")
    verify_tenant_isolation(current_user, job.project.tenant_id)
    return job


@router.post("/scans/{scan_id}/cancel", response_model=ScanJobResponse)
def cancel_scan(
    scan_id: str,
    request: Request,
    current_user: User = Depends(require_roles([UserRole.ENGINEER, UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db)
):
    """Cancel a pending or running assessment job."""
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    if not job:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found")
    verify_tenant_isolation(current_user, job.project.tenant_id)

    if job.status in (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Cannot cancel scan in status {job.status.value}")

    job.status = ScanStatus.CANCELLED
    job.completed_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(job)

    AuditService.log_event(
        db=db,
        tenant_id=current_user.tenant_id,
        actor=current_user,
        action="SCAN_CANCELLED",
        resource_type="SCAN_JOB",
        resource_id=job.id,
        client_ip=get_client_ip(request),
        user_agent=get_user_agent(request)
    )

    return job
