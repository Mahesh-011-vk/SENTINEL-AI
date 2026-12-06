from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, status, Request, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_current_user, get_client_ip, get_user_agent, require_roles
from app.core.permissions import verify_tenant_isolation
from app.engines.discovery import AppDiscoveryEngine
from app.models.asset import Asset
from app.models.finding import Finding
from app.models.intelligence import AssetComponent, FindingRelationship
from app.models.project import Project
from app.models.user import User, UserRole
from app.services.audit_service import AuditService
from app.services.correlation_service import CorrelationService
from app.services.threat_intel import ThreatIntelService

router = APIRouter()


class AssetComponentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    asset_id: str
    component_type: str
    name: str
    version: Optional[str] = None
    ecosystem: Optional[str] = None
    purl: Optional[str] = None
    source_file: Optional[str] = None
    discovery_mode: str


class VulnerabilityIntelResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    cve_id: str
    osv_id: Optional[str] = None
    cvss_v3_score: Optional[float] = None
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    is_kev: bool
    kev_date_added: Optional[str] = None
    exploit_available: bool
    source_name: str
    source_url: Optional[str] = None
    summary: Optional[str] = None


class FindingRelationshipResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    source_finding_id: str
    target_finding_id: str
    relationship_type: str
    confidence: float
    rationale: str


@router.post("/assets/{asset_id}/discover", response_model=List[AssetComponentResponse])
def run_asset_discovery(
    asset_id: str,
    request: Request,
    current_user: User = Depends(require_roles([UserRole.ENGINEER, UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db),
):
    """Run Division 01 Application & Technology Discovery on a scoped asset."""
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    verify_tenant_isolation(current_user, asset.project.tenant_id)

    components = AppDiscoveryEngine.discover_and_persist(db, asset)
    AuditService.log_event(
        db=db,
        tenant_id=current_user.tenant_id,
        actor=current_user,
        action="ASSET_DISCOVERY_RUN",
        resource_type="ASSET",
        resource_id=asset.id,
        client_ip=get_client_ip(request),
        user_agent=get_user_agent(request),
        details={"components_discovered": len(components)},
    )
    return components


@router.get("/assets/{asset_id}/components", response_model=List[AssetComponentResponse])
def list_asset_components(
    asset_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    verify_tenant_isolation(current_user, asset.project.tenant_id)
    return db.query(AssetComponent).filter(AssetComponent.asset_id == asset_id).all()


@router.get("/projects/{project_id}/components", response_model=List[AssetComponentResponse])
def list_project_components(
    project_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List all discovered technology components across every inspected target in a project."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    verify_tenant_isolation(current_user, project.tenant_id)
    return db.query(AssetComponent).filter(AssetComponent.project_id == project_id).all()


@router.get("/projects/{project_id}/relationships", response_model=List[FindingRelationshipResponse])
def list_project_relationships(
    project_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List persisted attack-chain correlation relationships across all findings in a project."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    verify_tenant_isolation(current_user, project.tenant_id)
    return (
        db.query(FindingRelationship)
        .join(Finding, Finding.id == FindingRelationship.source_finding_id)
        .filter(Finding.project_id == project_id)
        .all()
    )


@router.get("/intel/cves/{cve_id}", response_model=VulnerabilityIntelResponse)
def get_cve_intelligence(
    cve_id: str,
    fetch_remote: bool = Query(default=False),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    intel = ThreatIntelService.get_or_fetch_cve_intel(db, cve_id, fetch_remote=fetch_remote)
    if not intel:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Threat intelligence not found for {cve_id.upper()}",
        )
    return intel


@router.post("/projects/{project_id}/intel/enrich", response_model=Dict[str, Any])
def enrich_project_threat_intel(
    project_id: str,
    fetch_remote: bool = Query(default=False),
    current_user: User = Depends(require_roles([UserRole.ENGINEER, UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db),
):
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    verify_tenant_isolation(current_user, project.tenant_id)
    return ThreatIntelService.enrich_project_findings(db, project_id, fetch_remote=fetch_remote)


@router.post("/projects/{project_id}/correlate", response_model=List[FindingRelationshipResponse])
def correlate_project_findings(
    project_id: str,
    current_user: User = Depends(require_roles([UserRole.ENGINEER, UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db),
):
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    verify_tenant_isolation(current_user, project.tenant_id)
    return CorrelationService.correlate_project(db, project_id)


@router.get("/findings/{finding_id}/relationships", response_model=List[FindingRelationshipResponse])
def list_finding_relationships(
    finding_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    verify_tenant_isolation(current_user, finding.project.tenant_id)
    return (
        db.query(FindingRelationship)
        .filter(
            (FindingRelationship.source_finding_id == finding_id)
            | (FindingRelationship.target_finding_id == finding_id)
        )
        .all()
    )
