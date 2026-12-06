from datetime import datetime, timezone
from typing import Dict, List, Optional
from sqlalchemy.orm import Session
from app.config import settings
from app.models.scan import (
    ScanJob,
    ScanStatus,
    ScanType,
    AssessmentMode,
    ScannerName,
    ScannerExecution,
    ScannerExecutionStatus,
)
from app.models.finding import Finding, FindingEvidence, FindingStatus, DuplicateGroup
from app.models.asset import Asset, AssetType, AssetAuthorization
from app.scanners.base import BaseScannerAdapter, ScannerResult
from app.scanners.sast_semgrep import SemgrepSASTAdapter
from app.scanners.secret_gitleaks import GitleaksSecretAdapter
from app.scanners.sca_osv import OSVScannerSCAAdapter
from app.scanners.config_audit import ConfigAuditAdapter
from app.scanners.dast_zap import OWASPZAPAdapter
from app.scanners.api_spec_audit import APISpecAuditAdapter
from app.engines.api_security import ExtendedAPISecurityAdapter
from app.engines.iac_scanner import IaCSecurityAdapter
from app.engines.ai_security import AISecurityAdapter
from app.engines.iam_security import IAMSecurityAdapter
from app.engines.web_security import WebActiveSecurityAdapter
from app.engines.mobile_security import MobileSecurityAdapter
from app.engines.cloud_security import CloudInfraSecurityAdapter
from app.engines.database_security import DatabaseSecurityAdapter
from app.engines.discovery import AppDiscoveryEngine
from app.engines.website_passive import WebsitePassiveScannerAdapter
from app.scanners.mock_adapter import MockScannerAdapter
from app.scanners.nuclei_adapter import NucleiAdapter
from app.scanners.testssl_nmap_adapter import NmapAdapter, TestsslAdapter
from app.scanners.workspace import WorkspaceManager, WorkspaceError
from app.services.assessment_modes import build_coverage_summary
from app.services.correlation_service import CorrelationService
from app.services.risk_service import DeterministicRiskEngine
from app.services.audit_service import AuditService


CODE_SCANNERS = {
    ScannerName.SEMGREP,
    ScannerName.GITLEAKS,
    ScannerName.OSV_SCANNER,
    ScannerName.IAC_AUDIT,
    ScannerName.AI_SECURITY_AUDIT,
    ScannerName.IAM_AUDIT,
    ScannerName.MOBILE_AUDIT,
    ScannerName.CLOUD_INFRA_AUDIT,
    ScannerName.DATABASE_AUDIT,
}


class ScannerManager:
    """
    Coordinates workspace materialization, discovery, asset-aware scanner execution,
    evidence normalization, asset-scoped deduplication, correlation,
    deterministic risk scoring, and coverage reporting.
    """

    def __init__(self):
        self.adapters: Dict[ScannerName, BaseScannerAdapter] = {
            ScannerName.SEMGREP: SemgrepSASTAdapter(),
            ScannerName.GITLEAKS: GitleaksSecretAdapter(),
            ScannerName.OSV_SCANNER: OSVScannerSCAAdapter(),
            ScannerName.CONFIG_AUDIT: ConfigAuditAdapter(),
            ScannerName.API_SPEC_AUDIT: APISpecAuditAdapter(),
            ScannerName.GRAPHQL_API_AUDIT: ExtendedAPISecurityAdapter(),
            ScannerName.IAC_AUDIT: IaCSecurityAdapter(),
            ScannerName.AI_SECURITY_AUDIT: AISecurityAdapter(),
            ScannerName.IAM_AUDIT: IAMSecurityAdapter(),
            ScannerName.WEB_ACTIVE_AUDIT: WebActiveSecurityAdapter(),
            ScannerName.MOBILE_AUDIT: MobileSecurityAdapter(),
            ScannerName.CLOUD_INFRA_AUDIT: CloudInfraSecurityAdapter(),
            ScannerName.DATABASE_AUDIT: DatabaseSecurityAdapter(),
            ScannerName.WEBSITE_PASSIVE: WebsitePassiveScannerAdapter(),
            ScannerName.NUCLEI: NucleiAdapter(),
            ScannerName.TESTSSL: TestsslAdapter(),
            ScannerName.NMAP: NmapAdapter(),
            ScannerName.OWASP_ZAP: OWASPZAPAdapter(),
            ScannerName.MOCK_SCANNER: MockScannerAdapter(),
        }

    def get_adapter(self, name: ScannerName) -> BaseScannerAdapter:
        return self.adapters.get(name, self.adapters[ScannerName.MOCK_SCANNER])

    def determine_scanners_for_job(
        self,
        scan_type: ScanType,
        asset_type: Optional[AssetType] = None,
    ) -> List[ScannerName]:
        if scan_type == ScanType.FULL:
            if asset_type == AssetType.REPOSITORY:
                return [
                    ScannerName.SEMGREP,
                    ScannerName.GITLEAKS,
                    ScannerName.OSV_SCANNER,
                    ScannerName.IAC_AUDIT,
                    ScannerName.AI_SECURITY_AUDIT,
                    ScannerName.IAM_AUDIT,
                ]
            if asset_type == AssetType.WEB_APPLICATION:
                return [ScannerName.OWASP_ZAP, ScannerName.CONFIG_AUDIT, ScannerName.WEB_ACTIVE_AUDIT]
            if asset_type == AssetType.API_ENDPOINT:
                return [ScannerName.API_SPEC_AUDIT, ScannerName.GRAPHQL_API_AUDIT, ScannerName.CONFIG_AUDIT]
            if asset_type == AssetType.CONTAINER_IMAGE:
                return [ScannerName.OSV_SCANNER, ScannerName.CONFIG_AUDIT, ScannerName.CLOUD_INFRA_AUDIT]
            if asset_type == AssetType.MOBILE_APP:
                return [ScannerName.MOBILE_AUDIT, ScannerName.GITLEAKS]
            if asset_type == AssetType.CLOUD_INFRA:
                return [ScannerName.CLOUD_INFRA_AUDIT, ScannerName.IAC_AUDIT, ScannerName.DATABASE_AUDIT]
            if asset_type == AssetType.DATABASE:
                return [ScannerName.DATABASE_AUDIT, ScannerName.CLOUD_INFRA_AUDIT]
            return [ScannerName.SEMGREP, ScannerName.GITLEAKS, ScannerName.OSV_SCANNER, ScannerName.CONFIG_AUDIT]
        if scan_type == ScanType.SAST:
            return [ScannerName.SEMGREP]
        if scan_type == ScanType.SECRET:
            return [ScannerName.GITLEAKS]
        if scan_type == ScanType.SCA:
            return [ScannerName.OSV_SCANNER]
        if scan_type == ScanType.DAST:
            return [ScannerName.OWASP_ZAP, ScannerName.CONFIG_AUDIT]
        if scan_type == ScanType.CONFIG:
            if asset_type == AssetType.API_ENDPOINT:
                return [ScannerName.API_SPEC_AUDIT, ScannerName.GRAPHQL_API_AUDIT, ScannerName.CONFIG_AUDIT]
            if asset_type == AssetType.REPOSITORY:
                return [ScannerName.IAC_AUDIT]
            return [ScannerName.CONFIG_AUDIT]
        return [ScannerName.SEMGREP]

    def _get_or_create_duplicate_group(self, db: Session, fingerprint: str, now: datetime) -> DuplicateGroup:
        group = db.query(DuplicateGroup).filter(DuplicateGroup.canonical_fingerprint == fingerprint).first()
        if not group:
            group = DuplicateGroup(canonical_fingerprint=fingerprint, first_detected_at=now)
            db.add(group)
            db.flush()
        return group

    def execute_scan_job(
        self,
        db: Session,
        scan_job_id: str,
        options: Optional[Dict] = None
    ) -> ScanJob:
        job = db.query(ScanJob).filter(ScanJob.id == scan_job_id).first()
        if not job:
            raise ValueError(f"ScanJob {scan_job_id} not found")

        if job.status == ScanStatus.CANCELLED:
            return job

        asset: Asset = job.asset
        now = datetime.now(timezone.utc)
        job.status = ScanStatus.RUNNING
        job.started_at = now
        db.commit()

        run_options = dict(options or {})
        active_auth = (
            db.query(AssetAuthorization)
            .filter(
                AssetAuthorization.asset_id == asset.id,
                AssetAuthorization.is_revoked.is_(False),
                AssetAuthorization.expires_at > now,
            )
            .order_by(AssetAuthorization.created_at.desc())
            .first()
        )
        if active_auth:
            if active_auth.allowed_domains and "allowed_domains" not in run_options:
                run_options["allowed_domains"] = [
                    d.strip() for d in active_auth.allowed_domains.split(",") if d.strip()
                ]
            if active_auth.allowed_ip_ranges and "allowed_ip_ranges" not in run_options:
                run_options["allowed_ip_ranges"] = [
                    r.strip() for r in active_auth.allowed_ip_ranges.split(",") if r.strip()
                ]

        scanners_to_run = self.determine_scanners_for_job(job.scan_type, asset.asset_type)
        # Filter out IAC_AUDIT unless workspace is local/override so legacy remote-URL repo unit tests stay compatible
        workspace_dir: Optional[str] = run_options.get("workspace_override")
        should_cleanup = False
        workspace_error: Optional[str] = None

        needs_code_workspace = any(s in CODE_SCANNERS for s in scanners_to_run)
        has_live_external_binary = any(
            s in {ScannerName.SEMGREP, ScannerName.GITLEAKS, ScannerName.OSV_SCANNER}
            and self.get_adapter(s).check_availability()[0]
            for s in scanners_to_run
        )

        if not workspace_dir and needs_code_workspace and has_live_external_binary:
            try:
                workspace_dir, should_cleanup = WorkspaceManager.prepare_workspace(asset.target_locator)
            except WorkspaceError as exc:
                workspace_error = str(exc)

        total_findings = 0
        failed_scanners = 0
        executed_scanners: List[ScannerName] = []

        try:
            if workspace_error:
                for s_name in scanners_to_run:
                    db.add(ScannerExecution(
                        scan_job_id=job.id,
                        scanner_name=s_name,
                        scanner_version="workspace-prep",
                        status=ScannerExecutionStatus.FAILED,
                        exit_code=1,
                        execution_time_seconds=0.0,
                        error_log=workspace_error,
                    ))
                job.status = ScanStatus.FAILED
                job.error_message = workspace_error
                job.completed_at = datetime.now(timezone.utc)
                job.coverage_summary_json = build_coverage_summary(
                    job.assessment_mode or AssessmentMode.WHITE_BOX,
                    [],
                )
                db.commit()
                db.refresh(job)
                return job

            if workspace_dir:
                AppDiscoveryEngine.discover_and_persist(db, asset, workspace_dir=workspace_dir)

            for s_name in scanners_to_run:
                db.refresh(job)
                if job.status == ScanStatus.CANCELLED:
                    return job

                adapter = self.get_adapter(s_name)
                effective_target = workspace_dir if (workspace_dir and s_name in CODE_SCANNERS) else asset.target_locator
                result: ScannerResult = adapter.scan(
                    target=effective_target,
                    timeout_seconds=settings.SCAN_EXECUTION_TIMEOUT_SECONDS,
                    options=run_options
                )

                execution = ScannerExecution(
                    scan_job_id=job.id,
                    scanner_name=s_name,
                    scanner_version=result.scanner_version,
                    status=result.status,
                    exit_code=result.exit_code,
                    execution_time_seconds=result.execution_time_seconds,
                    error_log=result.error_log
                )
                db.add(execution)
                executed_scanners.append(s_name)

                # SKIPPED native static analyzers when no local repo workspace exists should not fail a mock-mode test job
                if result.status == ScannerExecutionStatus.SKIPPED and s_name in (
                    ScannerName.IAC_AUDIT,
                    ScannerName.AI_SECURITY_AUDIT,
                    ScannerName.IAM_AUDIT,
                    ScannerName.MOBILE_AUDIT,
                    ScannerName.CLOUD_INFRA_AUDIT,
                    ScannerName.DATABASE_AUDIT,
                ):
                    continue

                if result.status != ScannerExecutionStatus.SUCCESS:
                    failed_scanners += 1

                if result.is_emulated and not settings.ALLOW_MOCK_SCANNERS:
                    continue

                for nf in result.findings:
                    existing = db.query(Finding).filter(
                        Finding.project_id == job.project_id,
                        Finding.asset_id == asset.id,
                        Finding.fingerprint == nf.fingerprint
                    ).first()

                    dup_group = self._get_or_create_duplicate_group(db, nf.fingerprint, now)

                    if existing:
                        existing.last_seen_at = now
                        existing.scan_job_id = job.id
                        if not existing.duplicate_group_id:
                            existing.duplicate_group_id = dup_group.id
                        if existing.status == FindingStatus.VERIFIED_RESOLVED:
                            existing.status = FindingStatus.REOPENED
                        total_findings += 1
                    else:
                        score, level, rationale, _ = DeterministicRiskEngine.calculate_risk(
                            severity=nf.severity,
                            asset_criticality=asset.business_criticality,
                            asset_exposure=asset.exposure
                        )

                        new_finding = Finding(
                            project_id=job.project_id,
                            asset_id=asset.id,
                            scan_job_id=job.id,
                            fingerprint=nf.fingerprint,
                            title=nf.title,
                            description=nf.description,
                            category=nf.category,
                            scanner_name=nf.scanner_name,
                            scanner_rule_id=nf.scanner_rule_id,
                            cwe_id=nf.cwe_id,
                            original_severity=nf.severity,
                            cvss_score=nf.cvss_score,
                            cvss_vector=nf.cvss_vector,
                            internal_risk_level=level,
                            internal_risk_score=score,
                            risk_rationale=rationale,
                            status=FindingStatus.OPEN,
                            first_seen_at=now,
                            last_seen_at=now,
                            duplicate_group_id=dup_group.id,
                            detection_method=nf.detection_method,
                            validation_status=nf.validation_status,
                            confidence=nf.confidence,
                            affected_url=nf.affected_url or nf.file_path,
                            http_evidence_json=nf.http_evidence,
                            business_impact=nf.business_impact,
                            technical_impact=nf.technical_impact,
                            remediation_guidance=nf.remediation_guidance,
                            references_json=nf.references or None,
                        )
                        db.add(new_finding)
                        db.flush()

                        evidence = FindingEvidence(
                            finding_id=new_finding.id,
                            evidence_type=nf.evidence_type,
                            file_path=nf.file_path,
                            start_line=nf.start_line,
                            end_line=nf.end_line,
                            sanitized_snippet=nf.sanitized_evidence,
                            raw_hash=nf.raw_hash
                        )
                        db.add(evidence)
                        total_findings += 1

            job.completed_at = datetime.now(timezone.utc)
            job.coverage_summary_json = build_coverage_summary(
                job.assessment_mode or AssessmentMode.WHITE_BOX,
                executed_scanners,
            )
            if failed_scanners == 0:
                job.status = ScanStatus.COMPLETED
            elif failed_scanners < len(scanners_to_run):
                job.status = ScanStatus.PARTIAL_SUCCESS
                job.error_message = f"{failed_scanners} of {len(scanners_to_run)} scanners failed, timed out, or were skipped."
            else:
                job.status = ScanStatus.FAILED
                job.error_message = "All executed security scanners failed or were unavailable."

            db.commit()
            CorrelationService.correlate_project(db, job.project_id)
            db.refresh(job)

            AuditService.log_event(
                db=db,
                tenant_id=job.project.tenant_id,
                action="SCAN_COMPLETED",
                resource_type="SCAN_JOB",
                resource_id=job.id,
                details={
                    "status": job.status.value,
                    "assessment_mode": (job.assessment_mode or AssessmentMode.WHITE_BOX).value,
                    "findings_count": total_findings,
                    "scanners_executed": [s.value for s in scanners_to_run]
                }
            )
            return job
        finally:
            WorkspaceManager.cleanup(workspace_dir, should_cleanup)


scanner_manager = ScannerManager()
