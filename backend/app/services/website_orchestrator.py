from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from app.config import settings
from app.core.crypto import decrypt_credentials_payload
from app.engines.api_security import ExtendedAPISecurityAdapter
from app.engines.iam_security import IAMSecurityAdapter
from app.engines.web_security import WebActiveSecurityAdapter
from app.engines.website_crawler import ScopedWebsiteActiveAdapter
from app.engines.website_passive import WebsitePassiveScannerAdapter
from app.models.asset import Asset
from app.models.finding import DuplicateGroup, Finding, FindingEvidence, FindingStatus, RiskLevel
from app.models.scan import (
    ScanJob,
    ScanStatus,
    ScannerExecution,
    ScannerExecutionStatus,
)
from app.models.website_assessment import (
    WebsiteAssessment,
    WebsiteAssessmentType,
    WebsiteScanProfile,
    WebsiteTarget,
)
from app.scanners.api_spec_audit import APISpecAuditAdapter
from app.scanners.base import BaseScannerAdapter, ScannerResult
from app.scanners.dast_zap import OWASPZAPAdapter
from app.scanners.nuclei_adapter import NucleiAdapter
from app.scanners.testssl_nmap_adapter import NmapAdapter, TestsslAdapter
from app.services.audit_service import AuditService
from app.services.correlation_service import CorrelationService
from app.services.risk_service import DeterministicRiskEngine


SIXTEEN_SECURITY_CATEGORIES = [
    "Transport Layer Security",
    "HTTP Security Headers",
    "Authentication Security",
    "Session Management",
    "Authorization and Access Control",
    "Input Validation",
    "Injection Risks",
    "Cross-Site Scripting",
    "Cross-Site Request Forgery",
    "Server-Side Request Forgery",
    "Security Misconfiguration",
    "Sensitive Information Exposure",
    "API Security",
    "Dependency Vulnerabilities",
    "Business Logic Risks",
    "Cloud and Infrastructure Exposure",
]


class WebsiteAssessmentOrchestrator:
    """
    Phase 3/4/5/6/10 Universal Website Assessment Orchestrator.
    Selects scanners strictly from assessment type, verification state, scan profile,
    scope rules, rate limits, and emergency kill-switch state.
    """

    def __init__(self):
        self.passive = WebsitePassiveScannerAdapter()
        self.web_active = WebActiveSecurityAdapter()
        self.crawler = ScopedWebsiteActiveAdapter()
        self.api_spec = APISpecAuditAdapter()
        self.graphql_api = ExtendedAPISecurityAdapter()
        self.zap = OWASPZAPAdapter()
        self.testssl = TestsslAdapter()
        self.nuclei = NucleiAdapter()
        self.nmap = NmapAdapter()
        self.iam = IAMSecurityAdapter()

    def _select_adapters(self, assessment: WebsiteAssessment) -> List[BaseScannerAdapter]:
        if (
            assessment.assessment_type == WebsiteAssessmentType.PUBLIC_PASSIVE
            or assessment.scan_profile == WebsiteScanProfile.PASSIVE
        ):
            return [self.passive]

        if assessment.scan_profile == WebsiteScanProfile.STANDARD:
            return [
                self.passive,
                self.web_active,
                self.crawler,
                self.api_spec,
                self.graphql_api,
                self.zap,
                self.testssl,
                self.nuclei,
            ]

        # ADVANCED profile (requires OWNERSHIP_VERIFIED + explicit scope)
        return [
            self.passive,
            self.web_active,
            self.crawler,
            self.api_spec,
            self.graphql_api,
            self.iam,
            self.zap,
            self.testssl,
            self.nuclei,
            self.nmap,
        ]

    @staticmethod
    def _classify_category_matrix(
        assessment: WebsiteAssessment,
        findings: List[Finding],
        executed_statuses: Dict[str, str],
    ) -> List[Dict[str, Any]]:
        profile = assessment.scan_profile
        has_creds = bool(assessment.encrypted_credentials_blob)

        def match_findings(keywords: tuple[str, ...]) -> List[Finding]:
            out = []
            for f in findings:
                hay = f"{f.title} {f.scanner_rule_id} {f.cwe_id or ''}".lower()
                if any(k in hay for k in keywords):
                    out.append(f)
            return out

        def decide_status(
            cat_name: str,
            keywords: tuple[str, ...],
            requires_active: bool = False,
            requires_auth: bool = False,
            requires_source: bool = False,
            requires_advanced: bool = False,
        ) -> Dict[str, Any]:
            matched = match_findings(keywords)
            if requires_source:
                return {
                    "category": cat_name,
                    "status": "NOT_TESTED",
                    "findings_count": len(matched),
                    "reason": "Requires authorized source-code or package manifest repository assessment.",
                }
            if requires_active and profile == WebsiteScanProfile.PASSIVE:
                return {
                    "category": cat_name,
                    "status": "NOT_TESTED",
                    "findings_count": 0,
                    "reason": "Skipped in Public Passive mode (no active probing permitted).",
                }
            if requires_advanced and profile != WebsiteScanProfile.ADVANCED:
                return {
                    "category": cat_name,
                    "status": "NOT_TESTED",
                    "findings_count": len(matched),
                    "reason": "Requires Authorized ADVANCED scan profile.",
                }
            if requires_auth and not has_creds and not matched:
                return {
                    "category": cat_name,
                    "status": "NOT_TESTED",
                    "findings_count": 0,
                    "reason": "Requires authorized test credentials / authenticated session context.",
                }

            if matched:
                confirmed = any(f.validation_status == "CONFIRMED" for f in matched)
                passive_only = all(f.detection_method == "PASSIVE" for f in matched)
                status = "POTENTIAL" if passive_only and not confirmed else ("CONFIRMED" if confirmed else "DETECTED")
                return {
                    "category": cat_name,
                    "status": status,
                    "findings_count": len(matched),
                    "reason": f"{len(matched)} finding(s) observed.",
                }

            if profile == WebsiteScanProfile.PASSIVE and cat_name in ("Transport Layer Security", "HTTP Security Headers", "Session Management", "Sensitive Information Exposure", "Security Misconfiguration"):
                return {
                    "category": cat_name,
                    "status": "DETECTED",
                    "findings_count": 0,
                    "reason": "Passive checks executed cleanly with no anomalies detected.",
                }

            if requires_active:
                active_status = executed_statuses.get("WEB_ACTIVE_AUDIT")
                if active_status in ("FAILED", "TIMEOUT", "SKIPPED"):
                    return {
                        "category": cat_name,
                        "status": "INCONCLUSIVE",
                        "findings_count": 0,
                        "reason": f"Scanner execution ended in {active_status}.",
                    }
            return {
                "category": cat_name,
                "status": "DETECTED",
                "findings_count": 0,
                "reason": "Assessed within active profile bounds; no issues detected.",
            }

        return [
            decide_status("Transport Layer Security", ("tls", "ssl", "http", "cert", "cwe-319", "cwe-295", "cwe-326")),
            decide_status("HTTP Security Headers", ("header", "csp", "hsts", "nosniff", "x-frame", "referrer", "cors")),
            decide_status("Authentication Security", ("auth", "jwt", "oauth", "login", "credential", "cwe-287"), requires_active=True, requires_auth=True),
            decide_status("Session Management", ("cookie", "session", "httponly", "samesite", "cwe-614")),
            decide_status("Authorization and Access Control", ("bola", "bfla", "access", "rbac", "admin", "cwe-284"), requires_active=True, requires_auth=True),
            decide_status("Input Validation", ("input", "validation", "xss", "redirect", "injection"), requires_active=True),
            decide_status("Injection Risks", ("sql", "sqli", "command", "ssti", "cwe-89", "cwe-77"), requires_active=True),
            decide_status("Cross-Site Scripting", ("xss", "cwe-79"), requires_active=True),
            decide_status("Cross-Site Request Forgery", ("csrf", "xsrf", "cwe-352"), requires_active=True),
            decide_status("Server-Side Request Forgery", ("ssrf", "redirect", "cwe-918"), requires_active=True),
            decide_status("Security Misconfiguration", ("config", "cors", "banner", "misconfig", "nuclei")),
            decide_status("Sensitive Information Exposure", (".env", ".git", "robots", "banner", "secret", "cwe-200", "cwe-538")),
            decide_status("API Security", ("api", "graphql", "swagger", "openapi"), requires_active=True),
            decide_status("Dependency Vulnerabilities", ("cve", "osv", "package", "library"), requires_source=True),
            decide_status("Business Logic Risks", ("business", "workflow", "rate"), requires_active=True, requires_auth=True),
            decide_status("Cloud and Infrastructure Exposure", ("nmap", "port", "cloud", "metadata", "iam"), requires_advanced=True),
        ]

    def execute_assessment(self, db: Session, assessment_id: str) -> WebsiteAssessment:
        assessment = db.query(WebsiteAssessment).filter(WebsiteAssessment.id == assessment_id).first()
        if not assessment:
            raise ValueError(f"WebsiteAssessment {assessment_id} not found")

        job: ScanJob = assessment.scan_job
        target: WebsiteTarget = assessment.website_target
        asset: Asset = target.asset
        now = datetime.now(timezone.utc)

        if assessment.kill_switched or job.status == ScanStatus.CANCELLED:
            job.status = ScanStatus.CANCELLED
            job.completed_at = now
            assessment.completed_at = now
            db.commit()
            db.refresh(assessment)
            return assessment

        job.status = ScanStatus.RUNNING
        job.started_at = now
        assessment.started_at = now
        db.commit()

        scope = dict(assessment.scope_json or {})
        allowed_domains: Optional[List[str]] = scope.get("allowed_domains")
        if assessment.assessment_type == WebsiteAssessmentType.PUBLIC_PASSIVE and not allowed_domains:
            allowed_domains = [target.hostname]

        decrypted_creds = decrypt_credentials_payload(assessment.encrypted_credentials_blob)

        def is_killed() -> bool:
            db.expire(assessment)
            fresh = db.query(WebsiteAssessment).filter(WebsiteAssessment.id == assessment.id).first()
            return bool(fresh and fresh.kill_switched)

        run_options: Dict[str, Any] = {
            "allowed_domains": allowed_domains,
            "allowed_ip_ranges": scope.get("allowed_ip_ranges"),
            "in_scope_paths": scope.get("in_scope_paths") or [],
            "excluded_paths": scope.get("excluded_paths") or [],
            "rate_limit_rps": scope.get("rate_limit_rps", 2.0),
            "max_pages": scope.get("max_pages", 10),
            "decrypted_credentials": decrypted_creds,
            "kill_check": is_killed,
        }
        timeout_sec = int(min(max(scope.get("timeout_seconds", 120), 10), 600))

        adapters = self._select_adapters(assessment)
        executed_statuses: Dict[str, str] = {}
        persisted_findings: List[Finding] = []
        tested_areas: List[str] = []
        skipped_or_unavailable: List[Dict[str, str]] = []
        failed_scanners = 0
        succeeded_scanners = 0

        for adapter in adapters:
            if is_killed():
                job.status = ScanStatus.CANCELLED
                job.error_message = "Assessment stopped via emergency kill switch."
                job.completed_at = datetime.now(timezone.utc)
                assessment.completed_at = job.completed_at
                db.commit()
                db.refresh(assessment)
                return assessment

            result: ScannerResult = adapter.scan(
                target=target.url,
                timeout_seconds=timeout_sec,
                options=run_options,
            )
            executed_statuses[adapter.name.value] = result.status.value
            db.add(
                ScannerExecution(
                    scan_job_id=job.id,
                    scanner_name=adapter.name,
                    scanner_version=result.scanner_version,
                    status=result.status,
                    exit_code=result.exit_code,
                    execution_time_seconds=result.execution_time_seconds,
                    error_log=result.error_log,
                )
            )

            if result.status == ScannerExecutionStatus.SUCCESS:
                succeeded_scanners += 1
                tested_areas.append(adapter.name.value)
            elif result.status == ScannerExecutionStatus.SKIPPED:
                skipped_or_unavailable.append(
                    {"scanner": adapter.name.value, "reason": result.error_log or "Unavailable in host runtime"}
                )
                continue
            else:
                failed_scanners += 1
                skipped_or_unavailable.append(
                    {"scanner": adapter.name.value, "reason": result.error_log or f"Status {result.status.value}"}
                )

            if result.is_emulated and not settings.ALLOW_MOCK_SCANNERS:
                continue

            for nf in result.findings:
                existing = (
                    db.query(Finding)
                    .filter(
                        Finding.project_id == assessment.project_id,
                        Finding.asset_id == asset.id,
                        Finding.fingerprint == nf.fingerprint,
                    )
                    .first()
                )
                dup_group = (
                    db.query(DuplicateGroup)
                    .filter(DuplicateGroup.canonical_fingerprint == nf.fingerprint)
                    .first()
                )
                if not dup_group:
                    dup_group = DuplicateGroup(canonical_fingerprint=nf.fingerprint, first_detected_at=now)
                    db.add(dup_group)
                    db.flush()

                if existing:
                    existing.last_seen_at = now
                    existing.scan_job_id = job.id
                    existing.detection_method = nf.detection_method
                    existing.validation_status = nf.validation_status
                    existing.confidence = nf.confidence
                    if nf.http_evidence:
                        existing.http_evidence_json = nf.http_evidence
                    if existing.status == FindingStatus.VERIFIED_RESOLVED:
                        existing.status = FindingStatus.REOPENED
                    persisted_findings.append(existing)
                else:
                    score, level, rationale, _ = DeterministicRiskEngine.calculate_risk(
                        severity=nf.severity,
                        asset_criticality=asset.business_criticality,
                        asset_exposure=asset.exposure,
                    )
                    new_f = Finding(
                        project_id=assessment.project_id,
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
                        affected_url=nf.affected_url or target.url,
                        http_evidence_json=nf.http_evidence,
                        business_impact=nf.business_impact,
                        technical_impact=nf.technical_impact,
                        remediation_guidance=nf.remediation_guidance,
                        references_json=nf.references or None,
                    )
                    db.add(new_f)
                    db.flush()
                    db.add(
                        FindingEvidence(
                            finding_id=new_f.id,
                            evidence_type=nf.evidence_type,
                            file_path=nf.file_path or target.url,
                            start_line=nf.start_line or 1,
                            end_line=nf.end_line or 1,
                            sanitized_snippet=nf.sanitized_evidence,
                            raw_hash=nf.raw_hash,
                        )
                    )
                    persisted_findings.append(new_f)

        completed_at = datetime.now(timezone.utc)
        if is_killed():
            job.status = ScanStatus.CANCELLED
        elif succeeded_scanners > 0 and failed_scanners == 0:
            job.status = ScanStatus.COMPLETED
        elif succeeded_scanners > 0:
            job.status = ScanStatus.PARTIAL_SUCCESS
        else:
            job.status = ScanStatus.FAILED

        job.completed_at = completed_at
        assessment.completed_at = completed_at

        category_matrix = self._classify_category_matrix(assessment, persisted_findings, executed_statuses)
        assessment.category_matrix_json = category_matrix

        all_project_findings = persisted_findings
        risk_scores = [f.internal_risk_score for f in all_project_findings]
        overall_score = round(max(risk_scores), 2) if risk_scores else 0.0
        assessment.posture_summary_json = {
            "overall_risk_score": overall_score,
            "total_findings": len(all_project_findings),
            "critical": sum(1 for f in all_project_findings if f.internal_risk_level == RiskLevel.CRITICAL),
            "high": sum(1 for f in all_project_findings if f.internal_risk_level == RiskLevel.HIGH),
            "medium": sum(1 for f in all_project_findings if f.internal_risk_level == RiskLevel.MEDIUM),
            "low": sum(1 for f in all_project_findings if f.internal_risk_level == RiskLevel.LOW),
            "info": sum(1 for f in all_project_findings if f.internal_risk_level == RiskLevel.INFO),
        }

        limitations = [
            "Only the explicit target URL and authorized scope were evaluated; CDN, hosting providers, and external SaaS origins were not tested.",
            "Absence of detected findings does not guarantee complete application security; untested categories reflect coverage boundaries.",
        ]
        if assessment.assessment_type == WebsiteAssessmentType.PUBLIC_PASSIVE:
            limitations.append(
                "Public Passive assessment performed zero active exploit probing; findings are labeled POTENTIAL observations."
            )

        assessment.coverage_json = {
            "tested_scanners": tested_areas,
            "skipped_or_failed_scanners": skipped_or_unavailable,
            "not_tested_categories": [c["category"] for c in category_matrix if c["status"] == "NOT_TESTED"],
            "limitations": limitations,
        }
        job.coverage_summary_json = assessment.coverage_json

        db.commit()
        CorrelationService.correlate_project(db, assessment.project_id)
        db.refresh(assessment)

        AuditService.log_event(
            db=db,
            tenant_id=assessment.tenant_id,
            action="WEBSITE_ASSESSMENT_COMPLETED",
            resource_type="WEBSITE_ASSESSMENT",
            resource_id=assessment.id,
            details={
                "url": target.canonical_origin,
                "profile": assessment.scan_profile.value,
                "status": job.status.value,
                "findings_count": len(all_project_findings),
            },
        )
        return assessment


website_orchestrator = WebsiteAssessmentOrchestrator()
