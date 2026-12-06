import os
import re
import shutil
import tempfile
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app.config import settings
from app.core.archive_validator import ArchiveSecurityError, ArchiveSecurityValidator
from app.core.redactor import SecretRedactor
from app.core.ssrf import SSRFValidationError, TargetSecurityValidator
from app.engines.ai_security import AISecurityAdapter
from app.engines.api_security import ExtendedAPISecurityAdapter
from app.engines.architecture_analyzer import UniversalArchitectureAnalyzer
from app.engines.cloud_security import CloudInfraSecurityAdapter
from app.engines.database_security import DatabaseSecurityAdapter
from app.engines.discovery import AppDiscoveryEngine
from app.engines.iam_security import IAMSecurityAdapter
from app.engines.iac_scanner import IaCSecurityAdapter
from app.engines.mobile_security import MobileSecurityAdapter
from app.engines.website_passive import WebsitePassiveScannerAdapter
from app.models.asset import Asset, AssetExposure, AssetType, BusinessCriticality, EnvironmentType
from app.models.finding import DuplicateGroup, Finding, FindingEvidence, FindingStatus
from app.models.governance import NotificationEvent
from app.models.project import Project
from app.models.scan import AssessmentMode, ScanJob, ScanStatus, ScanType, ScannerExecution, ScannerExecutionStatus
from app.models.universal_inspection import UniversalInspection
from app.models.user import User
from app.scanners.api_spec_audit import APISpecAuditAdapter
from app.scanners.base import BaseScannerAdapter, NormalizedFindingData
from app.scanners.secret_gitleaks import GitleaksSecretAdapter
from app.scanners.sast_semgrep import SemgrepSASTAdapter
from app.scanners.sca_osv import OSVScannerSCAAdapter
from app.scanners.workspace import WorkspaceError, WorkspaceManager
from app.services.audit_service import AuditService
from app.services.correlation_service import CorrelationService
from app.services.inspection_insights import InspectionInsightsService
from app.services.osv_live_service import OsvLiveApiService
from app.services.risk_service import DeterministicRiskEngine
from app.services.universal_scoring import UniversalScoringService


GIT_HOST_RE = re.compile(r"^(github\.com|gitlab\.com|bitbucket\.org)$")
SUPPORTED_TEXT_EXTS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".vue", ".html", ".css",
    ".java", ".go", ".php", ".rb", ".rs", ".cs", ".sql",
    ".json", ".yaml", ".yml", ".toml", ".tf", ".hcl", ".env", ".conf", ".ini", ".xml", ".plist",
}


class InspectAnythingOrchestrator:
    """
    Central automatic application understanding & security inspection engine.
    Steps 1-9:
      Identify -> Discover -> Build App Model -> Select Scanners ->
      Execute -> Correlate -> Compute 10 Scores -> Generate 7-Part Action Plan -> Verify
    """

    @staticmethod
    def classify_input(
        input_value: Optional[str] = None,
        filename: Optional[str] = None,
    ) -> Dict[str, Any]:
        if filename:
            lname = os.path.basename(filename).lower()
            ext = os.path.splitext(lname)[1]
            if ext == ".apk":
                return {
                    "supported": True,
                    "input_kind": "FILE_UPLOAD",
                    "detected_type": "ANDROID_APK",
                    "inspection_mode": "ARTIFACT_STATIC",
                    "asset_type": AssetType.MOBILE_APP,
                    "summary": f"Android application package ({filename}) — static manifest, permission, secret & storage audit.",
                    "planned_stages": ["identify", "discovery", "mobile", "secrets", "correlation", "scoring", "report"],
                    "selected_engines": ["MOBILE_AUDIT", "GITLEAKS", "ARCH_ANALYZER"],
                }
            if ext == ".ipa":
                return {
                    "supported": True,
                    "input_kind": "FILE_UPLOAD",
                    "detected_type": "IOS_ARCHIVE",
                    "inspection_mode": "ARTIFACT_STATIC",
                    "asset_type": AssetType.MOBILE_APP,
                    "summary": f"iOS application archive ({filename}) — Info.plist ATS, binary/plist config & secret audit.",
                    "planned_stages": ["identify", "discovery", "mobile", "secrets", "correlation", "scoring", "report"],
                    "selected_engines": ["MOBILE_AUDIT", "GITLEAKS"],
                }
            if ext == ".zip":
                return {
                    "supported": True,
                    "input_kind": "FILE_UPLOAD",
                    "detected_type": "SOURCE_ARCHIVE",
                    "inspection_mode": "SOURCE_WHITEBOX",
                    "asset_type": AssetType.REPOSITORY,
                    "summary": f"ZIP project archive ({filename}) — full stack discovery, frontend/backend/workflow SAST, secrets, dependencies & IaC audit.",
                    "planned_stages": ["identify", "discovery", "frontend", "backend", "api", "dependencies", "infrastructure", "correlation", "scoring", "report"],
                    "selected_engines": ["DISCOVERY_ENGINE", "ARCH_ANALYZER", "SEMGREP", "GITLEAKS", "OSV_SCANNER", "IAC_AUDIT", "AI_SECURITY_AUDIT", "IAM_AUDIT"],
                }
            if ("openapi" in lname or "swagger" in lname) and ext in (".json", ".yaml", ".yml"):
                return {
                    "supported": True,
                    "input_kind": "FILE_UPLOAD",
                    "detected_type": "OPENAPI_SPEC",
                    "inspection_mode": "ARTIFACT_STATIC",
                    "asset_type": AssetType.API_ENDPOINT,
                    "summary": f"OpenAPI / Swagger specification ({filename}) — OWASP API Top 10 auth, BOLA, schema & CORS audit.",
                    "planned_stages": ["identify", "discovery", "api", "correlation", "scoring", "report"],
                    "selected_engines": ["API_SPEC_AUDIT", "GRAPHQL_API_AUDIT"],
                }
            if lname == "dockerfile" or lname.startswith(("dockerfile.", "docker-compose")) or ext in (".tf", ".hcl"):
                return {
                    "supported": True,
                    "input_kind": "FILE_UPLOAD",
                    "detected_type": "IAC_CONFIG",
                    "inspection_mode": "ARTIFACT_STATIC",
                    "asset_type": AssetType.CLOUD_INFRA,
                    "summary": f"Infrastructure / container artifact ({filename}) — container privileges, IAM & deployment exposure audit.",
                    "planned_stages": ["identify", "discovery", "infrastructure", "correlation", "scoring", "report"],
                    "selected_engines": ["IAC_AUDIT", "CLOUD_INFRA_AUDIT", "DATABASE_AUDIT", "GITLEAKS"],
                }
            if lname in ("package.json", "requirements.txt", "pyproject.toml", "go.mod", "cargo.toml") or "sbom" in lname:
                return {
                    "supported": True,
                    "input_kind": "FILE_UPLOAD",
                    "detected_type": "DEPENDENCY_MANIFEST",
                    "inspection_mode": "ARTIFACT_STATIC",
                    "asset_type": AssetType.REPOSITORY,
                    "summary": f"Dependency / SBOM manifest ({filename}) — CVE & supply-chain vulnerability analysis.",
                    "planned_stages": ["identify", "discovery", "dependencies", "correlation", "scoring", "report"],
                    "selected_engines": ["DISCOVERY_ENGINE", "OSV_SCANNER", "GITLEAKS"],
                }
            if ext in SUPPORTED_TEXT_EXTS or lname.startswith(".env"):
                return {
                    "supported": True,
                    "input_kind": "FILE_UPLOAD",
                    "detected_type": "SOURCE_FILE",
                    "inspection_mode": "SOURCE_WHITEBOX",
                    "asset_type": AssetType.REPOSITORY,
                    "summary": f"Source / configuration file ({filename}) — frontend, backend, AI/LLM, IAM, secret & config inspection.",
                    "planned_stages": ["identify", "discovery", "frontend", "backend", "api", "infrastructure", "correlation", "scoring", "report"],
                    "selected_engines": ["ARCH_ANALYZER", "SEMGREP", "GITLEAKS", "AI_SECURITY_AUDIT", "IAM_AUDIT", "DATABASE_AUDIT", "CLOUD_INFRA_AUDIT", "IAC_AUDIT"],
                }
            return {
                "supported": False,
                "input_kind": "FILE_UPLOAD",
                "detected_type": "UNSUPPORTED",
                "inspection_mode": "NONE",
                "asset_type": AssetType.REPOSITORY,
                "summary": f"File type '{ext or lname}' is not statically inspectable.",
                "planned_stages": [],
                "selected_engines": [],
                "unsupported_reason": f"Binary/media format '{ext or lname}' cannot be meaningfully analyzed statically without source or package metadata.",
                "recommended_alternative": "Upload a .zip source archive, OpenAPI JSON/YAML spec, Android .apk, Dockerfile/Terraform config, dependency manifest, or paste a GitHub repository / website URL.",
            }

        raw = (input_value or "").strip()
        if not raw:
            return {
                "supported": False,
                "input_kind": "UNKNOWN",
                "detected_type": "UNSUPPORTED",
                "inspection_mode": "NONE",
                "asset_type": AssetType.WEB_APPLICATION,
                "summary": "No URL, repository link, or file submitted.",
                "planned_stages": [],
                "selected_engines": [],
                "unsupported_reason": "Input cannot be empty.",
                "recommended_alternative": "Enter a website URL, a public GitHub URL, or upload an application file.",
            }

        candidate = raw if "://" in raw else f"https://{raw}"
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower().rstrip(".")
        path = (parsed.path or "").strip("/")

        # Detect GitHub / GitLab / Bitbucket repository links automatically!
        if GIT_HOST_RE.match(host) and len(path.split("/")) >= 2:
            return {
                "supported": True,
                "input_kind": "GITHUB_REPO",
                "detected_type": "GITHUB_REPOSITORY",
                "inspection_mode": "SOURCE_WHITEBOX",
                "asset_type": AssetType.REPOSITORY,
                "normalized_input": candidate,
                "summary": f"Git repository ({host}/{path}) — full source download, architecture modeling, frontend/backend/workflow SAST, secrets, dependencies, AI & IaC analysis.",
                "planned_stages": ["identify", "discovery", "frontend", "backend", "api", "dependencies", "infrastructure", "correlation", "scoring", "report"],
                "selected_engines": ["DISCOVERY_ENGINE", "ARCH_ANALYZER", "SEMGREP", "GITLEAKS", "OSV_SCANNER", "IAC_AUDIT", "AI_SECURITY_AUDIT", "IAM_AUDIT", "CLOUD_INFRA_AUDIT", "DATABASE_AUDIT"],
            }

        if any(tok in (parsed.path or "").lower() for tok in ("/openapi", "/swagger", "/graphql")):
            return {
                "supported": True,
                "input_kind": "URL",
                "detected_type": "API_ENDPOINT",
                "inspection_mode": "PUBLIC_PASSIVE",
                "asset_type": AssetType.API_ENDPOINT,
                "normalized_input": candidate,
                "summary": f"Public API endpoint ({candidate}) — passive TLS, HTTP headers, CORS & API exposure observation.",
                "planned_stages": ["identify", "discovery", "api", "infrastructure", "correlation", "scoring", "report"],
                "selected_engines": ["WEBSITE_PASSIVE", "GRAPHQL_API_AUDIT"],
            }

        return {
            "supported": True,
            "input_kind": "URL",
            "detected_type": "WEBSITE",
            "inspection_mode": "PUBLIC_PASSIVE",
            "asset_type": AssetType.WEB_APPLICATION,
            "normalized_input": candidate,
            "summary": f"Public website ({candidate}) — passive TLS, DNS, HTTPS enforcement, HTTP headers, cookies, metadata & tech fingerprinting.",
            "planned_stages": ["identify", "discovery", "frontend", "api", "infrastructure", "correlation", "scoring", "report"],
            "selected_engines": ["WEBSITE_PASSIVE"],
        }

    @staticmethod
    def _record_finding(
        db: Session,
        project_id: str,
        asset: Asset,
        scan_job_id: str,
        nf: NormalizedFindingData,
        now: datetime,
    ) -> Finding:
        existing = (
            db.query(Finding)
            .filter(
                Finding.project_id == project_id,
                Finding.asset_id == asset.id,
                Finding.fingerprint == nf.fingerprint,
            )
            .first()
        )
        dup_group = db.query(DuplicateGroup).filter(DuplicateGroup.canonical_fingerprint == nf.fingerprint).first()
        if not dup_group:
            dup_group = DuplicateGroup(canonical_fingerprint=nf.fingerprint, first_detected_at=now)
            db.add(dup_group)
            db.flush()

        if existing:
            existing.last_seen_at = now
            existing.scan_job_id = scan_job_id
            existing.detection_method = nf.detection_method
            existing.validation_status = nf.validation_status
            existing.confidence = nf.confidence
            if nf.remediation_guidance and not existing.remediation_guidance:
                existing.remediation_guidance = nf.remediation_guidance
            if existing.status == FindingStatus.VERIFIED_RESOLVED:
                existing.status = FindingStatus.REOPENED
            return existing

        score, level, rationale, _ = DeterministicRiskEngine.calculate_risk(
            severity=nf.severity,
            asset_criticality=asset.business_criticality,
            asset_exposure=asset.exposure,
        )
        new_f = Finding(
            project_id=project_id,
            asset_id=asset.id,
            scan_job_id=scan_job_id,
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
        db.add(new_f)
        db.flush()
        db.add(
            FindingEvidence(
                finding_id=new_f.id,
                evidence_type=nf.evidence_type,
                file_path=nf.file_path,
                start_line=nf.start_line or 1,
                end_line=nf.end_line or 1,
                sanitized_snippet=SecretRedactor.redact(nf.sanitized_evidence),
                raw_hash=nf.raw_hash,
            )
        )
        return new_f

    @classmethod
    def run_inspection(
        cls,
        db: Session,
        project: Project,
        actor: User,
        input_value: Optional[str] = None,
        uploaded_filename: Optional[str] = None,
        uploaded_bytes: Optional[bytes] = None,
    ) -> UniversalInspection:
        info = cls.classify_input(input_value=input_value, filename=uploaded_filename)
        if not info.get("supported"):
            raise ValueError(
                info.get("unsupported_reason", "Unsupported input")
                + " Recommendation: "
                + info.get("recommended_alternative", "")
            )

        now = datetime.now(timezone.utc)
        start_ts = time.perf_counter()
        submitted_str = uploaded_filename or info.get("normalized_input") or (input_value or "").strip()

        # SSRF gate on all URL / GitHub inputs BEFORE creating assets or jobs
        if info["input_kind"] in ("URL", "GITHUB_REPO"):
            try:
                norm_url, _, host = TargetSecurityValidator.normalize_website_url(submitted_str)
                TargetSecurityValidator.resolve_and_validate(norm_url)
                submitted_str = norm_url
            except SSRFValidationError as exc:
                raise ValueError(f"Security target validation rejected URL: {exc}") from exc
        else:
            host = uploaded_filename or "uploaded-artifact"

        # Find or create Asset seamlessly (zero manual setup friction for the user!)
        asset = (
            db.query(Asset)
            .filter(Asset.project_id == project.id, Asset.target_locator == submitted_str)
            .first()
        )
        if not asset:
            asset = Asset(
                project_id=project.id,
                name=f"Inspect: {host[:80]}",
                asset_type=info["asset_type"],
                target_locator=submitted_str,
                environment=EnvironmentType.PRODUCTION,
                business_criticality=BusinessCriticality.HIGH,
                exposure=AssetExposure.INTERNET_FACING if info["input_kind"] == "URL" else AssetExposure.INTERNAL,
            )
            db.add(asset)
            db.flush()

        job = ScanJob(
            project_id=project.id,
            asset_id=asset.id,
            triggered_by_id=actor.id,
            scan_type=ScanType.CONFIG if info["input_kind"] == "URL" else ScanType.FULL,
            assessment_mode=AssessmentMode.BLACK_BOX if info["input_kind"] == "URL" else AssessmentMode.WHITE_BOX,
            status=ScanStatus.RUNNING,
            started_at=now,
        )
        db.add(job)
        db.flush()

        inspection = UniversalInspection(
            tenant_id=project.tenant_id,
            project_id=project.id,
            asset_id=asset.id,
            scan_job_id=job.id,
            triggered_by_id=actor.id,
            input_kind=info["input_kind"],
            submitted_input=submitted_str,
            detected_type=info["detected_type"],
            inspection_mode=info["inspection_mode"],
            status="RUNNING",
            planned_stages_json=info["planned_stages"],
            started_at=now,
        )
        db.add(inspection)
        db.commit()
        db.refresh(inspection)

        stage_log: List[Dict[str, Any]] = [
            {"stage": "identify", "status": "COMPLETED", "detail": info["summary"]}
        ]
        workspace_dir: Optional[str] = None
        cleanup_ws = False
        app_model: Dict[str, Any] = {}
        persisted_findings: List[Finding] = []
        inspected_domains: Set[str] = set()
        tested_scanners: List[str] = []
        skipped_scanners: List[Dict[str, str]] = []
        osv_live_status = "NOT_APPLICABLE"

        try:
            # --- WORKSPACE ACQUISITION ---
            if info["input_kind"] == "FILE_UPLOAD" and uploaded_bytes is not None:
                if len(uploaded_bytes) > settings.MAX_ARCHIVE_SIZE_BYTES:
                    raise ValueError(f"Uploaded file exceeds limit ({settings.MAX_ARCHIVE_SIZE_BYTES} bytes).")
                tmp_root = tempfile.mkdtemp(prefix="sentinel_upload_uni_")
                cleanup_ws = True
                safe_name = os.path.basename(uploaded_filename or "artifact.bin")
                if info["detected_type"] in ("SOURCE_ARCHIVE", "ANDROID_APK", "IOS_ARCHIVE"):
                    arc_path = os.path.join(tmp_root, safe_name)
                    with open(arc_path, "wb") as f:
                        f.write(uploaded_bytes)
                    workspace_dir = os.path.join(tmp_root, "extracted")
                    ArchiveSecurityValidator.validate_and_extract_zip(arc_path, workspace_dir)
                else:
                    workspace_dir = tmp_root
                    single_path = os.path.join(tmp_root, safe_name)
                    with open(single_path, "wb") as f:
                        f.write(uploaded_bytes)
            elif info["input_kind"] == "GITHUB_REPO":
                workspace_dir, cleanup_ws = WorkspaceManager.prepare_workspace(submitted_str)

            # --- STAGE: DISCOVERY + ARCHITECTURE + EXECUTION ---
            if info["input_kind"] == "URL":
                adapter = WebsitePassiveScannerAdapter()
                res = adapter.scan(submitted_str, timeout_seconds=30, options={"allowed_domains": [host]})
                tested_scanners.append(res.scanner_name.value)
                db.add(
                    ScannerExecution(
                        scan_job_id=job.id,
                        scanner_name=res.scanner_name,
                        scanner_version=res.scanner_version,
                        status=res.status,
                        exit_code=res.exit_code,
                        execution_time_seconds=res.execution_time_seconds,
                        error_log=res.error_log,
                    )
                )
                for nf in res.findings:
                    persisted_findings.append(cls._record_finding(db, project.id, asset, job.id, nf, now))

                components = AppDiscoveryEngine.discover_and_persist(db, asset)
                app_model = {
                    "languages": [],
                    "frontend": {"frameworks": [c.name for c in components], "observable": True},
                    "backend": {"frameworks": [], "observable": False},
                    "apis": [],
                    "databases": [],
                    "authentication": ["HTTP Cookies / TLS Headers (externally observed)"],
                    "external_services": [],
                    "infrastructure": [f"Public Host: {host}"],
                    "workflows": [],
                    "unknowns": [
                        "Private backend source code, internal database schemas, and server-side workflows cannot be inspected from a public URL alone.",
                        "Authenticated BOLA/BFLA and active injection probing require verified ownership.",
                    ],
                }
                inspected_domains.update({"frontend", "infrastructure", "authentication", "data", "api"})
                stage_log.extend([
                    {"stage": "discovery", "status": "COMPLETED", "detail": f"External discovery mapped {len(components)} public technology indicator(s)."},
                    {"stage": "frontend", "status": "COMPLETED", "detail": "Passive headers, CSP, cookies, and script metadata observed."},
                    {"stage": "infrastructure", "status": "COMPLETED", "detail": "DNS, HTTPS enforcement, and TLS posture evaluated."},
                ])
            else:
                assert workspace_dir is not None
                components = AppDiscoveryEngine.discover_and_persist(db, asset, workspace_dir=workspace_dir)
                app_model, arch_findings = UniversalArchitectureAnalyzer.analyze_workspace(workspace_dir)
                tested_scanners.append("ARCH_ANALYZER")
                for nf in arch_findings:
                    persisted_findings.append(cls._record_finding(db, project.id, asset, job.id, nf, now))

                # Upgrade detected_type automatically if ZIP contains AndroidManifest or Info.plist
                has_android = os.path.exists(os.path.join(workspace_dir, "AndroidManifest.xml"))
                adapters: List[BaseScannerAdapter] = [
                    SemgrepSASTAdapter(),
                    GitleaksSecretAdapter(),
                    OSVScannerSCAAdapter(),
                    IaCSecurityAdapter(),
                    AISecurityAdapter(),
                    IAMSecurityAdapter(),
                    CloudInfraSecurityAdapter(),
                    DatabaseSecurityAdapter(),
                ]
                if info["detected_type"] in ("ANDROID_APK", "IOS_ARCHIVE") or has_android:
                    adapters.append(MobileSecurityAdapter())
                if info["detected_type"] == "OPENAPI_SPEC":
                    adapters = [APISpecAuditAdapter(), ExtendedAPISecurityAdapter()]

                for adapter in adapters:
                    res = adapter.scan(workspace_dir, timeout_seconds=120)
                    db.add(
                        ScannerExecution(
                            scan_job_id=job.id,
                            scanner_name=adapter.name,
                            scanner_version=res.scanner_version,
                            status=res.status,
                            exit_code=res.exit_code,
                            execution_time_seconds=res.execution_time_seconds,
                            error_log=res.error_log,
                        )
                    )
                    if res.status == ScannerExecutionStatus.SUCCESS:
                        tested_scanners.append(adapter.name.value)
                        if not res.is_emulated or settings.ALLOW_MOCK_SCANNERS:
                            for nf in res.findings:
                                persisted_findings.append(cls._record_finding(db, project.id, asset, job.id, nf, now))
                    else:
                        skipped_scanners.append({"scanner": adapter.name.value, "status": res.status.value, "reason": res.error_log or "Unavailable"})

                # Live free OSV.dev CVE batch check for discovered pinned packages
                osv_res = OsvLiveApiService.check_components(components)
                osv_live_status = osv_res["status"]
                if osv_res["status"] == "SUCCESS":
                    tested_scanners.append("OSV_LIVE_API")
                    for nf in osv_res["findings"]:
                        persisted_findings.append(cls._record_finding(db, project.id, asset, job.id, nf, now))

                # Mark inspected domains accurately based on what was actually inspected
                if app_model.get("frontend", {}).get("observable"):
                    inspected_domains.add("frontend")
                if app_model.get("backend", {}).get("observable") or info["detected_type"] in ("SOURCE_ARCHIVE", "GITHUB_REPOSITORY", "SOURCE_FILE"):
                    inspected_domains.update({"backend", "authentication", "data", "workflow"})
                if app_model.get("apis") or info["detected_type"] == "OPENAPI_SPEC":
                    inspected_domains.add("api")
                if any(c.component_type in ("PACKAGE", "AI_SDK") for c in components) or info["detected_type"] in ("DEPENDENCY_MANIFEST", "SOURCE_ARCHIVE", "GITHUB_REPOSITORY"):
                    inspected_domains.add("dependency")
                if app_model.get("infrastructure") or info["detected_type"] in ("IAC_CONFIG", "SOURCE_ARCHIVE", "GITHUB_REPOSITORY"):
                    inspected_domains.add("infrastructure")

                stage_log.extend([
                    {"stage": "discovery", "status": "COMPLETED", "detail": f"Indexed {len(components)} components and built application model."},
                    {"stage": "frontend", "status": "COMPLETED" if "frontend" in inspected_domains else "NOT_APPLICABLE", "detail": f"Frameworks: {', '.join(app_model.get('frontend', {}).get('frameworks', [])) or 'None detected'}"},
                    {"stage": "backend", "status": "COMPLETED" if "backend" in inspected_domains else "NOT_APPLICABLE", "detail": f"Frameworks: {', '.join(app_model.get('backend', {}).get('frameworks', [])) or 'Generic source'}"},
                    {"stage": "dependencies", "status": "COMPLETED" if "dependency" in inspected_domains else "NOT_APPLICABLE", "detail": "Dependency manifests & supply-chain checks run."},
                    {"stage": "infrastructure", "status": "COMPLETED", "detail": f"IaC/Config/DB/Cloud checks completed across {len(app_model.get('infrastructure', []))} infra file(s)."},
                ])

            db.flush()
            CorrelationService.correlate_project(db, project.id)
            stage_log.append({"stage": "correlation", "status": "COMPLETED", "detail": "Deduplicated and mapped attack-chain relationships."})

            all_asset_findings = (
                db.query(Finding)
                .filter(Finding.project_id == project.id, Finding.asset_id == asset.id)
                .all()
            )
            scores = UniversalScoringService.compute_scores(all_asset_findings, inspected_domains)
            elapsed_seconds = round(time.perf_counter() - start_ts, 2)
            accuracy_metrics = InspectionInsightsService.compute_accuracy_rating(
                input_kind=info["input_kind"],
                tested_scanners=tested_scanners,
                skipped_scanners=skipped_scanners,
                osv_live_status=osv_live_status,
                app_model=app_model,
            )
            hacking_risk = InspectionInsightsService.compute_hacking_risk(
                input_kind=info["input_kind"],
                findings=all_asset_findings,
                app_model=app_model,
            )
            test_cases = InspectionInsightsService.generate_test_cases(
                submitted_input=submitted_str,
                input_kind=info["input_kind"],
                findings=all_asset_findings,
                app_model=app_model,
            )
            scores["time_lapse_seconds"] = elapsed_seconds
            scores["accuracy_metrics"] = accuracy_metrics
            scores["hacking_risk"] = hacking_risk

            action_plan = UniversalScoringService.build_action_plan(all_asset_findings)
            action_plan["generated_test_cases"] = test_cases
            action_plan["production_architecture_hardening"] = hacking_risk["production_architecture_hardening"]
            stage_log.extend([
                {"stage": "scoring", "status": "COMPLETED", "detail": f"Overall Score {scores['overall_score']}/100 ({scores['posture_rating']}) in {elapsed_seconds}s"},
                {"stage": "report", "status": "COMPLETED", "detail": f"Generated 7-part action plan & {len(test_cases)} tailored test case(s)."},
            ])

            completed_at = datetime.now(timezone.utc)
            job.status = ScanStatus.COMPLETED
            job.completed_at = completed_at
            inspection.status = "COMPLETED"
            inspection.completed_at = completed_at
            inspection.application_model_json = app_model
            inspection.stage_progress_json = stage_log
            inspection.scores_json = scores
            inspection.action_plan_json = action_plan
            inspection.coverage_json = {
                "tested_scanners": tested_scanners,
                "skipped_or_failed_scanners": skipped_scanners,
                "inspected_domains": sorted(inspected_domains),
                "uninspected_domains": scores["uninspected_domains"],
                "unknowns": app_model.get("unknowns", []),
                "limitations": [
                    "Only explicitly accessible code/artifacts or passive public HTTP metadata were inspected.",
                    "Uninspected domains are marked Not Inspected and excluded from claiming full coverage.",
                ],
            }
            db.commit()
            db.refresh(inspection)

            if hacking_risk.get("alerts_count", 0) > 0:
                alert_title = f"[{hacking_risk['hack_risk_level']} {hacking_risk['hack_risk_pct']}%] {SecretRedactor.redact(submitted_str)[:140]}"
                existing_alert = (
                    db.query(NotificationEvent)
                    .filter(
                        NotificationEvent.tenant_id == project.tenant_id,
                        NotificationEvent.project_id == project.id,
                        NotificationEvent.title == alert_title,
                        NotificationEvent.is_read.is_(False),
                    )
                    .first()
                )
                if not existing_alert:
                    db.add(
                        NotificationEvent(
                            tenant_id=project.tenant_id,
                            project_id=project.id,
                            severity=hacking_risk["hack_risk_level"],
                            channel="IN_APP",
                            title=alert_title,
                            message=hacking_risk["summary"],
                            is_read=False,
                        )
                    )
                    db.commit()

            AuditService.log_event(
                db=db,
                tenant_id=project.tenant_id,
                actor=actor,
                action="UNIVERSAL_INSPECTION_COMPLETED",
                resource_type="UNIVERSAL_INSPECTION",
                resource_id=inspection.id,
                details={
                    "detected_type": inspection.detected_type,
                    "overall_score": scores["overall_score"],
                    "findings_count": len(all_asset_findings),
                },
            )
            return inspection
        except (WorkspaceError, ArchiveSecurityError, Exception) as exc:
            db.rollback()
            fresh = db.query(UniversalInspection).filter(UniversalInspection.id == inspection.id).first()
            fresh_job = db.query(ScanJob).filter(ScanJob.id == job.id).first()
            if fresh_job:
                fresh_job.status = ScanStatus.FAILED
                fresh_job.error_message = str(exc)
                fresh_job.completed_at = datetime.now(timezone.utc)
            if fresh:
                fresh.status = "FAILED"
                fresh.error_message = str(exc)
                fresh.completed_at = datetime.now(timezone.utc)
                fresh.stage_progress_json = stage_log + [{"stage": "execution", "status": "FAILED", "detail": str(exc)}]
                db.commit()
                db.refresh(fresh)
                return fresh
            raise
        finally:
            if info["input_kind"] == "FILE_UPLOAD" and cleanup_ws and workspace_dir:
                root_dir = os.path.dirname(workspace_dir) if os.path.basename(workspace_dir) == "extracted" else workspace_dir
                shutil.rmtree(root_dir, ignore_errors=True)
            else:
                WorkspaceManager.cleanup(workspace_dir, cleanup_ws)
