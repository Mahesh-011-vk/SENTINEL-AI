import json
from datetime import datetime, timezone
import httpx

from app.core.ssrf import TargetSecurityValidator
from app.engines.api_security import ExtendedAPISecurityAdapter
from app.engines.discovery import AppDiscoveryEngine
from app.engines.iac_scanner import IaCSecurityAdapter
from app.models.asset import Asset, AssetType, EnvironmentType, BusinessCriticality, AssetExposure
from app.models.finding import Finding, FindingCategory, FindingSeverity, RiskLevel, FindingStatus
from app.models.intelligence import VulnerabilityIntel
from app.models.project import Project
from app.models.scan import ScanJob, ScanType, ScanStatus, ScannerExecutionStatus
from app.services.correlation_service import CorrelationService
from app.services.sbom_service import SBOMService
from app.services.threat_intel import ThreatIntelService


def test_app_discovery_and_sbom_enrichment(client, db, tenant_alpha, engineer_token, tmp_path):
    # Create sample repo directory with Python, Next.js, AI SDK, Dockerfile
    repo = tmp_path / "sample_repo"
    repo.mkdir()
    (repo / "main.py").write_text("from fastapi import FastAPI\n", encoding="utf-8")
    (repo / "requirements.txt").write_text("fastapi==0.115.0\nopenai==1.50.0\nmcp==1.2.0\n", encoding="utf-8")
    (repo / "package.json").write_text(json.dumps({"dependencies": {"next": "^16.0.0", "react": "19.0.0"}}), encoding="utf-8")
    (repo / "Dockerfile").write_text("FROM python:3.11\n", encoding="utf-8")

    headers = {"Authorization": f"Bearer {engineer_token}"}
    proj_id = client.post("/api/v1/projects", json={"name": "Discovery Proj"}, headers=headers).json()["id"]
    asset_id = client.post(
        f"/api/v1/projects/{proj_id}/assets",
        json={"name": "Discovered Service", "asset_type": "REPOSITORY", "target_locator": str(repo)},
        headers=headers,
    ).json()["id"]

    disc_res = client.post(f"/api/v1/assets/{asset_id}/discover", headers=headers)
    assert disc_res.status_code == 200
    comps = disc_res.json()
    names = {(c["component_type"], c["name"]) for c in comps}
    assert ("LANGUAGE", "Python") in names
    assert ("FRAMEWORK", "FastAPI") in names
    assert ("FRAMEWORK", "Next.js") in names
    assert ("AI_SDK", "OpenAI SDK") in names
    assert ("AI_SDK", "Model Context Protocol (MCP)") in names
    assert ("INFRA", "Docker") in names

    # CycloneDX SBOM now includes real discovered packages with PURLs
    sbom = SBOMService.generate_cyclonedx_sbom(db, proj_id)
    purls = {c.get("purl") for c in sbom["components"]}
    assert "pkg:pypi/fastapi@0.115.0" in purls
    assert "pkg:npm/next@16.0.0" in purls


def test_extended_api_owasp_top10_and_graphql(monkeypatch):
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Social API", "version": "1.0.0"},
        "components": {
            "schemas": {
                "UserUpdate": {
                    "type": "object",
                    "properties": {
                        "full_name": {"type": "string"},
                        "role": {"type": "string"},
                    },
                },
                "UserProfile": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string"},
                        "hashed_password": {"type": "string"},
                    },
                },
            }
        },
        "paths": {
            "/users/{user_id}": {
                "patch": {
                    "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/UserUpdate"}}}},
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/UserProfile"}}},
                        }
                    },
                }
            }
        },
    }
    adapter = ExtendedAPISecurityAdapter()
    res = adapter.scan(json.dumps(spec))
    assert res.status == ScannerExecutionStatus.SUCCESS
    rules = {f.scanner_rule_id for f in res.findings}
    assert "API-SEC-06-POTENTIAL-BOLA" in rules
    assert "API-SEC-07-MASS-ASSIGNMENT" in rules
    assert "API-SEC-08-EXCESSIVE-DATA-EXPOSURE" in rules

    # GraphQL introspection check
    monkeypatch.setattr(
        TargetSecurityValidator,
        "resolve_and_validate",
        classmethod(lambda cls, u, **kw: ("api.example.com", "93.184.216.34")),
    )
    monkeypatch.setattr(
        httpx.Client,
        "post",
        lambda self, url, **kw: httpx.Response(200, json={"data": {"__schema": {"types": [{"name": "User"}]}}}),
    )
    gql_res = adapter.scan("https://api.example.com/graphql")
    assert gql_res.status == ScannerExecutionStatus.SUCCESS
    assert any(f.scanner_rule_id == "API-GQL-01-INTROSPECTION-ENABLED" for f in gql_res.findings)


def test_iac_security_scanner_dockerfile_k8s_terraform(tmp_path):
    iac_dir = tmp_path / "iac"
    iac_dir.mkdir()
    (iac_dir / "Dockerfile").write_text("FROM python:latest\nUSER root\n", encoding="utf-8")
    (iac_dir / "deploy.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      hostNetwork: true\n      containers:\n        - name: web\n          securityContext:\n            privileged: true\n            allowPrivilegeEscalation: true\n",
        encoding="utf-8",
    )
    (iac_dir / "main.tf").write_text(
        'resource "aws_security_group" "open" {\n  cidr_blocks = ["0.0.0.0/0"]\n}\nresource "aws_s3_bucket" "pub" {\n  acl = "public-read"\n}\n',
        encoding="utf-8",
    )

    res = IaCSecurityAdapter().scan(str(iac_dir))
    assert res.status == ScannerExecutionStatus.SUCCESS
    rules = {f.scanner_rule_id for f in res.findings}
    assert "iac.docker.mutable-latest-tag" in rules
    assert "iac.docker.user-root" in rules
    assert "iac.k8s.host-namespace" in rules
    assert "iac.k8s.privileged-container" in rules
    assert "iac.k8s.allow-privilege-escalation" in rules
    assert "iac.terraform.open-cidr" in rules
    assert "iac.terraform.public-storage-acl" in rules


def test_threat_intel_enrichment_and_correlation(client, db, tenant_alpha, engineer_user, engineer_token):
    project = Project(tenant_id=tenant_alpha.id, name="Intel & Correlation Proj")
    db.add(project)
    db.flush()
    asset = Asset(
        project_id=project.id,
        name="Gateway",
        asset_type=AssetType.REPOSITORY,
        target_locator="https://github.com/org/gw",
        environment=EnvironmentType.PRODUCTION,
        business_criticality=BusinessCriticality.HIGH,
        exposure=AssetExposure.INTERNAL,
    )
    db.add(asset)
    db.flush()
    scan = ScanJob(project_id=project.id, asset_id=asset.id, triggered_by_id=engineer_user.id, scan_type=ScanType.FULL, status=ScanStatus.COMPLETED)
    db.add(scan)
    db.flush()

    now = datetime.now(timezone.utc)
    f_cve = Finding(
        project_id=project.id, asset_id=asset.id, scan_job_id=scan.id,
        fingerprint="fp-cve-1", title="Exploit in lib (CVE-2024-99999)",
        description="Remote code execution CVE-2024-99999",
        category=FindingCategory.SCA, scanner_name="OSV_SCANNER", scanner_rule_id="CVE-2024-99999",
        cwe_id="CWE-94", original_severity=FindingSeverity.HIGH, internal_risk_score=70.0,
        status=FindingStatus.OPEN, first_seen_at=now, last_seen_at=now,
    )
    f_sast = Finding(
        project_id=project.id, asset_id=asset.id, scan_job_id=scan.id,
        fingerprint="fp-sast-sqli", title="SQLi", description="SQLi",
        category=FindingCategory.SAST, scanner_name="SEMGREP", scanner_rule_id="sqli",
        cwe_id="CWE-89", original_severity=FindingSeverity.CRITICAL,
        internal_risk_level=RiskLevel.CRITICAL, internal_risk_score=95.0,
        status=FindingStatus.OPEN, first_seen_at=now, last_seen_at=now,
    )
    f_dast = Finding(
        project_id=project.id, asset_id=asset.id, scan_job_id=scan.id,
        fingerprint="fp-dast-sqli", title="SQLi DAST", description="SQLi confirmed",
        category=FindingCategory.DAST, scanner_name="OWASP_ZAP", scanner_rule_id="zap-40018",
        cwe_id="CWE-89", original_severity=FindingSeverity.CRITICAL,
        internal_risk_level=RiskLevel.CRITICAL, internal_risk_score=95.0,
        status=FindingStatus.OPEN, first_seen_at=now, last_seen_at=now,
    )
    f_secret = Finding(
        project_id=project.id, asset_id=asset.id, scan_job_id=scan.id,
        fingerprint="fp-sec-1", title="Hardcoded API Key", description="Secret",
        category=FindingCategory.SECRET, scanner_name="GITLEAKS", scanner_rule_id="aws-key",
        cwe_id="CWE-798", original_severity=FindingSeverity.HIGH, internal_risk_score=80.0,
        status=FindingStatus.OPEN, first_seen_at=now, last_seen_at=now,
    )
    db.add_all([f_cve, f_sast, f_dast, f_secret])

    # Seed authoritative intel record for CVE-2024-99999
    db.add(VulnerabilityIntel(
        cve_id="CVE-2024-99999", is_kev=True, epss_score=0.92, exploit_available=True,
        source_name="CISA_KEV+FIRST_EPSS", fetched_at=now,
    ))
    db.commit()

    headers = {"Authorization": f"Bearer {engineer_token}"}
    # Offline lookup of unknown CVE returns 404 (never fabricated)
    assert client.get("/api/v1/intel/cves/CVE-1999-00001?fetch_remote=false", headers=headers).status_code == 404

    enrich = ThreatIntelService.enrich_project_findings(db, project.id, fetch_remote=False)
    assert enrich["findings_enriched"] == 1
    assert "CVE-2024-99999" in enrich["kev_cves_detected"]
    db.refresh(f_cve)
    assert f_cve.internal_risk_score > 70.0
    assert "CISA_KEV=true" in (f_cve.risk_rationale or "")

    rels = CorrelationService.correlate_project(db, project.id)
    rel_types = {r.relationship_type for r in rels}
    assert "SAME_ROOT_CAUSE" in rel_types
    assert "AMPLIFIES_EXPOSURE" in rel_types


def test_assessment_mode_enforcement_and_coverage_report(client, db, tenant_alpha, secadmin_token):
    headers = {"Authorization": f"Bearer {secadmin_token}"}
    proj_id = client.post("/api/v1/projects", json={"name": "Modes Proj"}, headers=headers).json()["id"]
    repo_id = client.post(
        f"/api/v1/projects/{proj_id}/assets",
        json={"name": "Repo", "asset_type": "REPOSITORY", "target_locator": "https://github.com/org/r"},
        headers=headers,
    ).json()["id"]

    # BLACK_BOX mode must reject SAST scan type
    bad_mode = client.post(
        f"/api/v1/projects/{proj_id}/scans",
        json={"asset_id": repo_id, "scan_type": "SAST", "assessment_mode": "BLACK_BOX"},
        headers=headers,
    )
    assert bad_mode.status_code == 400

    # WHITE_BOX scan produces coverage_summary_json
    good_mode = client.post(
        f"/api/v1/projects/{proj_id}/scans?execute_sync=true",
        json={"asset_id": repo_id, "scan_type": "SAST", "assessment_mode": "WHITE_BOX"},
        headers=headers,
    )
    assert good_mode.status_code == 202
    cov = good_mode.json()["coverage_summary_json"]
    assert cov["assessment_mode"] == "WHITE_BOX"
    assert len(cov["unverified_properties"]) >= 1
    # Suppress unused AppDiscoveryEngine lint warning by asserting discovery helper exists
    assert AppDiscoveryEngine is not None
