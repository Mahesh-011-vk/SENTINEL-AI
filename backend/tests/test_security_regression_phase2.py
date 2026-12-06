import stat
import zipfile
from datetime import datetime, timezone
import httpx
import pytest

from app.config import Settings, DEFAULT_DEV_SECRET_KEY, settings
from app.core.security import create_access_token
from app.core.ssrf import TargetSecurityValidator, SSRFValidationError
from app.core.archive_validator import ArchiveSecurityValidator, ArchiveSecurityError
from app.models.user import User, UserRole
from app.models.project import Project
from app.models.asset import Asset, AssetType, EnvironmentType, BusinessCriticality, AssetExposure
from app.models.scan import ScanJob, ScanType, ScanStatus, ScannerName, ScannerExecution, ScannerExecutionStatus
from app.models.finding import Finding, FindingCategory, FindingSeverity, FindingStatus
from app.core.security import hash_password
from app.agents.reporting_agent import reporting_agent
from app.agents.verification_agent import verification_agent
from app.scanners.sast_semgrep import SemgrepSASTAdapter


def test_register_blocks_existing_tenant_join_and_superadmin(client, tenant_alpha):
    # Attempt to join an existing tenant without invitation
    res_join = client.post(
        "/api/v1/auth/register",
        json={
            "email": "attacker1@evil.com",
            "password": "ValidPassword123!",
            "full_name": "Attacker Join",
            "tenant_id": tenant_alpha.id,
        },
    )
    assert res_join.status_code == 403

    # Attempt to self-assign SUPERADMIN
    res_super = client.post(
        "/api/v1/auth/register",
        json={
            "email": "attacker2@evil.com",
            "password": "ValidPassword123!",
            "full_name": "Attacker Super",
            "tenant_name": "Evil Org",
            "role": "SUPERADMIN",
        },
    )
    assert res_super.status_code == 403


def test_refresh_rotation_and_logout_revocation(client, engineer_user):
    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": engineer_user.email, "password": "SecurePassword123!"},
    )
    assert login_res.status_code == 200
    tokens = login_res.json()
    refresh_token = tokens["refresh_token"]

    # Refresh rotates tokens
    refresh_res = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_token})
    assert refresh_res.status_code == 200
    new_access = refresh_res.json()["access_token"]

    # Old refresh token cannot be reused
    replay_res = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_token})
    assert replay_res.status_code == 401

    # Logout revokes the active access token
    logout_res = client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {new_access}"},
        json={"refresh_token": refresh_res.json()["refresh_token"]},
    )
    assert logout_res.status_code == 204

    me_res = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {new_access}"})
    assert me_res.status_code == 401


def test_auditor_role_strictly_readonly(client, db, tenant_alpha, secadmin_token):
    auditor = User(
        tenant_id=tenant_alpha.id,
        email="auditor@alpha.com",
        hashed_password=hash_password("AuditPass123!"),
        full_name="Eve Auditor",
        role=UserRole.AUDITOR,
        is_active=True,
    )
    db.add(auditor)
    db.commit()
    db.refresh(auditor)

    auditor_token = create_access_token(auditor.id, auditor.tenant_id, auditor.role.value)
    aud_headers = {"Authorization": f"Bearer {auditor_token}"}
    adm_headers = {"Authorization": f"Bearer {secadmin_token}"}

    # Admin creates project and asset
    proj_id = client.post("/api/v1/projects", json={"name": "RBAC Project"}, headers=adm_headers).json()["id"]
    asset_id = client.post(
        f"/api/v1/projects/{proj_id}/assets",
        json={
            "name": "API",
            "asset_type": "REPOSITORY",
            "target_locator": "https://github.com/org/repo",
            "environment": "PRODUCTION",
            "business_criticality": "HIGH",
            "exposure": "INTERNAL",
        },
        headers=adm_headers,
    ).json()["id"]

    # Auditor can read
    assert client.get("/api/v1/projects", headers=aud_headers).status_code == 200
    assert client.get("/api/v1/audit", headers=aud_headers).status_code == 200

    # Auditor cannot mutate
    assert client.post("/api/v1/projects", json={"name": "Fail"}, headers=aud_headers).status_code == 403
    assert client.post(
        f"/api/v1/projects/{proj_id}/assets",
        json={
            "name": "X",
            "asset_type": "REPOSITORY",
            "target_locator": "https://github.com/org/x",
        },
        headers=aud_headers,
    ).status_code == 403
    assert client.post(
        f"/api/v1/projects/{proj_id}/scans",
        json={"asset_id": asset_id, "scan_type": "SAST"},
        headers=aud_headers,
    ).status_code == 403
    assert client.post(
        f"/api/v1/projects/{proj_id}/reports",
        json={"report_type": "JSON"},
        headers=aud_headers,
    ).status_code == 403


def test_cross_tenant_remediation_and_verification_idor_blocked(
    client, db, tenant_alpha, engineer_user, engineer_beta_user, engineer_token
):
    project = Project(tenant_id=tenant_alpha.id, name="IDOR Project")
    db.add(project)
    db.flush()

    asset1 = Asset(
        project_id=project.id,
        name="Asset One",
        asset_type=AssetType.REPOSITORY,
        target_locator="https://github.com/a/1",
        environment=EnvironmentType.PRODUCTION,
        business_criticality=BusinessCriticality.HIGH,
        exposure=AssetExposure.INTERNAL,
    )
    asset2 = Asset(
        project_id=project.id,
        name="Asset Two",
        asset_type=AssetType.REPOSITORY,
        target_locator="https://github.com/a/2",
        environment=EnvironmentType.PRODUCTION,
        business_criticality=BusinessCriticality.HIGH,
        exposure=AssetExposure.INTERNAL,
    )
    db.add_all([asset1, asset2])
    db.flush()

    scan1 = ScanJob(project_id=project.id, asset_id=asset1.id, triggered_by_id=engineer_user.id, scan_type=ScanType.SAST, status=ScanStatus.COMPLETED)
    scan_other_asset = ScanJob(project_id=project.id, asset_id=asset2.id, triggered_by_id=engineer_user.id, scan_type=ScanType.SAST, status=ScanStatus.COMPLETED)
    db.add_all([scan1, scan_other_asset])
    db.flush()

    finding = Finding(
        project_id=project.id,
        asset_id=asset1.id,
        scan_job_id=scan1.id,
        fingerprint="fp-idor-1",
        title="SQL Injection",
        description="Desc",
        category=FindingCategory.SAST,
        scanner_name="SEMGREP",
        scanner_rule_id="rule.sqli",
        original_severity=FindingSeverity.HIGH,
        status=FindingStatus.OPEN,
        first_seen_at=datetime.now(timezone.utc),
        last_seen_at=datetime.now(timezone.utc),
    )
    db.add(finding)
    db.commit()

    headers = {"Authorization": f"Bearer {engineer_token}"}

    # Assigning remediation to a user in Tenant Beta must be rejected with 403
    rem_res = client.post(
        f"/api/v1/findings/{finding.id}/remediations",
        json={"finding_id": finding.id, "assigned_to_id": engineer_beta_user.id},
        headers=headers,
    )
    assert rem_res.status_code == 403

    # Verifying finding against a scan for a different asset must be rejected
    ver_res = client.post(
        f"/api/v1/findings/{finding.id}/verify?verification_scan_id={scan_other_asset.id}",
        headers=headers,
    )
    assert ver_res.status_code == 400


def test_verification_inconclusive_when_originating_scanner_skipped(db, tenant_alpha, engineer_user):
    project = Project(tenant_id=tenant_alpha.id, name="Verif Project")
    db.add(project)
    db.flush()
    asset = Asset(
        project_id=project.id,
        name="Repo",
        asset_type=AssetType.REPOSITORY,
        target_locator="https://github.com/a/b",
        environment=EnvironmentType.PRODUCTION,
        business_criticality=BusinessCriticality.HIGH,
        exposure=AssetExposure.INTERNAL,
    )
    db.add(asset)
    db.flush()

    scan1 = ScanJob(project_id=project.id, asset_id=asset.id, triggered_by_id=engineer_user.id, scan_type=ScanType.SAST, status=ScanStatus.COMPLETED)
    scan2 = ScanJob(project_id=project.id, asset_id=asset.id, triggered_by_id=engineer_user.id, scan_type=ScanType.FULL, status=ScanStatus.PARTIAL_SUCCESS)
    db.add_all([scan1, scan2])
    db.flush()

    # In scan2, SEMGREP was SKIPPED while CONFIG_AUDIT succeeded
    db.add(ScannerExecution(scan_job_id=scan2.id, scanner_name=ScannerName.SEMGREP, scanner_version="0", status=ScannerExecutionStatus.SKIPPED, exit_code=127, execution_time_seconds=0.0))
    db.add(ScannerExecution(scan_job_id=scan2.id, scanner_name=ScannerName.CONFIG_AUDIT, scanner_version="1.3", status=ScannerExecutionStatus.SUCCESS, exit_code=0, execution_time_seconds=0.1))

    finding = Finding(
        project_id=project.id,
        asset_id=asset.id,
        scan_job_id=scan1.id,
        fingerprint="fp-semgrep-skip",
        title="Command Injection",
        description="Desc",
        category=FindingCategory.SAST,
        scanner_name="SEMGREP",
        scanner_rule_id="rule.cmdi",
        original_severity=FindingSeverity.CRITICAL,
        status=FindingStatus.OPEN,
        first_seen_at=datetime.now(timezone.utc),
        last_seen_at=datetime.now(timezone.utc),
    )
    db.add(finding)
    db.commit()

    rec = verification_agent.verify_finding(db, finding.id, scan2.id)
    assert rec.outcome.value == "INCONCLUSIVE"
    assert finding.status == FindingStatus.OPEN


def test_production_settings_fail_fast_on_default_secret_or_mock_scanners():
    with pytest.raises(ValueError, match="SECRET_KEY"):
        Settings(ENVIRONMENT="production", SECRET_KEY=DEFAULT_DEV_SECRET_KEY)

    with pytest.raises(ValueError, match="ALLOW_MOCK_SCANNERS"):
        Settings(
            ENVIRONMENT="production",
            SECRET_KEY="a" * 40,
            ALLOW_MOCK_SCANNERS=True,
        )


def test_ssrf_blocks_ipv6_mapped_unspecified_and_redirect(monkeypatch):
    with pytest.raises(SSRFValidationError):
        TargetSecurityValidator.resolve_and_validate("http://[::ffff:127.0.0.1]/admin")

    with pytest.raises(SSRFValidationError):
        TargetSecurityValidator.resolve_and_validate("http://0.0.0.0:8000/")

    # Simulate a public URL returning a 302 redirect to AWS metadata endpoint
    def fake_get(self, url, **kwargs):
        if "public.example.com" in url:
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})
        return httpx.Response(200, text="ok")

    def fake_resolve(cls, target_url, **kw):
        if "169.254.169.254" in target_url:
            raise SSRFValidationError("metadata blocked")
        return ("public.example.com", "93.184.216.34")

    monkeypatch.setattr(TargetSecurityValidator, "resolve_and_validate", classmethod(fake_resolve))
    monkeypatch.setattr(httpx.Client, "get", fake_get)

    with pytest.raises(SSRFValidationError, match="metadata blocked"):
        TargetSecurityValidator.safe_http_get("https://public.example.com/start")


def test_archive_validator_blocks_symlinks_and_spoofed_zip_bomb(tmp_path, monkeypatch):
    # 1. Symlink rejection
    sym_zip = tmp_path / "symlink.zip"
    with zipfile.ZipFile(sym_zip, "w") as zf:
        zi = zipfile.ZipInfo("evil_link")
        zi.create_system = 3  # Unix
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, "/etc/passwd")

    with pytest.raises(ArchiveSecurityError, match="Symlink"):
        ArchiveSecurityValidator.validate_and_extract_zip(str(sym_zip), str(tmp_path / "out1"))

    # 2. Spoofed-size zip bomb (stream exceeds MAX_ARCHIVE_SIZE_BYTES)
    bomb_zip = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.txt", "A" * 2048)

    monkeypatch.setattr(settings, "MAX_ARCHIVE_SIZE_BYTES", 512)
    with pytest.raises(ArchiveSecurityError, match="exceeded safe limit"):
        ArchiveSecurityValidator.validate_and_extract_zip(str(bomb_zip), str(tmp_path / "out2"))


def test_pdf_report_escapes_adversarial_xml_markup(db, tenant_alpha, engineer_user):
    project = Project(tenant_id=tenant_alpha.id, name="Evil <para><b>Project</b></para> & Co")
    db.add(project)
    db.flush()
    asset = Asset(
        project_id=project.id,
        name="Web",
        asset_type=AssetType.WEB_APPLICATION,
        target_locator="https://example.com",
        environment=EnvironmentType.PRODUCTION,
        business_criticality=BusinessCriticality.HIGH,
        exposure=AssetExposure.INTERNET_FACING,
    )
    db.add(asset)
    db.flush()
    scan = ScanJob(project_id=project.id, asset_id=asset.id, triggered_by_id=engineer_user.id, scan_type=ScanType.SAST, status=ScanStatus.COMPLETED)
    db.add(scan)
    db.flush()

    finding = Finding(
        project_id=project.id,
        asset_id=asset.id,
        scan_job_id=scan.id,
        fingerprint="fp-pdf-xss",
        title="XSS <script>alert(1)</script> & <unclosed>",
        description="Bad markup <font color='red'><b>payload</b>",
        category=FindingCategory.SAST,
        scanner_name="SEMGREP",
        scanner_rule_id="xss.rule",
        original_severity=FindingSeverity.HIGH,
        risk_rationale="Risk <tag> & > <",
        status=FindingStatus.OPEN,
        first_seen_at=datetime.now(timezone.utc),
        last_seen_at=datetime.now(timezone.utc),
    )
    db.add(finding)
    db.commit()

    pdf_bytes = reporting_agent.generate_pdf_report(db, project.id)
    assert pdf_bytes.startswith(b"%PDF-")


def test_scanner_does_not_leak_mock_findings_when_disabled(monkeypatch):
    monkeypatch.setattr(settings, "ALLOW_MOCK_SCANNERS", False)
    adapter = SemgrepSASTAdapter()
    monkeypatch.setattr(adapter, "check_availability", lambda: (False, "not installed"))
    res = adapter.scan("/tmp/nonexistent")
    assert res.status == ScannerExecutionStatus.SKIPPED
    assert res.findings == []
    assert res.is_emulated is False
