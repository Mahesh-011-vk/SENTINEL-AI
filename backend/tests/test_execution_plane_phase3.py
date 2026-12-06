import json
import os
import sys
import zipfile
from pathlib import Path
import httpx
import pytest

from app.config import settings
from app.core.sandbox import SandboxedSubprocessRunner
from app.core.ssrf import TargetSecurityValidator
from app.models.asset import AssetType
from app.models.finding import Finding, DuplicateGroup
from app.models.scan import ScanJob, ScanType, ScanStatus, ScannerName, ScannerExecutionStatus
from app.scanners.config_audit import ConfigAuditAdapter
from app.scanners.dast_zap import OWASPZAPAdapter
from app.scanners.manager import scanner_manager
from app.scanners.sca_osv import OSVScannerSCAAdapter
from app.scanners.workspace import WorkspaceManager, WorkspaceError


FIXTURE_DIR = Path(__file__).parent / "fixtures" / "vuln_app"


def test_sandbox_runner_strips_platform_secrets(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "super-secret-jwt-key-value")
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@db/prod")
    monkeypatch.setenv("AI_API_KEY", "sk-secret-ai-token")

    res = SandboxedSubprocessRunner.run(
        [sys.executable, "-c", "import os, json; print(json.dumps(dict(os.environ)))"],
        timeout_seconds=10,
    )
    assert res.returncode == 0
    child_env = json.loads(res.stdout)
    assert "SECRET_KEY" not in child_env
    assert "DATABASE_URL" not in child_env
    assert "AI_API_KEY" not in child_env
    assert child_env.get("GIT_TERMINAL_PROMPT") == "0"


def test_osv_and_pip_audit_parsers():
    osv_payload = {
        "results": [
            {
                "source": {"path": "requirements.txt", "type": "lockfile"},
                "packages": [
                    {
                        "package": {"name": "requests", "version": "2.28.1", "ecosystem": "PyPI"},
                        "vulnerabilities": [
                            {
                                "id": "GHSA-j8r2-6x86-q33q",
                                "summary": "Proxy-Authorization header leak",
                                "database_specific": {"severity": "MODERATE"},
                            }
                        ],
                    }
                ],
            }
        ]
    }
    osv_findings = OSVScannerSCAAdapter.parse_osv_json(osv_payload, "requirements.txt")
    assert len(osv_findings) == 1
    assert osv_findings[0].scanner_rule_id == "GHSA-j8r2-6x86-q33q"
    assert osv_findings[0].severity.value == "MEDIUM"

    pip_payload = {
        "dependencies": [
            {
                "name": "flask",
                "version": "2.0.1",
                "vulns": [{"id": "PYSEC-2023-62", "fix_versions": ["2.2.5"], "description": "Cookie leak"}],
            }
        ]
    }
    pip_findings = OSVScannerSCAAdapter.parse_pip_audit_json(pip_payload, "requirements.txt")
    assert len(pip_findings) == 1
    assert "Fixed in: 2.2.5" in pip_findings[0].sanitized_evidence


def test_zap_json_parser_and_no_mock_skip(monkeypatch):
    zap_payload = {
        "site": [
            {
                "alerts": [
                    {
                        "pluginid": "10038",
                        "name": "Content Security Policy (CSP) Header Not Set",
                        "riskcode": "2",
                        "cweid": "693",
                        "desc": "<p>CSP is not set</p>",
                        "instances": [{"uri": "https://app.example.com/", "method": "GET", "evidence": ""}],
                    }
                ]
            }
        ]
    }
    findings = OWASPZAPAdapter.parse_zap_json(zap_payload, "https://app.example.com")
    assert len(findings) == 1
    assert findings[0].cwe_id == "CWE-693"
    assert findings[0].severity.value == "MEDIUM"

    monkeypatch.setattr(settings, "ALLOW_MOCK_SCANNERS", False)
    adapter = OWASPZAPAdapter()
    monkeypatch.setattr(adapter, "check_availability", lambda: (False, "missing"))
    monkeypatch.setattr(TargetSecurityValidator, "resolve_and_validate", classmethod(lambda cls, u, **kw: ("app.example.com", "93.184.216.34")))
    res = adapter.scan("https://app.example.com")
    assert res.status == ScannerExecutionStatus.SKIPPED
    assert res.findings == []


def test_config_audit_detects_cookies_and_cors(monkeypatch):
    monkeypatch.setattr(
        TargetSecurityValidator,
        "resolve_and_validate",
        classmethod(lambda cls, u, **kw: ("app.example.com", "93.184.216.34")),
    )
    monkeypatch.setattr(
        ConfigAuditAdapter,
        "inspect_tls",
        staticmethod(lambda *args, **kwargs: []),
    )

    resp = httpx.Response(
        200,
        headers=[
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Credentials", "true"),
            ("Set-Cookie", "sessionid=abc123; Path=/"),
        ],
        request=httpx.Request("GET", "https://app.example.com/"),
    )
    monkeypatch.setattr(
        TargetSecurityValidator,
        "safe_http_get",
        classmethod(lambda cls, *args, **kwargs: resp),
    )

    adapter = ConfigAuditAdapter()
    result = adapter.scan("https://app.example.com/")
    assert result.status == ScannerExecutionStatus.SUCCESS
    rule_ids = {f.scanner_rule_id for f in result.findings}
    assert "config.http.wildcard-cors" in rule_ids
    assert "config.http.insecure-cookie" in rule_ids
    assert "config.http.missing.strict-transport-security" in rule_ids


def test_workspace_manager_zip_and_ssrf_blocking(tmp_path):
    zip_path = tmp_path / "fixture.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        for file_path in FIXTURE_DIR.iterdir():
            zf.write(file_path, arcname=file_path.name)

    ws_dir, cleanup = WorkspaceManager.prepare_workspace(str(zip_path))
    try:
        assert cleanup is True
        assert os.path.exists(os.path.join(ws_dir, "app.py"))
        assert os.path.exists(os.path.join(ws_dir, "requirements.txt"))
    finally:
        WorkspaceManager.cleanup(ws_dir, cleanup)

    assert not os.path.exists(ws_dir)

    with pytest.raises(WorkspaceError, match="SSRF"):
        WorkspaceManager.prepare_workspace("http://127.0.0.1:8080/internal/repo.git")


def test_upload_scan_endpoint_and_zip_slip_rejection(client, db, tenant_alpha, engineer_token, tmp_path):
    headers = {"Authorization": f"Bearer {engineer_token}"}
    proj_id = client.post("/api/v1/projects", json={"name": "Upload Scan Proj"}, headers=headers).json()["id"]
    asset_id = client.post(
        f"/api/v1/projects/{proj_id}/assets",
        json={
            "name": "Uploaded App",
            "asset_type": "REPOSITORY",
            "target_locator": "upload://vuln_app.zip",
            "environment": "STAGING",
            "business_criticality": "HIGH",
            "exposure": "INTERNAL",
        },
        headers=headers,
    ).json()["id"]

    # 1. Valid archive upload scan
    good_zip = tmp_path / "good.zip"
    with zipfile.ZipFile(good_zip, "w") as zf:
        zf.write(FIXTURE_DIR / "app.py", arcname="app.py")

    with open(good_zip, "rb") as f:
        res = client.post(
            f"/api/v1/projects/{proj_id}/scans/upload",
            data={"asset_id": asset_id, "scan_type": "SAST"},
            files={"archive": ("good.zip", f, "application/zip")},
            headers=headers,
        )
    assert res.status_code == 201
    assert res.json()["status"] == "COMPLETED"

    # 2. Malicious Zip Slip archive must be rejected with 400
    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../../etc/pwned", "bad")

    with open(evil_zip, "rb") as f:
        bad_res = client.post(
            f"/api/v1/projects/{proj_id}/scans/upload",
            data={"asset_id": asset_id, "scan_type": "SAST"},
            files={"archive": ("evil.zip", f, "application/zip")},
            headers=headers,
        )
    assert bad_res.status_code == 400


def test_celery_dispatch_and_asset_scoped_dedup(client, db, tenant_alpha, engineer_user, engineer_token, monkeypatch):
    dispatched = []

    class DummyTask:
        @staticmethod
        def delay(job_id: str):
            dispatched.append(job_id)

    monkeypatch.setattr("app.api.v1.scans.execute_scan_job_task", DummyTask)
    monkeypatch.setattr(settings, "USE_CELERY_WORKER", True)

    headers = {"Authorization": f"Bearer {engineer_token}"}
    proj_id = client.post("/api/v1/projects", json={"name": "Celery Proj"}, headers=headers).json()["id"]
    a1_id = client.post(
        f"/api/v1/projects/{proj_id}/assets",
        json={"name": "Svc A", "asset_type": "REPOSITORY", "target_locator": "https://github.com/org/a"},
        headers=headers,
    ).json()["id"]
    a2_id = client.post(
        f"/api/v1/projects/{proj_id}/assets",
        json={"name": "Svc B", "asset_type": "REPOSITORY", "target_locator": "https://github.com/org/b"},
        headers=headers,
    ).json()["id"]

    res = client.post(
        f"/api/v1/projects/{proj_id}/scans",
        json={"asset_id": a1_id, "scan_type": "SAST"},
        headers=headers,
    )
    assert res.status_code == 202
    assert len(dispatched) == 1

    # Asset-scoped dedup keeps findings distinct across two assets while sharing DuplicateGroup
    scanner_manager.execute_scan_job(db, dispatched[0])
    j2 = ScanJob(project_id=proj_id, asset_id=a2_id, triggered_by_id=engineer_user.id, scan_type=ScanType.SAST, status=ScanStatus.PENDING)
    db.add(j2)
    db.commit()
    scanner_manager.execute_scan_job(db, j2.id)

    findings = db.query(Finding).filter(Finding.project_id == proj_id).all()
    assert len(findings) == 2
    assert findings[0].asset_id != findings[1].asset_id
    assert findings[0].duplicate_group_id is not None
    assert findings[0].duplicate_group_id == findings[1].duplicate_group_id
    assert db.query(DuplicateGroup).count() >= 1


def test_asset_aware_scanner_selection():
    assert scanner_manager.determine_scanners_for_job(ScanType.FULL, AssetType.REPOSITORY) == [
        ScannerName.SEMGREP,
        ScannerName.GITLEAKS,
        ScannerName.OSV_SCANNER,
        ScannerName.IAC_AUDIT,
        ScannerName.AI_SECURITY_AUDIT,
        ScannerName.IAM_AUDIT,
    ]
    assert scanner_manager.determine_scanners_for_job(ScanType.FULL, AssetType.API_ENDPOINT) == [
        ScannerName.API_SPEC_AUDIT, ScannerName.GRAPHQL_API_AUDIT, ScannerName.CONFIG_AUDIT
    ]
    assert scanner_manager.determine_scanners_for_job(ScanType.FULL, AssetType.WEB_APPLICATION) == [
        ScannerName.OWASP_ZAP, ScannerName.CONFIG_AUDIT, ScannerName.WEB_ACTIVE_AUDIT
    ]
