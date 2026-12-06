import io
import json
import zipfile

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.config import settings
from app.core.ssrf import SSRFValidationError, TargetSecurityValidator
from app.models.project import Project
from app.models.user import User, UserRole
from app.core.security import create_access_token, hash_password
from app.scanners.workspace import WorkspaceManager


def _build_fullstack_vuln_zip(fixed: bool = False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        if not fixed:
            zf.writestr(
                "frontend/src/Profile.tsx",
                "import React from 'react';\n"
                "export function Profile({ bio }: { bio: string }) {\n"
                "  localStorage.setItem('jwt_token', 'abc');\n"
                "  const key = process.env.NEXT_PUBLIC_STRIPE_SECRET;\n"
                "  return <div dangerouslySetInnerHTML={{ __html: bio }} />;\n"
                "}\n",
            )
            zf.writestr(
                "backend/app.py",
                "from fastapi import FastAPI\n"
                "import subprocess, sqlite3\n"
                "app = FastAPI()\n"
                "@app.post('/admin/delete-user')\n"
                "def admin_delete(user_id: str, cmd: str):\n"
                "    conn = sqlite3.connect('db.sqlite')\n"
                "    conn.execute(f'DELETE FROM users WHERE id = {user_id}')\n"
                "    subprocess.run(cmd, shell=True)\n"
                "app.run(debug=True)\n",
            )
            zf.writestr("Dockerfile", "FROM python:3.11\nUSER root\n")
        else:
            zf.writestr(
                "frontend/src/Profile.tsx",
                "import React from 'react';\n"
                "export function Profile({ bio }: { bio: string }) {\n"
                "  return <div>{bio}</div>;\n"
                "}\n",
            )
            zf.writestr(
                "backend/app.py",
                "from fastapi import FastAPI, Depends\n"
                "app = FastAPI()\n"
                "@app.get('/health')\n"
                "def health():\n"
                "    return {'ok': True}\n",
            )
        zf.writestr("requirements.txt", "fastapi==0.115.0\n")
    return buf.getvalue()


def test_nat64_dns64_public_allowed_and_private_blocked():
    prev = settings.ALLOW_LOCAL_TARGETS
    settings.ALLOW_LOCAL_TARGETS = False
    try:
        # Public IPv4 embedded in NAT64 64:ff9b::/96 (e.g. GitHub DNS64) must succeed
        TargetSecurityValidator._validate_ip_address("64:ff9b::4bb:f7a0")
        # Loopback & cloud metadata embedded in NAT64 64:ff9b::/96 must still fail!
        with pytest.raises(SSRFValidationError):
            TargetSecurityValidator._validate_ip_address("64:ff9b::127.0.0.1")
        with pytest.raises(SSRFValidationError):
            TargetSecurityValidator._validate_ip_address("64:ff9b::169.254.169.254")
        with pytest.raises(SSRFValidationError):
            TargetSecurityValidator._validate_ip_address("64:ff9b::10.0.0.1")
    finally:
        settings.ALLOW_LOCAL_TARGETS = prev


def test_auto_classification_preview_across_input_types(client: TestClient, engineer_token: str):
    hdrs = {"Authorization": f"Bearer {engineer_token}"}

    r_gh = client.post(
        "/api/v1/inspect/preview",
        json={"input_value": "https://github.com/Mahesh-011-vk/Extract-AI-RAG"},
        headers=hdrs,
    )
    assert r_gh.status_code == 200
    assert r_gh.json()["detected_type"] == "GITHUB_REPOSITORY"
    assert "ARCH_ANALYZER" in r_gh.json()["selected_engines"]

    r_web = client.post("/api/v1/inspect/preview", json={"input_value": "https://example.com"}, headers=hdrs)
    assert r_web.status_code == 200
    assert r_web.json()["detected_type"] == "WEBSITE"
    assert r_web.json()["selected_engines"] == ["WEBSITE_PASSIVE"]

    r_apk = client.post("/api/v1/inspect/preview", json={"filename": "mobile-wallet.apk"}, headers=hdrs)
    assert r_apk.status_code == 200
    assert r_apk.json()["detected_type"] == "ANDROID_APK"

    r_bad = client.post("/api/v1/inspect/preview", json={"filename": "installer.exe"}, headers=hdrs)
    assert r_bad.status_code == 200
    assert r_bad.json()["supported"] is False
    assert r_bad.json()["recommended_alternative"]


def test_universal_inspect_zip_github_website_scoring_action_plan_and_isolation(
    client: TestClient,
    db: Session,
    tenant_alpha,
    engineer_user: User,
    engineer_token: str,
    beta_token: str,
    monkeypatch,
):
    proj = Project(tenant_id=tenant_alpha.id, name="Universal Inspection Project")
    db.add(proj)
    db.commit()
    db.refresh(proj)

    auditor = User(
        tenant_id=tenant_alpha.id,
        email="auditor-uni@alpha.com",
        hashed_password=hash_password("AuditPass123!"),
        full_name="Auditor",
        role=UserRole.AUDITOR,
        is_active=True,
    )
    db.add(auditor)
    db.commit()
    db.refresh(auditor)
    aud_tok = create_access_token(auditor.id, auditor.tenant_tenant_id if hasattr(auditor, "tenant_tenant_id") else auditor.tenant_id, auditor.role.value)

    hdrs = {"Authorization": f"Bearer {engineer_token}"}
    beta_hdrs = {"Authorization": f"Bearer {beta_token}"}
    aud_hdrs = {"Authorization": f"Bearer {aud_tok}"}

    # 1. ZIP Archive Upload Inspection (Frontend + Backend + Workflow + Dockerfile)
    zip_bytes = _build_fullstack_vuln_zip(fixed=False)
    up_res = client.post(
        "/api/v1/inspect",
        data={"project_id": proj.id},
        files={"file": ("fullstack-ai-app.zip", zip_bytes, "application/zip")},
        headers=hdrs,
    )
    assert up_res.status_code == 201
    data = up_res.json()
    assert data["detected_type"] == "SOURCE_ARCHIVE"
    assert data["status"] == "COMPLETED"
    app_model = data["application_model_json"]
    assert "React" in app_model["frontend"]["frameworks"]
    assert "FastAPI" in app_model["backend"]["frameworks"]
    assert len(app_model["workflows"]) >= 1

    scores = data["scores_json"]
    assert 0.0 <= scores["overall_score"] < 90.0
    assert scores["frontend_score"] is not None
    assert scores["backend_score"] is not None
    assert scores["workflow_score"] is not None
    assert scores["coverage_percentage"] > 0

    recs = data["action_plan_json"]["all_recommendations"]
    assert len(recs) >= 5
    first_rec = recs[0]
    for field in (
        "what_is_problem",
        "where_is_problem",
        "why_it_matters",
        "how_to_fix",
        "what_to_execute",
        "how_to_verify",
        "if_not_fixed",
        "smart_action_tier",
    ):
        assert first_rec.get(field)

    # Report exports (JSON + PDF)
    jrep = client.get(f"/api/v1/inspect/{data['id']}/report?format=json", headers=hdrs)
    assert jrep.status_code == 200
    assert jrep.json()["security_scores"]["overall_score"] == scores["overall_score"]
    prep = client.get(f"/api/v1/inspect/{data['id']}/report?format=pdf", headers=hdrs)
    assert prep.status_code == 200
    assert prep.content.startswith(b"%PDF")

    # Tenant isolation & AUDITOR readonly enforcement
    assert client.get(f"/api/v1/inspect/{data['id']}", headers=beta_hdrs).status_code == 403
    assert (
        client.post(
            "/api/v1/inspect",
            json={"project_id": proj.id, "input_value": "https://example.com"},
            headers=aud_hdrs,
        ).status_code
        == 403
    )

    # Unsupported file type returns explicit helpful 400 error
    bad_file = client.post(
        "/api/v1/inspect",
        data={"project_id": proj.id},
        files={"file": ("malware.exe", b"MZ...", "application/octet-stream")},
        headers=hdrs,
    )
    assert bad_file.status_code == 400
    assert "Recommendation" in bad_file.json()["detail"]

    # 2. GitHub Repository Inspection via zipball fallback + Fix Re-Verification!
    monkeypatch.setattr("socket.getaddrinfo", lambda h, p, **kw: [(2, 1, 6, "", ("93.184.216.34", p))])
    monkeypatch.setattr("shutil.which", lambda name: None if name == "git" else None)

    gh_state = {"fixed": False}

    def fake_gh_get(cls, target_url, **kw):
        if "public-site.example.org" in target_url:
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text="<html><head><meta name='generator' content='Next.js 16'></head><body>Hi</body></html>",
                request=httpx.Request("GET", target_url),
            )
        z = _build_fullstack_vuln_zip(fixed=gh_state["fixed"])
        return httpx.Response(200, content=z, request=httpx.Request("GET", target_url))

    monkeypatch.setattr(TargetSecurityValidator, "safe_http_get", classmethod(fake_gh_get))

    gh_res = client.post(
        "/api/v1/inspect",
        json={"project_id": proj.id, "input_value": "https://github.com/Mahesh-011-vk/Extract-AI-RAG"},
        headers=hdrs,
    )
    assert gh_res.status_code == 201
    gh_data = gh_res.json()
    assert gh_data["detected_type"] == "GITHUB_REPOSITORY"
    assert gh_data["status"] == "COMPLETED"
    assert gh_data["scores_json"]["counts"]["total"] >= 5

    # Simulate fix pushed to GitHub repo -> reverify improves score / resolves issues
    gh_state["fixed"] = True
    rev_res = client.post(f"/api/v1/inspect/{gh_data['id']}/reverify", headers=hdrs)
    assert rev_res.status_code == 200
    assert rev_res.json()["status"] == "COMPLETED"

    # 3. Public Website URL Inspection marks backend_score as None (Not Inspected) cleanly
    orig_get = httpx.Client.get
    monkeypatch.setattr(
        httpx.Client,
        "get",
        lambda self, url, **kw: (
            httpx.Response(200, headers={"Content-Type": "text/html"}, text="<html>Hi</html>", request=httpx.Request("GET", str(url)))
            if "public-site.example.org" in str(url)
            else orig_get(self, url, **kw)
        ),
    )
    web_res = client.post(
        "/api/v1/inspect",
        json={"project_id": proj.id, "input_value": "https://public-site.example.org"},
        headers=hdrs,
    )
    assert web_res.status_code == 201
    wdata = web_res.json()
    assert wdata["detected_type"] == "WEBSITE"
    assert wdata["status"] == "COMPLETED", wdata.get("error_message")
    assert wdata["scores_json"]["backend_score"] is None
    assert "Private backend source code" in json.dumps(wdata["application_model_json"]["unknowns"])
    assert WorkspaceManager


def test_osv_live_api_check_components(monkeypatch):
    from app.models.intelligence import AssetComponent
    from app.services.osv_live_service import OsvLiveApiService

    comp = AssetComponent(
        name="fastapi",
        version="0.110.0",
        ecosystem="pypi",
        component_type="PACKAGE",
        source_file="requirements.txt",
    )

    monkeypatch.setattr(TargetSecurityValidator, "resolve_and_validate", classmethod(lambda cls, url: ("93.184.216.34", 443)))
    orig_post = httpx.Client.post

    def fake_post(self, url, **kw):
        if "api.osv.dev/v1/querybatch" in str(url):
            return httpx.Response(
                200,
                json={"results": [{"vulns": [{"id": "GHSA-test-123"}]}]},
                request=httpx.Request("POST", str(url)),
            )
        return orig_post(self, url, **kw)

    monkeypatch.setattr(httpx.Client, "post", fake_post)
    res = OsvLiveApiService.check_components([comp])
    assert res["queried"] == 1
    assert res["status"] == "SUCCESS"
    assert len(res["findings"]) == 1
    assert res["findings"][0].scanner_name == "OSV_LIVE_API"
    assert res["findings"][0].scanner_rule_id == "GHSA-test-123"


def test_architecture_analyzer_python_ast_filters_comments_and_docstrings(tmp_path):
    from app.engines.architecture_analyzer import UniversalArchitectureAnalyzer

    py_file = tmp_path / "sample.py"
    py_file.write_text(
        '"""\n'
        'Example docstring: cursor.execute(f"SELECT * FROM users WHERE id = {uid}")\n'
        '"""\n'
        '# subprocess.run(cmd, shell=True)\n'
        'import subprocess\n'
        'def run_safe(cmd):\n'
        '    return subprocess.run(cmd, shell=True)\n',
        encoding="utf-8",
    )
    app_model, findings = UniversalArchitectureAnalyzer.analyze_workspace(str(tmp_path))
    assert "Python" in app_model["languages"]

    cmdi_lines = [f.start_line for f in findings if f.scanner_rule_id == "backend.cmdi.shell-execution"]
    sqli_lines = [f.start_line for f in findings if f.scanner_rule_id == "backend.sqli.dynamic-query"]
    assert 4 not in cmdi_lines
    assert 7 in cmdi_lines
    assert 2 not in sqli_lines


def test_executive_insights_and_ai_deep_review_endpoint(
    client: TestClient,
    db: Session,
    tenant_alpha,
    secadmin_token: str,
    monkeypatch,
):
    proj = Project(
        tenant_id=tenant_alpha.id,
        name="Insights Project",
        description="Executive insights test",
    )
    db.add(proj)
    db.commit()
    db.refresh(proj)

    hdrs = {"Authorization": f"Bearer {secadmin_token}"}

    zbytes = _build_fullstack_vuln_zip(fixed=False)
    res = client.post(
        "/api/v1/inspect",
        data={"project_id": proj.id, "input_value": "insights-app.zip"},
        files={"file": ("insights-app.zip", zbytes, "application/zip")},
        headers=hdrs,
    )
    assert res.status_code == 201, res.text
    data = res.json()
    scores = data["scores_json"]
    plan = data["action_plan_json"]

    assert scores["time_lapse_seconds"] >= 0
    assert scores["accuracy_metrics"]["accuracy_rating_pct"] > 0
    assert scores["hacking_risk"]["hack_risk_level"] in ("CRITICAL", "HIGH", "MODERATE", "LOW")
    assert scores["hacking_risk"]["alerts_count"] >= 1
    assert len(plan["generated_test_cases"]) >= 1
    assert len(plan["production_architecture_hardening"]) >= 1

    # Free $0 built-in deterministic tool agent
    mock_rev = client.post(
        f"/api/v1/inspect/{data['id']}/ai-deep-review",
        json={"provider": "mock"},
        headers=hdrs,
    )
    assert mock_rev.status_code == 200, mock_rev.text
    mbody = mock_rev.json()
    assert mbody["mode"] == "deterministic_tool_agent"
    assert mbody["provider_used"] == "builtin-deterministic-tools"
    assert len(mbody["tool_trace"]) >= 3

    # Optional Gemini transient key cross-verification (never echoed or persisted)
    orig_post = httpx.Client.post

    def fake_gemini_post(self, url, **kw):
        if "generativelanguage.googleapis.com" in str(url):
            payload = {
                "executive_verdict": "Confirmed SQLi and shell execution paths require urgent remediation.",
                "false_positive_checks": [],
                "priority_attack_path": "Unauthenticated admin endpoint leading to OS command execution.",
                "production_architecture_steps": ["Parameterize SQL", "Avoid shell=True"],
            }
            return httpx.Response(
                200,
                json={"candidates": [{"content": {"parts": [{"text": json.dumps(payload)}]}}]},
                request=httpx.Request("POST", str(url)),
            )
        return orig_post(self, url, **kw)

    monkeypatch.setattr(httpx.Client, "post", fake_gemini_post)
    transient_key = "AIzaSyTestTransientKey999"
    gem_rev = client.post(
        f"/api/v1/inspect/{data['id']}/ai-deep-review",
        json={"provider": "gemini", "api_key": transient_key},
        headers=hdrs,
    )
    assert gem_rev.status_code == 200, gem_rev.text
    gbody = gem_rev.json()
    assert gbody["mode"] == "multi_model_tool_calling"
    assert gbody["provider_used"] == "gemini"
    assert transient_key not in json.dumps(gbody)

    # Project-wide components, relationships & alert inbox synced automatically by Inspect Anything
    comps_res = client.get(f"/api/v1/projects/{proj.id}/components", headers=hdrs)
    assert comps_res.status_code == 200
    assert len(comps_res.json()) >= 1

    rels_res = client.get(f"/api/v1/projects/{proj.id}/relationships", headers=hdrs)
    assert rels_res.status_code == 200
    assert isinstance(rels_res.json(), list)

    notif_res = client.get("/api/v1/notifications", headers=hdrs)
    assert notif_res.status_code == 200
    assert any("insights-app.zip" in n["title"] for n in notif_res.json())

    # Remote CVE lookup via OSV.dev fallback when local cache misses
    monkeypatch.setattr(TargetSecurityValidator, "resolve_and_validate", classmethod(lambda cls, url: ("93.184.216.34", 443)))
    orig_get = httpx.Client.get

    def fake_cve_get(self, url, **kw):
        surl = str(url)
        if "api.osv.dev/v1/vulns/CVE-2024-99999" in surl:
            return httpx.Response(
                200,
                json={"id": "CVE-2024-99999", "summary": "Simulated OSV advisory summary"},
                request=httpx.Request("GET", surl),
            )
        if "api.first.org" in surl or "cisa.gov" in surl:
            return httpx.Response(404, request=httpx.Request("GET", surl))
        return orig_get(self, url, **kw)

    monkeypatch.setattr(httpx.Client, "get", fake_cve_get)
    cve_res = client.get("/api/v1/intel/cves/CVE-2024-99999?fetch_remote=true", headers=hdrs)
    assert cve_res.status_code == 200, cve_res.text
    assert cve_res.json()["source_name"] == "OSV.dev"
    assert "Simulated OSV advisory summary" in (cve_res.json()["summary"] or "")
