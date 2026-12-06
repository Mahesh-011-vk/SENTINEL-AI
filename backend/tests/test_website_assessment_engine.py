import json

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.config import settings
from app.core.crypto import decrypt_credentials_payload, encrypt_credentials_payload
from app.core.ssrf import SSRFValidationError, TargetSecurityValidator
from app.models.finding import Finding
from app.models.project import Project
from app.models.user import User
from app.models.website_assessment import OwnershipVerificationStatus, WebsiteAssessment
from app.scanners.nuclei_adapter import NucleiAdapter
from app.scanners.testssl_nmap_adapter import NmapAdapter
from app.services.ownership_verification import OwnershipVerificationService


def test_url_normalization_ssrf_private_ip_and_dns_rebinding_protection(monkeypatch):
    # 1. Invalid scheme & malformed URL rejection
    with pytest.raises(SSRFValidationError):
        TargetSecurityValidator.normalize_website_url("ftp://example.com/test")
    with pytest.raises(SSRFValidationError):
        TargetSecurityValidator.normalize_website_url("not-a-url")
    with pytest.raises(SSRFValidationError):
        TargetSecurityValidator.normalize_website_url("https://user:pass@example.com/")

    norm, origin, host = TargetSecurityValidator.normalize_website_url("HTTPS://Example.COM:443/app")
    assert origin == "https://example.com"
    assert host == "example.com"
    assert norm == "https://example.com/app"

    # 2. Private IP / Loopback / Metadata blocked
    prev_local = settings.ALLOW_LOCAL_TARGETS
    settings.ALLOW_LOCAL_TARGETS = False
    try:
        with pytest.raises(SSRFValidationError):
            TargetSecurityValidator.resolve_and_validate("http://127.0.0.1:8080/")
        with pytest.raises(SSRFValidationError):
            TargetSecurityValidator.resolve_and_validate("http://10.0.0.5/")
        with pytest.raises(SSRFValidationError):
            TargetSecurityValidator.resolve_and_validate("http://169.254.169.254/latest/meta-data/")

        # 3. DNS rebinding protection: 1st resolution returns public IP, 2nd resolution flips to private IP!
        calls = {"count": 0}

        def rebinding_getaddrinfo(hostname, port, **kwargs):
            calls["count"] += 1
            ip = "93.184.216.34" if calls["count"] == 1 else "127.0.0.1"
            return [(2, 1, 6, "", (ip, port))]

        monkeypatch.setattr("socket.getaddrinfo", rebinding_getaddrinfo)
        with pytest.raises(SSRFValidationError, match="loopback"):
            TargetSecurityValidator.safe_http_get("https://rebind.example.com/start")
    finally:
        settings.ALLOW_LOCAL_TARGETS = prev_local


def test_credentials_encryption_roundtrip_and_parsers():
    creds = {"bearer_token": "secret-test-jwt-value", "cookies": {"sid": "abc"}}
    blob = encrypt_credentials_payload(creds)
    assert blob and blob.startswith("v1:")
    assert "secret-test-jwt-value" not in blob
    assert decrypt_credentials_payload(blob) == creds
    assert decrypt_credentials_payload(blob[:-2] + "ZZ") is None

    nuclei_findings = NucleiAdapter.parse_nuclei_jsonl(
        json.dumps(
            {
                "template-id": "exposed-panel",
                "matched-at": "https://example.com/admin",
                "matcher-status": True,
                "info": {
                    "name": "Exposed Admin Console",
                    "severity": "medium",
                    "classification": {"cwe-id": ["CWE-284"]},
                },
            }
        ),
        "https://example.com",
    )
    assert len(nuclei_findings) == 1
    assert nuclei_findings[0].cwe_id == "CWE-284"
    assert nuclei_findings[0].validation_status == "CONFIRMED"

    nmap_xml = """<nmaprun><host><ports><port protocol="tcp" portid="8080"><state state="open"/><service name="http-proxy"/></port></ports></host></nmaprun>"""
    nmap_findings = NmapAdapter.parse_nmap_xml(nmap_xml, "example.com", "https://example.com")
    assert len(nmap_findings) == 1
    assert "8080" in nmap_findings[0].title


def test_public_passive_and_authorized_end_to_end_lifecycle(
    client: TestClient,
    db: Session,
    tenant_alpha,
    tenant_beta,
    engineer_user: User,
    engineer_token: str,
    beta_token: str,
    monkeypatch,
):
    base_url = "https://shop.example-target.com"
    state = {"vulnerable": True, "verify_token": "unset"}

    def public_dns(hostname, port, **kwargs):
        if "127.0.0.1" in hostname or "localhost" in hostname:
            return [(2, 1, 6, "", ("127.0.0.1", port))]
        return [(2, 1, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("socket.getaddrinfo", public_dns)
    monkeypatch.setattr(OwnershipVerificationService, "resolve_dns_txt", staticmethod(lambda fqdn: []))

    def fake_dispatch(method: str, url: str, headers=None) -> httpx.Response:
        req = httpx.Request(method, url, headers=headers or {})
        if url.endswith("/.well-known/sentinelai-verification.txt"):
            return httpx.Response(200, text=state["verify_token"], request=req)
        if url.endswith("/robots.txt"):
            return httpx.Response(200, text="User-agent: *\nDisallow: /admin-secret\n", request=req)
        if url.endswith("/.well-known/security.txt"):
            return httpx.Response(404, text="not found", request=req)
        if url.endswith("/.env") or url.endswith("/.git/HEAD"):
            return httpx.Response(404, text="not found", request=req)
        if "q=" in url:
            body = "<html><body>Search: sntl<rxss>9f</body></html>" if state["vulnerable"] else "<html><body>escaped</body></html>"
            return httpx.Response(200, headers={"Content-Type": "text/html"}, text=body, request=req)
        if "next=" in url:
            return httpx.Response(200, headers={"Content-Type": "text/html"}, text="ok", request=req)

        resp_headers = {"Content-Type": "text/html"}
        if state["vulnerable"]:
            resp_headers["X-Powered-By"] = "Express 4.18.2"
            if headers and headers.get("Origin"):
                resp_headers["Access-Control-Allow-Origin"] = headers["Origin"]
                resp_headers["Access-Control-Allow-Credentials"] = "true"
            body = '<html><body><form method="POST" action="/update"><input name="x"/></form></body></html>'
        else:
            resp_headers.update({
                "Strict-Transport-Security": "max-age=31536000",
                "Content-Security-Policy": "default-src 'self'",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
            })
            body = "<html><body>Hardened</body></html>"
        return httpx.Response(200, headers=resp_headers, text=body, request=req)

    orig_get = httpx.Client.get
    orig_request = httpx.Client.request

    def guarded_get(self, url, **kw):
        if "shop.example-target.com" in str(url):
            return fake_dispatch("GET", str(url), kw.get("headers"))
        return orig_get(self, url, **kw)

    def guarded_request(self, method, url, **kw):
        if "shop.example-target.com" in str(url):
            return fake_dispatch(method, str(url), kw.get("headers"))
        return orig_request(self, method, url, **kw)

    monkeypatch.setattr(httpx.Client, "get", guarded_get)
    monkeypatch.setattr(httpx.Client, "request", guarded_request)

    proj = Project(tenant_id=tenant_alpha.id, name="Website Engine Project")
    db.add(proj)
    db.commit()
    db.refresh(proj)

    hdrs = {"Authorization": f"Bearer {engineer_token}"}
    beta_hdrs = {"Authorization": f"Bearer {beta_token}"}

    # 1. Reject invalid URL cleanly
    bad_url_res = client.post(
        "/api/v1/websites/assessments",
        json={"project_id": proj.id, "url": "javascript:alert(1)", "assessment_type": "PUBLIC_PASSIVE"},
        headers=hdrs,
    )
    assert bad_url_res.status_code == 400

    # 2. Public mode cannot run STANDARD or ADVANCED scan profile
    forbidden_std = client.post(
        "/api/v1/websites/assessments",
        json={
            "project_id": proj.id,
            "url": base_url,
            "assessment_type": "PUBLIC_PASSIVE",
            "scan_profile": "STANDARD",
        },
        headers=hdrs,
    )
    assert forbidden_std.status_code == 403

    # 3. Public PASSIVE website assessment succeeds & marks findings POTENTIAL / PASSIVE
    passive_res = client.post(
        "/api/v1/websites/assessments",
        json={
            "project_id": proj.id,
            "url": base_url,
            "display_name": "Public Site Under Test",
            "assessment_type": "PUBLIC_PASSIVE",
            "scan_profile": "PASSIVE",
        },
        headers=hdrs,
    )
    assert passive_res.status_code == 201
    passive_data = passive_res.json()
    assert passive_data["scan_status"] == "COMPLETED"
    assert passive_data["authorization_state"] == "UNVERIFIED_PUBLIC"
    assert len(passive_data["category_matrix_json"]) == 16
    assert any(f["detection_method"] == "PASSIVE" for f in passive_data["findings"])
    assert all(f["validation_status"] == "POTENTIAL" for f in passive_data["findings"])
    not_tested_cats = {c["category"] for c in passive_data["category_matrix_json"] if c["status"] == "NOT_TESTED"}
    assert "Injection Risks" in not_tested_cats
    assert "Dependency Vulnerabilities" in not_tested_cats

    # 4. Checkbox declaration alone MUST NOT allow STANDARD active DAST
    checkbox_only = client.post(
        "/api/v1/websites/assessments",
        json={
            "project_id": proj.id,
            "url": base_url,
            "assessment_type": "AUTHORIZED",
            "scan_profile": "STANDARD",
            "ownership_declaration_confirmed": True,
        },
        headers=hdrs,
    )
    assert checkbox_only.status_code == 403

    # 5. Ownership Verification via HTTP .well-known AND DNS TXT
    target_id = passive_data["website_target_id"]
    chal_res = client.post(
        f"/api/v1/websites/targets/{target_id}/ownership/challenge",
        json={"verification_method": "HTTP_WELL_KNOWN"},
        headers=hdrs,
    )
    assert chal_res.status_code == 201
    chal = chal_res.json()
    state["verify_token"] = chal["challenge_token"]

    ver_res = client.post(
        f"/api/v1/websites/targets/{target_id}/ownership/verify?verification_id={chal['id']}",
        headers=hdrs,
    )
    assert ver_res.status_code == 200
    assert ver_res.json()["status"] == OwnershipVerificationStatus.VERIFIED.value

    dns_chal = client.post(
        f"/api/v1/websites/targets/{target_id}/ownership/challenge",
        json={"verification_method": "DNS_TXT"},
        headers=hdrs,
    ).json()
    monkeypatch.setattr(
        OwnershipVerificationService,
        "resolve_dns_txt",
        staticmethod(lambda fqdn: [dns_chal["challenge_token"]]),
    )
    dns_ver = client.post(
        f"/api/v1/websites/targets/{target_id}/ownership/verify?verification_id={dns_chal['id']}",
        headers=hdrs,
    )
    assert dns_ver.status_code == 200
    assert dns_ver.json()["status"] == "VERIFIED"

    # 6. Out-of-scope domain rejection
    oos_res = client.post(
        "/api/v1/websites/assessments",
        json={
            "project_id": proj.id,
            "url": base_url,
            "assessment_type": "AUTHORIZED",
            "scan_profile": "STANDARD",
            "allowed_domains": ["unrelated-thirdparty.com"],
        },
        headers=hdrs,
    )
    assert oos_res.status_code == 403

    # 7. Authorized STANDARD DAST with encrypted write-only test credentials
    auth_res = client.post(
        "/api/v1/websites/assessments",
        json={
            "project_id": proj.id,
            "url": base_url,
            "assessment_type": "AUTHORIZED",
            "scan_profile": "STANDARD",
            "verification_id": chal["id"],
            "in_scope_paths": ["/"],
            "excluded_paths": ["/logout"],
            "rate_limit_rps": 5.0,
            "max_pages": 5,
            "test_credentials": {"bearer_token": "super-secret-sandbox-token"},
        },
        headers=hdrs,
    )
    assert auth_res.status_code == 201
    auth_data = auth_res.json()
    assert auth_data["authorization_state"] == "OWNERSHIP_VERIFIED"
    assert "super-secret-sandbox-token" not in json.dumps(auth_data)
    titles = {f["title"] for f in auth_data["findings"]}
    assert any("Reflected Cross-Site Scripting" in t for t in titles)
    assert any("CORS Policy Reflects" in t for t in titles)
    assert any("Missing Visible Anti-CSRF Token" in t for t in titles)

    # Deduplication check
    pre_count = db.query(Finding).filter(Finding.project_id == proj.id).count()
    reassess_res = client.post(f"/api/v1/websites/assessments/{auth_data['id']}/reassess", headers=hdrs)
    assert reassess_res.status_code == 200
    assert db.query(Finding).filter(Finding.project_id == proj.id).count() == pre_count

    # 8. Report Generation (JSON + PDF) with zero secret leak
    json_rep = client.get(f"/api/v1/websites/assessments/{auth_data['id']}/report?format=json", headers=hdrs)
    assert json_rep.status_code == 200
    rep_body = json_rep.json()
    assert "A_assessment_summary" in rep_body
    assert "C_security_categories" in rep_body
    assert "super-secret-sandbox-token" not in json.dumps(rep_body)

    pdf_rep = client.get(f"/api/v1/websites/assessments/{auth_data['id']}/report?format=pdf", headers=hdrs)
    assert pdf_rep.status_code == 200
    assert pdf_rep.headers["content-type"] == "application/pdf"
    assert pdf_rep.content.startswith(b"%PDF")

    # 9. Cross-tenant isolation enforcement
    assert client.get(f"/api/v1/websites/assessments/{auth_data['id']}", headers=beta_hdrs).status_code == 403
    assert client.post(f"/api/v1/websites/assessments/{auth_data['id']}/kill", headers=beta_hdrs).status_code == 403

    # 10. Emergency kill switch cancels assessment
    kill_res = client.post(f"/api/v1/websites/assessments/{auth_data['id']}/kill", headers=hdrs)
    assert kill_res.status_code == 200
    assert kill_res.json()["kill_switched"] is True
    db_assess = db.query(WebsiteAssessment).filter(WebsiteAssessment.id == auth_data["id"]).first()
    assert db_assess and db_assess.kill_switched is True

    # 11. Fix verification through subsequent assessment after remediation
    state["vulnerable"] = False
    fixed_res = client.post(f"/api/v1/websites/assessments/{auth_data['id']}/reassess", headers=hdrs)
    assert fixed_res.status_code == 200
    xss_finding = next(f for f in auth_data["findings"] if "XSS" in f["title"])
    ver_fix = client.post(
        f"/api/v1/findings/{xss_finding['id']}/verify?verification_scan_id={fixed_res.json()['scan_job_id']}",
        headers=hdrs,
    )
    assert ver_fix.status_code == 200
    assert ver_fix.json()["outcome"] == "VERIFIED_RESOLVED"
