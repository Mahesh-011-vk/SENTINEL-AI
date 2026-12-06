import json
import shutil
import httpx
import pytest

from app.agents.llm_client import LLMClient
from app.agents.patch_sandbox import PatchVerificationSandbox
from app.config import settings
from app.core.ssrf import TargetSecurityValidator
from app.engines.ai_security import AISecurityAdapter
from app.engines.iam_security import IAMSecurityAdapter
from app.engines.web_security import WebActiveSecurityAdapter
from app.models.asset import Asset, AssetType, EnvironmentType, BusinessCriticality, AssetExposure
from app.models.finding import Finding, FindingCategory, FindingSeverity, FindingStatus
from app.models.project import Project
from app.models.remediation import RemediationRecord, PatchReviewStatus
from app.models.scan import ScanJob, ScanType, ScanStatus, ScannerExecutionStatus


def test_llm_client_routes_gemini_and_redacts_secrets(monkeypatch):
    monkeypatch.setattr(settings, "AI_PROVIDER", "gemini")
    monkeypatch.setattr(settings, "AI_API_KEY", "test-key-123")
    monkeypatch.setattr(settings, "AI_MODEL_NAME", "gemini-2.5-flash")

    captured = {}

    def fake_post(self, url, **kwargs):
        captured["url"] = url
        captured["body"] = kwargs.get("json")
        return httpx.Response(
            200,
            request=httpx.Request("POST", url),
            json={
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": json.dumps({
                                        "summary": "Use parameterized SQL.",
                                        "technical_root_cause": "CWE-89 f-string",
                                        "exploitability_assessment": "High",
                                        "remediation_guidance": "Bind :email parameter",
                                        "illustrative_patch_diff": None,
                                        "suggested_unit_tests": ["test_sqli_blocked"],
                                        "authoritative_references": ["https://cwe.mitre.org/data/definitions/89.html"],
                                    })
                                }
                            ]
                        }
                    }
                ]
            },
        )

    monkeypatch.setattr(httpx.Client, "post", fake_post)
    client = LLMClient()
    res = client.generate_remediation_explanation(
        finding_id="f-1",
        title="SQLi",
        category="SAST",
        cwe_id="CWE-89",
        scanner_rule_id="sqli",
        sanitized_snippet="AKIAIOSFODNN7EXAMPLE cursor.execute(f'SELECT {x}')",
    )
    assert "generativelanguage.googleapis.com" in captured["url"]
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(captured["body"])
    assert res.summary == "Use parameterized SQL."
    assert res.is_unverified_proposal is True


def test_ai_security_engine_owasp_llm_top10(tmp_path):
    ai_dir = tmp_path / "ai_agent"
    ai_dir.mkdir()
    (ai_dir / "agent.py").write_text(
        "import os\n"
        "from chromadb import Client\n"
        "def run_agent(user_q):\n"
        "    prompt = f'Answer this: {user_q}'\n"
        "    llm_output = call_llm(prompt)\n"
        "    eval(llm_output)\n"
        "    docs = vectorstore.similarity_search(user_q)\n"
        "def tool_exec(cmd):\n"
        "    os.system(cmd)\n",
        encoding="utf-8",
    )
    res = AISecurityAdapter().scan(str(ai_dir))
    assert res.status == ScannerExecutionStatus.SUCCESS
    rules = {f.scanner_rule_id for f in res.findings}
    assert "LLM01-PROMPT-INJECTION-INTERPOLATION" in rules
    assert "LLM05-IMPROPER-OUTPUT-HANDLING" in rules
    assert "LLM06-EXCESSIVE-AGENCY-SHELL" in rules
    assert "LLM08-RAG-MISSING-ISOLATION-FILTER" in rules


def test_iam_security_engine_static_and_live(tmp_path, monkeypatch):
    iam_dir = tmp_path / "iam_app"
    iam_dir.mkdir()
    (iam_dir / "auth.py").write_text(
        "import hashlib, jwt\n"
        "def verify(t): return jwt.decode(t, options={'verify_signature': False})\n"
        "def hash_pw(password): return hashlib.md5(password.encode()).hexdigest()\n"
        "allow_origins = ['*']\n"
        "allow_credentials = True\n",
        encoding="utf-8",
    )
    res = IAMSecurityAdapter().scan(str(iam_dir))
    assert res.status == ScannerExecutionStatus.SUCCESS
    rules = {f.scanner_rule_id for f in res.findings}
    assert "IAM-01-JWT-VERIFY-DISABLED" in rules
    assert "IAM-03-WEAK-PASSWORD-HASH" in rules
    assert "IAM-04-CORS-WILDCARD-CREDENTIALS" in rules


def test_web_active_probes_xss_redirect_and_exposed_env(monkeypatch):
    monkeypatch.setattr(
        TargetSecurityValidator,
        "resolve_and_validate",
        classmethod(lambda cls, u, **kw: ("app.example.com", "93.184.216.34")),
    )

    def fake_get(self, url, **kwargs):
        if "sntl" in url:
            return httpx.Response(200, headers={"Content-Type": "text/html"}, text="<html>Hello sntl<rxss>9f</html>")
        if "next=" in url:
            return httpx.Response(302, headers={"Location": "https://untrusted.sentinel-check.invalid/"})
        if url.endswith("/.env"):
            return httpx.Response(200, text="DB_PASSWORD=supersecretvalue123\n")
        return httpx.Response(404, text="not found")

    monkeypatch.setattr(httpx.Client, "get", fake_get)
    res = WebActiveSecurityAdapter().scan("https://app.example.com")
    assert res.status == ScannerExecutionStatus.SUCCESS
    rules = {f.scanner_rule_id for f in res.findings}
    assert "web.dast.reflected-xss-canary" in rules
    assert "web.dast.open-redirect" in rules
    assert "web.dast.exposed-env" in rules
    env_finding = next(f for f in res.findings if f.scanner_rule_id == "web.dast.exposed-env")
    assert "supersecretvalue123" not in env_finding.sanitized_evidence


def test_patch_verification_sandbox_requires_approval_and_verifies_fix(
    db, tenant_alpha, engineer_user, tmp_path
):
    if not shutil.which("git"):
        pytest.skip("git binary unavailable")

    repo = tmp_path / "vuln_repo"
    repo.mkdir()
    (repo / "auth.py").write_text(
        "import hashlib\n"
        "def hash_pw(password):\n"
        "    return hashlib.md5(password.encode()).hexdigest()\n",
        encoding="utf-8",
    )

    project = Project(tenant_id=tenant_alpha.id, name="Patch Sbx Proj")
    db.add(project)
    db.flush()
    asset = Asset(
        project_id=project.id, name="Auth", asset_type=AssetType.REPOSITORY,
        target_locator=str(repo), environment=EnvironmentType.PRODUCTION,
        business_criticality=BusinessCriticality.HIGH, exposure=AssetExposure.INTERNAL,
    )
    db.add(asset)
    db.flush()
    scan = ScanJob(project_id=project.id, asset_id=asset.id, triggered_by_id=engineer_user.id, scan_type=ScanType.SAST, status=ScanStatus.COMPLETED)
    db.add(scan)
    db.flush()

    finding = Finding(
        project_id=project.id, asset_id=asset.id, scan_job_id=scan.id,
        fingerprint="fp-iam-md5", title="Weak Password Hash", description="MD5",
        category=FindingCategory.SAST, scanner_name="IAM_AUDIT",
        scanner_rule_id="IAM-03-WEAK-PASSWORD-HASH", cwe_id="CWE-916",
        original_severity=FindingSeverity.HIGH, status=FindingStatus.OPEN,
        first_seen_at=scan.created_at, last_seen_at=scan.created_at,
    )
    db.add(finding)
    db.flush()

    patch = (
        "--- a/auth.py\n"
        "+++ b/auth.py\n"
        "@@ -1,3 +1,3 @@\n"
        "-import hashlib\n"
        "+import bcrypt\n"
        " def hash_pw(password):\n"
        "-    return hashlib.md5(password.encode()).hexdigest()\n"
        "+    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()\n"
    )
    rem = RemediationRecord(
        finding_id=finding.id,
        assigned_to_id=engineer_user.id,
        proposed_patch=patch,
        patch_review_status=PatchReviewStatus.PROPOSED,
    )
    db.add(rem)
    db.commit()

    # Unapproved patch cannot run in sandbox
    with pytest.raises(ValueError, match="APPROVED"):
        PatchVerificationSandbox.apply_and_verify(db, rem, engineer_user.id, str(repo))

    # Approve patch and verify resolution in isolated sandbox copy
    rem.patch_review_status = PatchReviewStatus.APPROVED
    db.commit()

    ver_rec = PatchVerificationSandbox.apply_and_verify(db, rem, engineer_user.id, str(repo), run_pytest=False)
    assert ver_rec.outcome.value == "VERIFIED_RESOLVED"
    assert finding.status == FindingStatus.VERIFIED_RESOLVED
    # Original repo remains untouched until human merges
    assert "hashlib.md5" in (repo / "auth.py").read_text(encoding="utf-8")
