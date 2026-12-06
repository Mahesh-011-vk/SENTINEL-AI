from typing import Any, Dict, List
from app.models.finding import Finding, FindingSeverity, FindingStatus


class InspectionInsightsService:
    """
    Computes executive, easy-to-understand accuracy ratings, time-lapse telemetry,
    hacking-risk & active alert posture, production architecture recommendations,
    and tailored security test cases for any inspected application.
    """

    @staticmethod
    def compute_accuracy_rating(
        input_kind: str,
        tested_scanners: List[str],
        skipped_scanners: List[Dict[str, str]],
        osv_live_status: str,
        app_model: Dict[str, Any],
    ) -> Dict[str, Any]:
        score = 0.0
        signals: List[str] = []

        if input_kind in ("GITHUB_REPO", "FILE_UPLOAD"):
            score += 35.0
            signals.append("Full source/artifact tree analyzed directly (+35%)")
            if "ARCH_ANALYZER" in tested_scanners:
                score += 20.0
                signals.append("Python AST + Frontend/Backend/Workflow engine executed (+20%)")
            if osv_live_status == "SUCCESS" or "OSV_SCANNER" in tested_scanners:
                score += 20.0
                signals.append("Dependency CVE verification completed (+20%)")
            elif osv_live_status == "NO_VERSIONED_PACKAGES":
                score += 10.0
                signals.append("Dependency check ready; no pinned package versions found (+10%)")
            native_hits = sum(
                1 for s in ("IAC_AUDIT", "AI_SECURITY_AUDIT", "IAM_AUDIT", "CLOUD_INFRA_AUDIT", "DATABASE_AUDIT", "MOBILE_AUDIT")
                if s in tested_scanners
            )
            if native_hits > 0:
                bonus = min(15.0, native_hits * 3.0)
                score += bonus
                signals.append(f"{native_hits} native security division engines ran (+{int(bonus)}%)")
            cli_hits = sum(1 for s in ("SEMGREP", "GITLEAKS", "OSV_SCANNER") if s in tested_scanners)
            if cli_hits > 0:
                score += min(10.0, cli_hits * 3.5)
                signals.append(f"{cli_hits} external CLI binary scanners active")
        else:
            # Public passive website URL assessment
            score += 42.0
            signals.append("External HTTPS/TLS, HTTP headers, DNS & cookie checks executed (+42%)")
            if app_model.get("frontend", {}).get("observable"):
                score += 12.0
                signals.append("Public client technology fingerprint observed (+12%)")
            signals.append("Private server code & authenticated routes inaccessible via public URL (caps passive accuracy at 54%)")

        pct = round(min(98.0, max(20.0, score)), 1)
        label = "High Precision" if pct >= 80 else ("Moderate Precision" if pct >= 60 else "Passive External Only")
        return {
            "accuracy_rating_pct": pct,
            "accuracy_label": label,
            "signals": signals,
            "skipped_binary_count": len(skipped_scanners),
        }

    @staticmethod
    def compute_hacking_risk(
        input_kind: str,
        findings: List[Finding],
        app_model: Dict[str, Any],
    ) -> Dict[str, Any]:
        active = [
            f for f in findings
            if f.status in (FindingStatus.OPEN, FindingStatus.TRIAGED, FindingStatus.REOPENED, FindingStatus.REMEDIATION_IN_PROGRESS)
        ]
        crit = [f for f in active if f.original_severity == FindingSeverity.CRITICAL]
        high = [f for f in active if f.original_severity == FindingSeverity.HIGH]
        med = [f for f in active if f.original_severity == FindingSeverity.MEDIUM]
        secrets = [f for f in active if f.category.value == "SECRET"]

        raw_risk = 10.0
        raw_risk += len(crit) * 35.0
        raw_risk += len(high) * 18.0
        raw_risk += len(med) * 7.0
        raw_risk += len(secrets) * 20.0
        if input_kind == "URL":
            raw_risk += 10.0  # directly internet-facing
        hack_pct = round(min(99.0, max(5.0, raw_risk)), 1)

        if hack_pct >= 75.0 or crit:
            level = "CRITICAL"
            summary = "High risk of compromise if exposed to untrusted traffic; fix critical issues immediately."
        elif hack_pct >= 50.0 or len(high) >= 2:
            level = "ELEVATED"
            summary = "Elevated security exposure with high-severity weaknesses requiring prioritized patching."
        elif hack_pct >= 25.0 or med:
            level = "MODERATE"
            summary = "Moderate exposure; address configuration and medium-priority weaknesses."
        else:
            level = "LOW"
            summary = "Low observed breach risk across executed checks (maintain continuous monitoring)."

        alerts: List[Dict[str, str]] = []
        for f in sorted(crit + high + secrets, key=lambda x: x.internal_risk_score, reverse=True)[:5]:
            alerts.append({
                "severity": f.internal_risk_level.value,
                "title": f.title,
                "location": f.affected_url or (f.evidence[0].file_path if f.evidence else "Target"),
                "why_urgent": f.business_impact or f.risk_rationale or "Directly exploitable or high-leverage weakness.",
            })

        # Production-level architectural hardening blueprint tailored to discovered stack
        arch_recs: List[Dict[str, str]] = [
            {
                "layer": "Edge & API Gateway",
                "recommendation": "Terminate TLS 1.3 via Cloudflare/CDN WAF with strict rate limiting and CSP/HSTS headers.",
            },
            {
                "layer": "Compute & Containers",
                "recommendation": "Run services as non-root UID, drop Linux capabilities, mount read-only rootfs, and block private metadata egress.",
            },
        ]
        if app_model.get("databases"):
            arch_recs.append({
                "layer": "Database Tier",
                "recommendation": "Enforce TLS (`sslmode=require`), parameterized queries only, and PostgreSQL Row-Level Security (RLS) per tenant.",
            })
        if any("AI" in svc or "OpenAI" in svc or "Claude" in svc for svc in app_model.get("external_services", [])):
            arch_recs.append({
                "layer": "AI / LLM Guardrails",
                "recommendation": "Validate prompts/outputs, enforce tenant ACL filters on RAG vector queries, and avoid tool execution without approval.",
            })

        return {
            "hack_risk_pct": hack_pct,
            "hack_risk_level": level,
            "summary": summary,
            "alerts_count": len(alerts),
            "security_alerts": alerts,
            "production_architecture_hardening": arch_recs,
        }

    @staticmethod
    def generate_test_cases(
        submitted_input: str,
        input_kind: str,
        findings: List[Finding],
        app_model: Dict[str, Any],
    ) -> List[Dict[str, str]]:
        cases: List[Dict[str, str]] = []
        active = [f for f in findings if f.status != FindingStatus.VERIFIED_RESOLVED]

        for f in active[:4]:
            rule = (f.scanner_rule_id or "").lower()
            loc = f.affected_url or (f.evidence[0].file_path if f.evidence else submitted_input)
            if "sqli" in rule:
                cases.append({
                    "id": f"TC-SQLI-{f.id[:6].upper()}",
                    "title": f"Verify Parameterized SQL Protection at {loc}",
                    "type": "Security Regression Test (pytest)",
                    "target": loc,
                    "snippet": (
                        "def test_sql_injection_blocked(client):\n"
                        "    res = client.get('/api/endpoint', params={'q': \"' OR 1=1 --\"})\n"
                        "    assert res.status_code in (200, 400, 422)\n"
                        "    # Verify payload is treated as literal string, never altering query syntax"
                    ),
                })
            elif "root" in rule or "docker" in rule:
                cases.append({
                    "id": f"TC-CONT-{f.id[:6].upper()}",
                    "title": "Verify Container Drops Root Privileges",
                    "type": "Container Hardening Check",
                    "target": loc,
                    "snippet": "docker run --rm <image> id -u  # Expected: non-zero UID (e.g. 1000), never 0",
                })
            elif "xss" in rule:
                cases.append({
                    "id": f"TC-XSS-{f.id[:6].upper()}",
                    "title": f"Verify XSS Output Escaping at {loc}",
                    "type": "DOM / Reflected XSS Check",
                    "target": loc,
                    "snippet": "payload = '<img src=x onerror=alert(1)>'  # Assert HTML output escapes '<' to '&lt;'",
                })
            elif "workflow." in rule or "auth" in rule:
                cases.append({
                    "id": f"TC-AUTH-{f.id[:6].upper()}",
                    "title": f"Verify Unauthenticated Requests Rejected on {loc}",
                    "type": "Authorization Negative Test",
                    "target": loc,
                    "snippet": "res = client.post('/admin/action')  # Without Bearer token -> assert res.status_code in (401, 403)",
                })
            else:
                cases.append({
                    "id": f"TC-GEN-{f.id[:6].upper()}",
                    "title": f"Regression Check: {f.title[:60]}",
                    "type": "Deterministic Rule Verification",
                    "target": loc,
                    "snippet": f"Re-run SentinelAI against {loc} and verify rule '{f.scanner_rule_id}' returns 0 matches.",
                })

        # Add general app security test case if website or APIs present
        if input_kind == "URL" or app_model.get("apis"):
            cases.append({
                "id": "TC-HEADERS-01",
                "title": "Verify Security Response Headers & HTTPS Upgrade",
                "type": "HTTP Hardening Check (curl)",
                "target": submitted_input,
                "snippet": f"curl -sI {submitted_input} | grep -iE 'strict-transport|content-security-policy|x-content-type-options'",
            })

        return cases[:6]
