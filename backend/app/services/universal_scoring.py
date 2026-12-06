from typing import Any, Dict, List, Optional, Set
from app.models.finding import Finding, FindingCategory, FindingSeverity, FindingStatus


class UniversalScoringService:
    """
    Transparent, deterministic 0-100 multi-domain posture scoring engine
    plus 7-part 'What Needs to Be Done?' & 4-tier smart action plan builder.

    Never scores uninspected domains as 100 (secure); uninspected domains stay None ('Not Inspected').
    """

    DOMAIN_KEYS = (
        "frontend",
        "backend",
        "api",
        "authentication",
        "dependency",
        "infrastructure",
        "data",
        "workflow",
    )

    SEVERITY_PENALTIES = {
        FindingSeverity.CRITICAL: 30.0,
        FindingSeverity.HIGH: 18.0,
        FindingSeverity.MEDIUM: 9.0,
        FindingSeverity.LOW: 3.0,
        FindingSeverity.INFO: 1.0,
    }

    @classmethod
    def _classify_domain(cls, finding: Finding) -> str:
        rule = (finding.scanner_rule_id or "").lower()
        title = (finding.title or "").lower()
        scanner = (finding.scanner_name or "").lower()
        if finding.category == FindingCategory.SCA or any(k in rule for k in ("osv", "cve", "pip-audit")):
            return "dependency"
        if rule.startswith("frontend.") or any(k in rule for k in ("xss", "csp", "x-frame", "x-content-type", "web.passive.missing-")):
            return "frontend"
        if "workflow." in rule:
            return "workflow"
        if any(k in rule or k in title for k in ("api", "graphql", "openapi", "cors", "bola", "bfla")):
            return "api"
        if any(k in rule or k in title or k in scanner for k in ("iam", "auth", "jwt", "cookie", "session", "oauth")):
            return "authentication"
        if any(k in rule or k in scanner for k in ("iac.", "cloud.", "tls", "ssl", "nmap", "docker", "terraform", "kube")):
            return "infrastructure"
        if finding.category == FindingCategory.SECRET or any(k in rule or k in title for k in ("sqli", "database", "db.", "storage", "robots", "secret")):
            return "data"
        return "backend"

    @classmethod
    def compute_scores(
        cls,
        findings: List[Finding],
        inspected_domains: Set[str],
    ) -> Dict[str, Any]:
        active = [
            f for f in findings
            if f.status in (
                FindingStatus.OPEN,
                FindingStatus.TRIAGED,
                FindingStatus.REOPENED,
                FindingStatus.REMEDIATION_IN_PROGRESS,
                FindingStatus.RESOLVED_VERIFICATION_PENDING,
            )
        ]

        domain_findings: Dict[str, List[Finding]] = {k: [] for k in cls.DOMAIN_KEYS}
        for f in active:
            dom = cls._classify_domain(f)
            domain_findings[dom].append(f)

        domain_scores: Dict[str, Optional[float]] = {}
        for dom in cls.DOMAIN_KEYS:
            if dom not in inspected_domains:
                domain_scores[dom] = None
                continue
            score = 100.0
            for f in domain_findings[dom]:
                base_pen = cls.SEVERITY_PENALTIES.get(f.original_severity, 5.0)
                if f.validation_status == "POTENTIAL":
                    base_pen *= 0.6
                score -= base_pen
            domain_scores[dom] = round(max(0.0, score), 1)

        inspected_values = [v for v in domain_scores.values() if v is not None]
        coverage_pct = round((len(inspected_values) / len(cls.DOMAIN_KEYS)) * 100.0, 1)
        if inspected_values:
            raw_overall = sum(inspected_values) / len(inspected_values)
            # Partial inspection cap prevents treating partial URL checks as 100/100 verified secure
            overall_score = round(min(raw_overall, 88.0 if coverage_pct < 60.0 else 100.0), 1)
        else:
            overall_score = 0.0

        if overall_score >= 90:
            rating = "Strong observed security posture"
        elif overall_score >= 75:
            rating = "Good, with improvements needed"
        elif overall_score >= 50:
            rating = "Moderate risk"
        elif overall_score >= 25:
            rating = "Weak security posture"
        else:
            rating = "Critical security condition"

        confidence = "HIGH" if coverage_pct >= 75.0 else ("MEDIUM" if coverage_pct >= 37.5 else "LOW")

        return {
            "overall_score": overall_score,
            "posture_rating": rating,
            "frontend_score": domain_scores["frontend"],
            "backend_score": domain_scores["backend"],
            "api_score": domain_scores["api"],
            "authentication_score": domain_scores["authentication"],
            "dependency_score": domain_scores["dependency"],
            "infrastructure_score": domain_scores["infrastructure"],
            "data_score": domain_scores["data"],
            "workflow_score": domain_scores["workflow"],
            "coverage_percentage": coverage_pct,
            "confidence_level": confidence,
            "inspected_domains": sorted(inspected_domains),
            "uninspected_domains": sorted(set(cls.DOMAIN_KEYS) - inspected_domains),
            "counts": {
                "total": len(active),
                "critical": sum(1 for f in active if f.original_severity == FindingSeverity.CRITICAL),
                "high": sum(1 for f in active if f.original_severity == FindingSeverity.HIGH),
                "medium": sum(1 for f in active if f.original_severity == FindingSeverity.MEDIUM),
                "low": sum(1 for f in active if f.original_severity == FindingSeverity.LOW),
                "info": sum(1 for f in active if f.original_severity == FindingSeverity.INFO),
            },
            "scoring_formula": (
                "Each inspected domain starts at 100.0 minus deterministic severity deductions "
                "(CRITICAL -30, HIGH -18, MEDIUM -9, LOW -3, INFO -1; POTENTIAL scaled 0.6x). "
                "Uninspected domains remain null (Not Inspected)."
            ),
        }

    @classmethod
    def build_guidance_for_finding(cls, f: Finding) -> Dict[str, Any]:
        ev = f.evidence[0] if f.evidence else None
        location = (
            f"{ev.file_path}:{ev.start_line}" if ev and ev.file_path and ev.start_line else (f.affected_url or "Detected target")
        )
        rule = (f.scanner_rule_id or "").lower()

        # Smart Action Classification (A, B, C, D)
        if f.category == FindingCategory.SECRET or "iam." in rule or "cloud." in rule or "tls" in rule:
            tier = "C_MANUAL_ACTION_REQUIRED"
            tier_label = "Manual Action Required"
            role = "Security Admin / Infrastructure Owner"
            complexity = "Medium"
        elif "workflow." in rule or "business" in rule:
            tier = "D_SECURITY_EXPERT_REVIEW"
            tier_label = "Security Expert Review Required"
            role = "AppSec Architect + Backend Engineer"
            complexity = "High"
        elif "missing-" in rule or "banner" in rule or f.category == FindingCategory.SCA:
            tier = "A_FIX_AUTOMATICALLY_LOW_RISK"
            tier_label = "Low-Risk Configuration / Dependency Fix"
            role = "DevOps / Backend Engineer"
            complexity = "Low"
        else:
            tier = "B_PREPARE_PATCH_FOR_APPROVAL"
            tier_label = "Prepare Code Patch for Approval"
            role = "Application Engineer + Security Reviewer"
            complexity = "Medium"

        guidance_fix = f.remediation_guidance or "Apply secure coding / least-privilege configuration and validate all untrusted inputs."
        execute_steps = [guidance_fix]
        if f.category == FindingCategory.SECRET:
            execute_steps = [
                "Revoke and rotate the exposed credential at the upstream provider immediately.",
                "Remove hardcoded secret from source/history and inject via secret manager.",
            ]
        elif f.category == FindingCategory.SCA:
            execute_steps = [
                "Upgrade the affected dependency version cleanly in your package manifest/lockfile.",
                "Run automated tests to ensure compatibility before deploying.",
            ]
        elif "missing-" in rule:
            execute_steps = [
                "Add the missing security response header at your CDN, reverse proxy, or web framework middleware.",
            ]

        return {
            "finding_id": f.id,
            "title": f.title,
            "priority": f.internal_risk_level.value,
            "risk_score": f.internal_risk_score,
            "validation_status": f.validation_status or "DETECTED",
            "smart_action_tier": tier,
            "smart_action_label": tier_label,
            "required_role": role,
            "estimated_complexity": complexity,
            "what_is_problem": f.description,
            "where_is_problem": location,
            "why_it_matters": f.business_impact or f.risk_rationale or "Increases likelihood of unauthorized access or data exposure.",
            "how_to_fix": guidance_fix,
            "what_to_execute": execute_steps,
            "how_to_verify": (
                f"Re-run SentinelAI inspection after applying changes; confirm scanner '{f.scanner_name}' "
                f"completes cleanly and rule '{f.scanner_rule_id}' no longer triggers."
            ),
            "if_not_fixed": (
                f"Unresolved {f.internal_risk_level.value} weakness ({f.cwe_id or f.scanner_rule_id}) "
                "remains exposed to exploitation or compliance gate failure."
            ),
        }

    @classmethod
    def build_action_plan(cls, findings: List[Finding]) -> Dict[str, Any]:
        active = [
            f for f in findings
            if f.status in (FindingStatus.OPEN, FindingStatus.TRIAGED, FindingStatus.REOPENED, FindingStatus.REMEDIATION_IN_PROGRESS)
        ]
        sorted_findings = sorted(active, key=lambda x: x.internal_risk_score, reverse=True)
        items = [cls.build_guidance_for_finding(f) for f in sorted_findings]
        return {
            "immediate_actions": [i for i in items if i["priority"] == "CRITICAL"],
            "high_priority_actions": [i for i in items if i["priority"] == "HIGH"],
            "medium_priority_improvements": [i for i in items if i["priority"] == "MEDIUM"],
            "low_priority_improvements": [i for i in items if i["priority"] in ("LOW", "INFO")],
            "all_recommendations": items,
        }
