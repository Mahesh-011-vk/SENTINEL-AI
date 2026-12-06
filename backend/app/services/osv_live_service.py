import hashlib
from typing import Any, Dict, List
import httpx

from app.core.redactor import SecretRedactor
from app.core.ssrf import SSRFValidationError, TargetSecurityValidator
from app.models.finding import FindingCategory, FindingSeverity
from app.models.intelligence import AssetComponent
from app.scanners.base import NormalizedFindingData


OSV_ECOSYSTEM_MAP = {
    "pypi": "PyPI",
    "npm": "npm",
    "golang": "Go",
    "go": "Go",
    "cargo": "crates.io",
    "maven": "Maven",
}


class OsvLiveApiService:
    """
    Lightweight, zero-CLI, free public OSV.dev batch CVE lookup for discovered packages.
    Ensures dependency vulnerability detection works accurately even in hosted containers
    or Vercel/Railway workers where `osv-scanner` CLI is not preinstalled.
    """

    OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
    OSV_VULN_URL = "https://api.osv.dev/v1/vulns"

    @classmethod
    def check_components(cls, components: List[AssetComponent], timeout_seconds: float = 6.0) -> Dict[str, Any]:
        queries: List[Dict[str, Any]] = []
        matched_comps: List[AssetComponent] = []

        for comp in components:
            if comp.component_type not in ("PACKAGE", "AI_SDK") or not comp.version:
                continue
            eco = OSV_ECOSYSTEM_MAP.get((comp.ecosystem or "").lower())
            if not eco:
                continue
            # Strip operators like ==, >=, ^, ~ if raw version preserved
            ver_clean = comp.version.lstrip("=<>^~v ").split(",")[0].strip()
            if not ver_clean or "*" in ver_clean:
                continue
            queries.append({"version": ver_clean, "package": {"name": comp.name, "ecosystem": eco}})
            matched_comps.append(comp)
            if len(queries) >= 60:
                break

        if not queries:
            return {"queried": 0, "status": "NO_VERSIONED_PACKAGES", "findings": []}

        try:
            TargetSecurityValidator.resolve_and_validate(cls.OSV_BATCH_URL)
            with httpx.Client(timeout=timeout_seconds, trust_env=False) as client:
                resp = client.post(cls.OSV_BATCH_URL, json={"queries": queries})
                resp.raise_for_status()
                batch = resp.json()
        except (SSRFValidationError, Exception) as exc:
            return {"queried": 0, "status": f"UNAVAILABLE ({str(exc)[:120]})", "findings": []}

        results = batch.get("results", [])
        findings: List[NormalizedFindingData] = []
        for idx, res_entry in enumerate(results):
            vulns = res_entry.get("vulns") or []
            if not vulns:
                continue
            comp = matched_comps[idx]
            for v_stub in vulns[:3]:
                vuln_id = str(v_stub.get("id") or "OSV-UNKNOWN")
                fp = hashlib.sha256(f"OSV_API:{vuln_id}:{comp.name}:{comp.version}".encode()).hexdigest()
                findings.append(
                    NormalizedFindingData(
                        fingerprint=fp,
                        title=f"Known Dependency Vulnerability: {comp.name}=={comp.version} ({vuln_id})",
                        description=f"Package '{comp.name}' version '{comp.version}' ({comp.ecosystem}) matches advisory {vuln_id} in OSV.dev.",
                        category=FindingCategory.SCA,
                        scanner_name="OSV_LIVE_API",
                        scanner_rule_id=vuln_id,
                        cwe_id="CWE-1395",
                        severity=FindingSeverity.HIGH,
                        cvss_score=7.5,
                        evidence_type="DEPENDENCY_PATH",
                        file_path=comp.source_file or "dependency-manifest",
                        start_line=1,
                        end_line=1,
                        detection_method="OSV_API",
                        validation_status="CONFIRMED",
                        confidence="HIGH",
                        remediation_guidance=f"Upgrade '{comp.name}' beyond vulnerable version '{comp.version}' per https://osv.dev/vulnerability/{vuln_id}.",
                        references=[f"https://osv.dev/vulnerability/{vuln_id}"],
                        sanitized_evidence=SecretRedactor.redact(f"{comp.ecosystem}:{comp.name}=={comp.version} -> {vuln_id} ({comp.source_file})"),
                    )
                )

        return {"queried": len(queries), "status": "SUCCESS", "findings": findings}
