import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set
import httpx
from sqlalchemy.orm import Session

from app.core.ssrf import SSRFValidationError, TargetSecurityValidator
from app.models.finding import Finding
from app.models.intelligence import VulnerabilityIntel
from app.services.risk_service import DeterministicRiskEngine


CVE_REGEX = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", re.IGNORECASE)


class ThreatIntelService:
    """
    Division 10: Threat Intelligence Engine.
    Enriches CVE findings with authoritative CISA KEV, FIRST EPSS, and OSV metadata.
    Stores provenance and timestamps; never fabricates threat intelligence when offline.
    """

    KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    EPSS_URL = "https://api.first.org/data/v1/epss"
    OSV_URL = "https://api.osv.dev/v1/vulns"

    _kev_cache: Optional[Dict[str, Dict[str, Any]]] = None
    _kev_fetched_at: Optional[datetime] = None

    @classmethod
    def extract_cves(cls, finding: Finding) -> List[str]:
        candidates = f"{finding.scanner_rule_id} {finding.title} {finding.description}"
        found = {m.upper() for m in CVE_REGEX.findall(candidates)}
        return sorted(found)

    @classmethod
    def _fetch_kev_index(cls, timeout_seconds: float = 10.0) -> Dict[str, Dict[str, Any]]:
        now = datetime.now(timezone.utc)
        if cls._kev_cache is not None and cls._kev_fetched_at and (now - cls._kev_fetched_at).total_seconds() < 3600:
            return cls._kev_cache
        try:
            with httpx.Client(timeout=timeout_seconds) as client:
                resp = client.get(cls.KEV_URL)
                if resp.status_code == 200:
                    data = resp.json()
                    index = {
                        v.get("cveID", "").upper(): v
                        for v in data.get("vulnerabilities", [])
                        if v.get("cveID")
                    }
                    cls._kev_cache = index
                    cls._kev_fetched_at = now
                    return index
        except Exception:
            pass
        return cls._kev_cache or {}

    @classmethod
    def _fetch_epss(cls, cve_id: str, timeout_seconds: float = 8.0) -> Dict[str, Optional[float]]:
        try:
            with httpx.Client(timeout=timeout_seconds) as client:
                resp = client.get(cls.EPSS_URL, params={"cve": cve_id})
                if resp.status_code == 200:
                    rows = resp.json().get("data", [])
                    if rows:
                        return {
                            "epss": float(rows[0].get("epss", 0.0)),
                            "percentile": float(rows[0].get("percentile", 0.0)),
                        }
        except Exception:
            pass
        return {"epss": None, "percentile": None}

    @classmethod
    def _fetch_osv_cve(cls, cve_id: str, timeout_seconds: float = 8.0) -> Optional[Dict[str, Any]]:
        url = f"{cls.OSV_URL}/{cve_id}"
        try:
            TargetSecurityValidator.resolve_and_validate(url)
            with httpx.Client(timeout=timeout_seconds, trust_env=False) as client:
                resp = client.get(url)
                if resp.status_code == 200:
                    data = resp.json()
                    return {
                        "osv_id": data.get("id") or cve_id,
                        "summary": (data.get("summary") or data.get("details") or "")[:400] or None,
                        "source_url": f"https://osv.dev/vulnerability/{cve_id}",
                    }
        except (SSRFValidationError, Exception):
            pass
        return None

    @classmethod
    def get_or_fetch_cve_intel(
        cls,
        db: Session,
        cve_id: str,
        fetch_remote: bool = True,
    ) -> Optional[VulnerabilityIntel]:
        norm_cve = cve_id.strip().upper()
        existing = db.query(VulnerabilityIntel).filter(VulnerabilityIntel.cve_id == norm_cve).first()
        if existing or not fetch_remote:
            return existing

        kev_index = cls._fetch_kev_index()
        kev_entry = kev_index.get(norm_cve)
        epss_data = cls._fetch_epss(norm_cve)
        osv_data = cls._fetch_osv_cve(norm_cve)

        if not kev_entry and epss_data["epss"] is None and not osv_data:
            return None

        source_parts = []
        if kev_entry:
            source_parts.append("CISA_KEV")
        if epss_data["epss"] is not None:
            source_parts.append("FIRST_EPSS")
        if osv_data:
            source_parts.append("OSV.dev")

        intel = VulnerabilityIntel(
            cve_id=norm_cve,
            osv_id=osv_data["osv_id"] if osv_data else None,
            epss_score=epss_data["epss"],
            epss_percentile=epss_data["percentile"],
            is_kev=bool(kev_entry),
            kev_date_added=kev_entry.get("dateAdded") if kev_entry else None,
            kev_due_date=kev_entry.get("dueDate") if kev_entry else None,
            exploit_available=bool(kev_entry),
            source_name="+".join(source_parts) or "OSV.dev",
            source_url=(
                cls.KEV_URL
                if kev_entry
                else (osv_data["source_url"] if osv_data else f"{cls.EPSS_URL}?cve={norm_cve}")
            ),
            summary=(kev_entry.get("shortDescription") if kev_entry else None) or (osv_data["summary"] if osv_data else None),
            fetched_at=datetime.now(timezone.utc),
        )
        db.add(intel)
        db.commit()
        db.refresh(intel)
        return intel

    @classmethod
    def enrich_project_findings(
        cls,
        db: Session,
        project_id: str,
        fetch_remote: bool = False,
    ) -> Dict[str, Any]:
        findings: List[Finding] = db.query(Finding).filter(Finding.project_id == project_id).all()
        enriched_count = 0
        kev_hits: Set[str] = set()

        for finding in findings:
            cves = cls.extract_cves(finding)
            if not cves:
                continue

            matched_intel: List[VulnerabilityIntel] = []
            for cve in cves:
                intel = cls.get_or_fetch_cve_intel(db, cve, fetch_remote=fetch_remote)
                if intel:
                    matched_intel.append(intel)

            if not matched_intel:
                continue

            is_kev = any(i.is_kev for i in matched_intel)
            max_epss = max((i.epss_score for i in matched_intel if i.epss_score is not None), default=None)
            exploit_avail = any(i.exploit_available for i in matched_intel)

            if is_kev:
                kev_hits.update(i.cve_id for i in matched_intel if i.is_kev)

            score, level, rationale, _ = DeterministicRiskEngine.calculate_risk(
                severity=finding.original_severity,
                asset_criticality=finding.asset.business_criticality,
                asset_exposure=finding.asset.exposure,
                is_kev=is_kev,
                epss_score=max_epss,
                exploit_available=exploit_avail,
            )
            finding.internal_risk_score = score
            finding.internal_risk_level = level
            finding.risk_rationale = rationale
            enriched_count += 1

        db.commit()
        return {
            "project_id": project_id,
            "findings_evaluated": len(findings),
            "findings_enriched": enriched_count,
            "kev_cves_detected": sorted(kev_hits),
        }
