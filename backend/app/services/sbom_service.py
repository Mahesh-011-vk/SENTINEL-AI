import uuid
from datetime import datetime, timezone
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from app.models.project import Project
from app.models.asset import Asset, AssetType
from app.models.finding import Finding, FindingCategory
from app.models.intelligence import AssetComponent


class SBOMService:
    """
    Software Bill of Materials (SBOM) Generator.
    Produces CycloneDX 1.5 JSON SBOM combining inventoried assets,
    discovered package components (with real PURLs/versions), and linked SCA vulnerabilities.
    """

    @classmethod
    def generate_cyclonedx_sbom(cls, db: Session, project_id: str) -> Dict[str, Any]:
        project = db.query(Project).filter(Project.id == project_id).first()
        if not project:
            raise ValueError(f"Project {project_id} not found")

        assets: List[Asset] = db.query(Asset).filter(Asset.project_id == project_id).all()
        discovered_pkgs: List[AssetComponent] = (
            db.query(AssetComponent)
            .filter(
                AssetComponent.project_id == project_id,
                AssetComponent.component_type == "PACKAGE",
            )
            .all()
        )
        sca_findings: List[Finding] = db.query(Finding).filter(
            Finding.project_id == project_id,
            Finding.category == FindingCategory.SCA
        ).all()

        now_iso = datetime.now(timezone.utc).isoformat()
        bom_serial = f"urn:uuid:{uuid.uuid4()}"

        components = []
        vulnerabilities = []
        seen_purls = set()

        for asset in assets:
            comp_type = "application" if asset.asset_type in (AssetType.WEB_APPLICATION, AssetType.REPOSITORY) else "container"
            purl = f"pkg:generic/{asset.name.lower().replace(' ', '-')}"
            seen_purls.add(purl)
            components.append({
                "type": comp_type,
                "name": asset.name,
                "version": "1.0.0",
                "purl": purl,
                "properties": [
                    {"name": "environment", "value": asset.environment.value},
                    {"name": "criticality", "value": asset.business_criticality.value},
                    {"name": "exposure", "value": asset.exposure.value},
                    {"name": "locator", "value": asset.target_locator}
                ]
            })

        for pkg in discovered_pkgs:
            purl = pkg.purl or f"pkg:{(pkg.ecosystem or 'generic').lower()}/{pkg.name}@{pkg.version or 'unknown'}"
            if purl in seen_purls:
                continue
            seen_purls.add(purl)
            components.append({
                "type": "library",
                "name": pkg.name,
                "version": pkg.version or "unknown",
                "purl": purl,
                "properties": [
                    {"name": "ecosystem", "value": pkg.ecosystem or "unknown"},
                    {"name": "source_file", "value": pkg.source_file or "manifest"},
                ],
            })

        for finding in sca_findings:
            snippet = finding.evidence[0].sanitized_snippet if finding.evidence else "unknown"
            vulnerabilities.append({
                "id": finding.scanner_rule_id,
                "source": {"name": finding.scanner_name, "url": "https://osv.dev"},
                "ratings": [
                    {
                        "severity": finding.original_severity.value.lower(),
                        "score": finding.cvss_score or 5.0,
                        "method": "CVSSv31"
                    }
                ],
                "description": finding.description,
                "recommendation": "Upgrade to latest patched version",
                "affects": [
                    {
                        "ref": f"pkg:pypi/{finding.scanner_rule_id.lower()}",
                        "versions": [{"version": snippet}]
                    }
                ]
            })

        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": bom_serial,
            "version": 1,
            "metadata": {
                "timestamp": now_iso,
                "tools": [
                    {
                        "vendor": "SentinelAI",
                        "name": "SentinelAI Security Intelligence Platform",
                        "version": "1.1.0"
                    }
                ],
                "component": {
                    "type": "application",
                    "name": project.name,
                    "version": "1.0.0"
                }
            },
            "components": components,
            "vulnerabilities": vulnerabilities
        }


sbom_service = SBOMService()
