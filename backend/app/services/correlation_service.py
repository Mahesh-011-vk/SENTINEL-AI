from typing import List
from sqlalchemy.orm import Session

from app.models.finding import Finding, FindingCategory, RiskLevel
from app.models.intelligence import FindingRelationship


class CorrelationService:
    """
    Unified Security Intelligence Correlation Engine.
    Connects independent scanner findings into root-cause clusters and
    attack-surface amplification paths.
    """

    @classmethod
    def _create_edge_if_missing(
        cls,
        db: Session,
        project_id: str,
        src_id: str,
        tgt_id: str,
        rel_type: str,
        confidence: float,
        rationale: str,
    ) -> bool:
        exists = (
            db.query(FindingRelationship)
            .filter(
                FindingRelationship.project_id == project_id,
                FindingRelationship.source_finding_id == src_id,
                FindingRelationship.target_finding_id == tgt_id,
                FindingRelationship.relationship_type == rel_type,
            )
            .first()
        )
        if exists:
            return False

        db.add(
            FindingRelationship(
                project_id=project_id,
                source_finding_id=src_id,
                target_finding_id=tgt_id,
                relationship_type=rel_type,
                confidence=confidence,
                rationale=rationale,
            )
        )
        return True

    @classmethod
    def correlate_project(cls, db: Session, project_id: str) -> List[FindingRelationship]:
        findings: List[Finding] = db.query(Finding).filter(Finding.project_id == project_id).all()
        created = 0

        for i in range(len(findings)):
            f1 = findings[i]
            for j in range(i + 1, len(findings)):
                f2 = findings[j]

                # 1. Cross-scanner SAME_ROOT_CAUSE via shared CWE on same asset
                if (
                    f1.asset_id == f2.asset_id
                    and f1.cwe_id
                    and f1.cwe_id == f2.cwe_id
                    and f1.scanner_name != f2.scanner_name
                ):
                    if cls._create_edge_if_missing(
                        db,
                        project_id,
                        f1.id,
                        f2.id,
                        "SAME_ROOT_CAUSE",
                        0.90,
                        f"Both {f1.scanner_name} and {f2.scanner_name} identified {f1.cwe_id} on the same asset.",
                    ):
                        created += 1

                # 2. AMPLIFIES_EXPOSURE: Secret / Unauthenticated API / IaC exposure amplifying Critical/High vuln
                def _is_enabler(f: Finding) -> bool:
                    return f.category == FindingCategory.SECRET or f.cwe_id in ("CWE-306", "CWE-639", "CWE-284", "CWE-732")

                def _is_critical_vuln(f: Finding) -> bool:
                    return f.internal_risk_level in (RiskLevel.CRITICAL, RiskLevel.HIGH) and f.category in (FindingCategory.SAST, FindingCategory.DAST)

                if _is_enabler(f1) and _is_critical_vuln(f2):
                    enabler, vuln = f1, f2
                elif _is_enabler(f2) and _is_critical_vuln(f1):
                    enabler, vuln = f2, f1
                else:
                    enabler, vuln = None, None

                if enabler is not None and vuln is not None:
                    if cls._create_edge_if_missing(
                        db,
                        project_id,
                        enabler.id,
                        vuln.id,
                        "AMPLIFIES_EXPOSURE",
                        0.80,
                        f"Exposure '{enabler.scanner_rule_id}' increases exploit reachability of '{vuln.title}'.",
                    ):
                        created += 1

        if created:
            db.commit()

        return db.query(FindingRelationship).filter(FindingRelationship.project_id == project_id).all()
