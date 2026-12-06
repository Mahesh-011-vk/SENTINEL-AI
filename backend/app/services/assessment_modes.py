from typing import Any, Dict, List, Set
from app.models.scan import AssessmentMode, ScanType, ScannerName


MODE_PERMITTED_SCAN_TYPES: Dict[AssessmentMode, Set[ScanType]] = {
    AssessmentMode.BLACK_BOX: {ScanType.DAST, ScanType.CONFIG, ScanType.FULL},
    AssessmentMode.GRAY_BOX: {ScanType.DAST, ScanType.CONFIG, ScanType.FULL},
    AssessmentMode.WHITE_BOX: {ScanType.FULL, ScanType.SAST, ScanType.SCA, ScanType.SECRET, ScanType.CONFIG},
    AssessmentMode.CONTINUOUS: {ScanType.FULL, ScanType.SAST, ScanType.SCA, ScanType.SECRET, ScanType.DAST, ScanType.CONFIG},
}

UNVERIFIED_PROPERTIES_BY_MODE: Dict[AssessmentMode, List[str]] = {
    AssessmentMode.BLACK_BOX: [
        "Source-level SAST taint paths and internal logic flaws cannot be verified without repository access.",
        "Third-party dependency CVEs (SCA/SBOM) and hardcoded repository secrets cannot be verified.",
        "Authenticated business-logic authorization (BOLA/BFLA) cannot be verified without gray-box test credentials.",
    ],
    AssessmentMode.GRAY_BOX: [
        "Internal source-level dead code, IaC manifests, and unexposed microservices cannot be verified without repository/cloud access.",
    ],
    AssessmentMode.WHITE_BOX: [
        "Live runtime reverse-proxy, WAF, and production TLS termination behavior require runtime DAST/Config inspection.",
    ],
    AssessmentMode.CONTINUOUS: [
        "Verification scope is bounded to configured continuous assessment profiles and changed targets.",
    ],
}


def validate_scan_mode_compatibility(mode: AssessmentMode, scan_type: ScanType) -> bool:
    return scan_type in MODE_PERMITTED_SCAN_TYPES.get(mode, set())


def build_coverage_summary(
    mode: AssessmentMode,
    executed_scanners: List[ScannerName],
) -> Dict[str, Any]:
    return {
        "assessment_mode": mode.value,
        "executed_scanners": [s.value for s in executed_scanners],
        "unverified_properties": UNVERIFIED_PROPERTIES_BY_MODE.get(mode, []),
    }
