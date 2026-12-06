from typing import Dict, Any, Optional, Tuple
from app.models.finding import FindingSeverity, RiskLevel
from app.models.asset import BusinessCriticality, AssetExposure


class DeterministicRiskEngine:
    """
    SentinelAI Deterministic Risk Engine v1.1.0

    Calculates internal platform risk score (0.0 to 100.0) and assigns an
    internal risk level (CRITICAL, HIGH, MEDIUM, LOW, INFO).
    Integrates authoritative CISA KEV and FIRST EPSS threat intelligence deterministically.
    """

    VERSION = "1.1.0"

    SEVERITY_BASE_SCORES: Dict[FindingSeverity, float] = {
        FindingSeverity.CRITICAL: 90.0,
        FindingSeverity.HIGH: 70.0,
        FindingSeverity.MEDIUM: 45.0,
        FindingSeverity.LOW: 20.0,
        FindingSeverity.INFO: 5.0,
    }

    CRITICALITY_MULTIPLIERS: Dict[BusinessCriticality, float] = {
        BusinessCriticality.CRITICAL: 1.30,
        BusinessCriticality.HIGH: 1.15,
        BusinessCriticality.MEDIUM: 1.00,
        BusinessCriticality.LOW: 0.85,
    }

    EXPOSURE_MULTIPLIERS: Dict[AssetExposure, float] = {
        AssetExposure.INTERNET_FACING: 1.25,
        AssetExposure.INTERNAL: 1.00,
        AssetExposure.RESTRICTED: 0.80,
    }

    @classmethod
    def calculate_risk(
        cls,
        severity: FindingSeverity,
        asset_criticality: BusinessCriticality,
        asset_exposure: AssetExposure,
        exploitability_factor: float = 1.0,
        confidence_factor: float = 1.0,
        is_kev: bool = False,
        epss_score: Optional[float] = None,
        exploit_available: bool = False,
    ) -> Tuple[float, RiskLevel, str, Dict[str, Any]]:
        """
        Calculate deterministic risk score and return (score, risk_level, rationale, inputs_breakdown).
        """
        base = cls.SEVERITY_BASE_SCORES.get(severity, 45.0)
        crit_mult = cls.CRITICALITY_MULTIPLIERS.get(asset_criticality, 1.0)
        exp_mult = cls.EXPOSURE_MULTIPLIERS.get(asset_exposure, 1.0)

        effective_exploitability = exploitability_factor
        if is_kev:
            effective_exploitability = max(effective_exploitability, 1.35)
        elif exploit_available:
            effective_exploitability = max(effective_exploitability, 1.25)
        elif epss_score is not None and epss_score >= 0.5:
            effective_exploitability = max(effective_exploitability, 1.20)

        bounded_exploitability = max(0.5, min(1.5, effective_exploitability))
        bounded_confidence = max(0.8, min(1.2, confidence_factor))

        raw_score = base * crit_mult * exp_mult * bounded_exploitability * bounded_confidence
        final_score = round(max(0.0, min(100.0, raw_score)), 1)

        if final_score >= 85.0:
            level = RiskLevel.CRITICAL
        elif final_score >= 65.0:
            level = RiskLevel.HIGH
        elif final_score >= 40.0:
            level = RiskLevel.MEDIUM
        elif final_score >= 15.0:
            level = RiskLevel.LOW
        else:
            level = RiskLevel.INFO

        intel_notes = []
        if is_kev:
            intel_notes.append("CISA_KEV=true")
        if epss_score is not None:
            intel_notes.append(f"EPSS={epss_score:.3f}")
        intel_suffix = f" Threat Intel: [{', '.join(intel_notes)}]." if intel_notes else ""

        rationale = (
            f"Risk score {final_score} ({level.value}) evaluated via SentinelAI Risk Engine v{cls.VERSION}. "
            f"Factors: Base Severity={severity.value} ({base}), "
            f"Asset Criticality={asset_criticality.value} (x{crit_mult}), "
            f"Asset Exposure={asset_exposure.value} (x{exp_mult}), "
            f"Exploitability Factor={bounded_exploitability}, "
            f"Confidence Factor={bounded_confidence}.{intel_suffix}"
        )

        breakdown = {
            "engine_version": cls.VERSION,
            "base_score": base,
            "criticality_multiplier": crit_mult,
            "exposure_multiplier": exp_mult,
            "exploitability_factor": bounded_exploitability,
            "confidence_factor": bounded_confidence,
            "is_kev": is_kev,
            "epss_score": epss_score,
            "final_score": final_score,
            "risk_level": level.value
        }

        return final_score, level, rationale, breakdown
