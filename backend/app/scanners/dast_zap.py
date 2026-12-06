import hashlib
import json
import os
import re
import shutil
import tempfile
import time
from typing import Optional, Dict, Any, Tuple, List
from app.config import settings
from app.core.redactor import SecretRedactor
from app.core.sandbox import SandboxedSubprocessRunner
from app.scanners.base import BaseScannerAdapter, ScannerResult, NormalizedFindingData
from app.scanners.mock_adapter import MockScannerAdapter
from app.models.scan import ScannerName, ScannerExecutionStatus
from app.models.finding import FindingCategory, FindingSeverity
from app.core.ssrf import TargetSecurityValidator, SSRFValidationError


class OWASPZAPAdapter(BaseScannerAdapter):
    """
    Adapter integrating OWASP ZAP (zap-baseline.py or zap.sh) for dynamic web assessment.
    Enforces mandatory SSRF defense, scope allowlists, and stripped subprocess execution.
    """

    def __init__(self):
        self._baseline = shutil.which("zap-baseline.py")
        self._zap_sh = shutil.which("zap.sh")
        self._mock = MockScannerAdapter(ScannerName.OWASP_ZAP, "2.14.0-mock")

    @property
    def name(self) -> ScannerName:
        return ScannerName.OWASP_ZAP

    def check_availability(self) -> Tuple[bool, str]:
        if self._baseline:
            return True, "owasp-zap-baseline"
        if self._zap_sh:
            return True, "owasp-zap-quick"
        return False, "OWASP ZAP CLI/Daemon not installed on host"

    @staticmethod
    def parse_zap_json(data: Dict[str, Any], target: str) -> List[NormalizedFindingData]:
        """Parse standard OWASP ZAP JSON report (`site[].alerts[]`)."""
        findings: List[NormalizedFindingData] = []
        risk_map = {
            "3": (FindingSeverity.HIGH, 7.5),
            "2": (FindingSeverity.MEDIUM, 5.3),
            "1": (FindingSeverity.LOW, 3.1),
            "0": (FindingSeverity.INFO, 0.0),
        }

        for site in data.get("site", []):
            for alert in site.get("alerts", []):
                plugin_id = str(alert.get("pluginid") or alert.get("alertRef") or "zap-alert")
                alert_name = alert.get("name") or alert.get("alert") or "OWASP ZAP Web Finding"
                raw_desc = re.sub(r"<[^>]+>", "", alert.get("desc", "")).strip()
                cwe_num = alert.get("cweid")
                cwe_id = f"CWE-{cwe_num}" if cwe_num and str(cwe_num) not in ("-1", "0") else None
                severity, cvss = risk_map.get(str(alert.get("riskcode", "1")), (FindingSeverity.LOW, 3.1))

                instances = alert.get("instances", [])
                uri = instances[0].get("uri", target) if instances else target
                evidence_text = instances[0].get("evidence", "") if instances else ""
                method = instances[0].get("method", "GET") if instances else "GET"

                sanitized = SecretRedactor.redact(f"{method} {uri}\nEvidence: {evidence_text or raw_desc[:250]}")
                fp = hashlib.sha256(f"DAST:{plugin_id}:{uri}".encode("utf-8")).hexdigest()

                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title=alert_name[:250],
                    description=raw_desc[:1500] or alert_name,
                    category=FindingCategory.DAST,
                    scanner_name="OWASP_ZAP",
                    scanner_rule_id=f"zap-{plugin_id}",
                    cwe_id=cwe_id,
                    severity=severity,
                    cvss_score=cvss,
                    evidence_type="HTTP_TRACE",
                    file_path=uri,
                    start_line=1,
                    end_line=1,
                    sanitized_evidence=sanitized,
                ))
        return findings

    def scan(
        self,
        target: str,
        timeout_seconds: int = 300,
        options: Optional[Dict[str, Any]] = None
    ) -> ScannerResult:
        opts = options or {}
        try:
            TargetSecurityValidator.resolve_and_validate(
                target,
                allowed_domains=opts.get("allowed_domains"),
                allowed_ip_ranges=opts.get("allowed_ip_ranges"),
            )
        except SSRFValidationError as e:
            return ScannerResult(
                scanner_name=self.name,
                scanner_version="2.14.0",
                status=ScannerExecutionStatus.FAILED,
                exit_code=1,
                execution_time_seconds=0.05,
                error_log=f"SSRF Target Validator blocked DAST execution: {str(e)}",
                findings=[]
            )

        is_avail, ver = self.check_availability()
        if not is_avail:
            if settings.ALLOW_MOCK_SCANNERS:
                return self._mock.scan(target, timeout_seconds, options)
            return ScannerResult(
                scanner_name=self.name,
                scanner_version=ver,
                status=ScannerExecutionStatus.SKIPPED,
                exit_code=127,
                execution_time_seconds=0.0,
                error_log="OWASP ZAP binary not installed on worker and ALLOW_MOCK_SCANNERS is disabled.",
                findings=[],
                is_emulated=False
            )

        start_time = time.time()
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            report_path = tmp.name

        try:
            if self._baseline:
                cmd = [self._baseline, "-t", target, "-J", report_path, "-I"]
            else:
                cmd = [self._zap_sh, "-cmd", "-quickurl", target, "-quickout", report_path]

            proc = SandboxedSubprocessRunner.run(cmd, timeout_seconds=timeout_seconds)
            if proc.timed_out:
                return ScannerResult(
                    scanner_name=self.name,
                    scanner_version=ver,
                    status=ScannerExecutionStatus.TIMEOUT,
                    exit_code=124,
                    execution_time_seconds=float(timeout_seconds),
                    error_log=f"OWASP ZAP timed out after {timeout_seconds} seconds.",
                    findings=[]
                )

            findings: List[NormalizedFindingData] = []
            if os.path.exists(report_path) and os.path.getsize(report_path) > 0:
                with open(report_path, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                findings = self.parse_zap_json(raw, target)

            ok_codes = (0, 1, 2)  # ZAP baseline returns 1/2 for warn/fail alerts
            return ScannerResult(
                scanner_name=self.name,
                scanner_version=ver,
                status=ScannerExecutionStatus.SUCCESS if proc.returncode in ok_codes else ScannerExecutionStatus.FAILED,
                exit_code=proc.returncode,
                execution_time_seconds=round(time.time() - start_time, 3),
                error_log=proc.stderr[:1000] if proc.returncode not in ok_codes else None,
                findings=findings,
                is_emulated=False
            )
        finally:
            if os.path.exists(report_path):
                os.remove(report_path)
