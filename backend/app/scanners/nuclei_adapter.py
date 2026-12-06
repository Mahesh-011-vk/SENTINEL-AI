import hashlib
import json
import shutil
import time
from typing import Any, Dict, List, Optional, Tuple

from app.core.redactor import SecretRedactor
from app.core.sandbox import SandboxedSubprocessRunner
from app.core.ssrf import SSRFValidationError, TargetSecurityValidator
from app.models.finding import FindingCategory, FindingSeverity
from app.models.scan import ScannerExecutionStatus, ScannerName
from app.scanners.base import BaseScannerAdapter, NormalizedFindingData, ScannerResult


class NucleiAdapter(BaseScannerAdapter):
    """
    Authorized non-destructive Nuclei template runner.
    Restricts execution strictly to safe exposure/header/misconfig templates and excludes DoS/fuzzing/exploit tags.
    Never fabricates findings when the binary is unavailable.
    """

    SAFE_TAGS = "misconfig,exposure,headers,ssl,tech"
    EXCLUDE_TAGS = "dos,fuzz,intrusive,exploit,bruteforce"

    def __init__(self):
        self._bin = shutil.which("nuclei")

    @property
    def name(self) -> ScannerName:
        return ScannerName.NUCLEI

    def check_availability(self) -> Tuple[bool, str]:
        if self._bin:
            return True, "nuclei-safe-templates"
        return False, "Nuclei binary not installed on host worker"

    @staticmethod
    def parse_nuclei_jsonl(stdout: str, target: str) -> List[NormalizedFindingData]:
        findings: List[NormalizedFindingData] = []
        sev_map = {
            "critical": (FindingSeverity.CRITICAL, 9.0),
            "high": (FindingSeverity.HIGH, 7.5),
            "medium": (FindingSeverity.MEDIUM, 5.3),
            "low": (FindingSeverity.LOW, 3.1),
            "info": (FindingSeverity.INFO, 0.0),
        }
        for line in (stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            template_id = str(item.get("template-id") or "nuclei-template")
            info = item.get("info") or {}
            title = str(info.get("name") or template_id)[:250]
            sev_raw = str(info.get("severity") or "info").lower()
            sev, cvss = sev_map.get(sev_raw, (FindingSeverity.INFO, 0.0))
            matched_at = str(item.get("matched-at") or target)
            classification = info.get("classification") or {}
            cwes = classification.get("cwe-id") or []
            cwe_id = cwes[0] if isinstance(cwes, list) and cwes else None
            fp = hashlib.sha256(f"NUCLEI:{template_id}:{matched_at}".encode()).hexdigest()

            findings.append(
                NormalizedFindingData(
                    fingerprint=fp,
                    title=title,
                    description=str(info.get("description") or title)[:1500],
                    category=FindingCategory.DAST,
                    scanner_name="NUCLEI",
                    scanner_rule_id=f"nuclei.{template_id}",
                    cwe_id=cwe_id,
                    severity=sev,
                    cvss_score=cvss,
                    evidence_type="HTTP_TRACE",
                    file_path=matched_at,
                    affected_url=matched_at,
                    detection_method="ACTIVE_DAST",
                    validation_status="CONFIRMED" if item.get("matcher-status") else "DETECTED",
                    confidence="HIGH",
                    remediation_guidance=str(info.get("remediation") or "Review affected endpoint configuration."),
                    references=list(info.get("reference") or [])[:5],
                    sanitized_evidence=SecretRedactor.redact(f"Matched: {matched_at}\nTemplate: {template_id}"),
                )
            )
        return findings

    def scan(
        self,
        target: str,
        timeout_seconds: int = 180,
        options: Optional[Dict[str, Any]] = None,
    ) -> ScannerResult:
        start_time = time.time()
        opts = options or {}
        try:
            TargetSecurityValidator.resolve_and_validate(
                target,
                allowed_domains=opts.get("allowed_domains"),
                allowed_ip_ranges=opts.get("allowed_ip_ranges"),
            )
        except SSRFValidationError as exc:
            return ScannerResult(
                scanner_name=self.name,
                scanner_version="ssrf-blocked",
                status=ScannerExecutionStatus.FAILED,
                exit_code=1,
                execution_time_seconds=round(time.time() - start_time, 3),
                error_log=f"SSRF target validator blocked Nuclei execution: {exc}",
                findings=[],
            )

        if not self._bin:
            return ScannerResult(
                scanner_name=self.name,
                scanner_version="unavailable",
                status=ScannerExecutionStatus.SKIPPED,
                exit_code=0,
                execution_time_seconds=round(time.time() - start_time, 3),
                error_log="Nuclei binary not available in runtime environment.",
                findings=[],
            )

        rate_limit = int(min(max(float(opts.get("rate_limit_rps", 5)), 1), 20))
        cmd = [
            self._bin,
            "-u",
            target,
            "-tags",
            self.SAFE_TAGS,
            "-etags",
            self.EXCLUDE_TAGS,
            "-rl",
            str(rate_limit),
            "-jsonl",
            "-silent",
            "-nc",
        ]
        res = SandboxedSubprocessRunner.run(cmd, timeout_seconds=timeout_seconds)
        duration = round(time.time() - start_time, 3)
        if res.timed_out:
            return ScannerResult(
                scanner_name=self.name,
                scanner_version="nuclei-cli",
                status=ScannerExecutionStatus.TIMEOUT,
                exit_code=res.exit_code,
                execution_time_seconds=duration,
                error_log=res.stderr[:500] or "Nuclei execution timed out",
                findings=[],
            )
        if res.exit_code != 0 and not res.stdout.strip():
            return ScannerResult(
                scanner_name=self.name,
                scanner_version="nuclei-cli",
                status=ScannerExecutionStatus.FAILED,
                exit_code=res.exit_code,
                execution_time_seconds=duration,
                error_log=res.stderr[:500] or "Nuclei execution failed",
                findings=[],
            )
        parsed = self.parse_nuclei_jsonl(res.stdout, target)
        return ScannerResult(
            scanner_name=self.name,
            scanner_version="nuclei-cli",
            status=ScannerExecutionStatus.SUCCESS,
            exit_code=res.exit_code,
            execution_time_seconds=duration,
            findings=parsed,
            is_emulated=False,
        )
