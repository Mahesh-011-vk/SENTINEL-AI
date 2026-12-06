import json
import os
import shutil
import time
import hashlib
from typing import Optional, Dict, Any, Tuple, List
from app.config import settings
from app.core.sandbox import SandboxedSubprocessRunner
from app.scanners.base import BaseScannerAdapter, ScannerResult, NormalizedFindingData
from app.scanners.mock_adapter import MockScannerAdapter
from app.models.scan import ScannerName, ScannerExecutionStatus
from app.models.finding import FindingCategory, FindingSeverity


class OSVScannerSCAAdapter(BaseScannerAdapter):
    """
    Adapter integrating osv-scanner (multi-ecosystem) and pip-audit (Python)
    for software composition analysis and known CVE identification.
    """

    def __init__(self):
        self._osv = shutil.which("osv-scanner")
        self._pip_audit = shutil.which("pip-audit")
        self._mock = MockScannerAdapter(ScannerName.OSV_SCANNER, "1.9.0-mock")

    @property
    def name(self) -> ScannerName:
        return ScannerName.OSV_SCANNER

    def check_availability(self) -> Tuple[bool, str]:
        if self._osv:
            return True, "osv-scanner"
        if self._pip_audit:
            return True, "pip-audit"
        return False, "Neither osv-scanner nor pip-audit installed on host"

    @staticmethod
    def _map_severity(raw_sev: Optional[str]) -> Tuple[FindingSeverity, float]:
        val = (raw_sev or "HIGH").upper()
        if val == "CRITICAL":
            return FindingSeverity.CRITICAL, 9.0
        if val == "HIGH":
            return FindingSeverity.HIGH, 7.5
        if val in ("MEDIUM", "MODERATE"):
            return FindingSeverity.MEDIUM, 5.5
        if val == "LOW":
            return FindingSeverity.LOW, 3.0
        return FindingSeverity.HIGH, 7.0

    @classmethod
    def parse_osv_json(cls, data: Dict[str, Any], default_target: str) -> List[NormalizedFindingData]:
        """Parse osv-scanner `--format json` output (`results[].packages[].vulnerabilities[]`)."""
        findings: List[NormalizedFindingData] = []
        for result_entry in data.get("results", []):
            source_path = result_entry.get("source", {}).get("path", default_target)
            for pkg_entry in result_entry.get("packages", []):
                pkg_meta = pkg_entry.get("package", {})
                pkg_name = pkg_meta.get("name", "unknown")
                pkg_version = pkg_meta.get("version", "unknown")
                ecosystem = pkg_meta.get("ecosystem", "")

                for vuln in pkg_entry.get("vulnerabilities", []):
                    vuln_id = vuln.get("id", "UNKNOWN-OSV")
                    db_sev = vuln.get("database_specific", {}).get("severity")
                    severity, cvss = cls._map_severity(db_sev)
                    summary = vuln.get("summary") or vuln.get("details", f"Known vulnerability {vuln_id} in {pkg_name}")
                    fp = hashlib.sha256(f"SCA:{vuln_id}:{pkg_name}:{pkg_version}".encode("utf-8")).hexdigest()

                    findings.append(NormalizedFindingData(
                        fingerprint=fp,
                        title=f"Vulnerable Dependency: {pkg_name} ({vuln_id})",
                        description=summary[:1500],
                        category=FindingCategory.SCA,
                        scanner_name="OSV_SCANNER",
                        scanner_rule_id=vuln_id,
                        cwe_id="CWE-1395",
                        severity=severity,
                        cvss_score=cvss,
                        evidence_type="DEPENDENCY_PATH",
                        file_path=source_path,
                        start_line=1,
                        end_line=1,
                        sanitized_evidence=f"{ecosystem}:{pkg_name}=={pkg_version} (Advisory: {vuln_id})"
                    ))
        return findings

    @classmethod
    def parse_pip_audit_json(cls, data: Dict[str, Any], target_file: str) -> List[NormalizedFindingData]:
        """Parse pip-audit `--format json` output (`dependencies[].vulns[]`)."""
        findings: List[NormalizedFindingData] = []
        for dep in data.get("dependencies", []):
            pkg_name = dep.get("name", "unknown")
            pkg_version = dep.get("version", "unknown")
            for v in dep.get("vulns", []):
                vuln_id = v.get("id", "UNKNOWN-CVE")
                fix_versions = v.get("fix_versions", [])
                fixed_str = f", Fixed in: {', '.join(fix_versions)}" if fix_versions else ""
                fp = hashlib.sha256(f"SCA:{vuln_id}:{pkg_name}:{pkg_version}".encode("utf-8")).hexdigest()

                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title=f"Vulnerable Dependency: {pkg_name} ({vuln_id})",
                    description=v.get("description", f"Known vulnerability {vuln_id} in {pkg_name}"),
                    category=FindingCategory.SCA,
                    scanner_name="OSV_SCANNER",
                    scanner_rule_id=vuln_id,
                    cwe_id="CWE-1395",
                    severity=FindingSeverity.HIGH,
                    cvss_score=7.5,
                    evidence_type="DEPENDENCY_PATH",
                    file_path=target_file,
                    start_line=1,
                    end_line=1,
                    sanitized_evidence=f"{pkg_name}=={pkg_version} (Advisory: {vuln_id}{fixed_str})"
                ))
        return findings

    def scan(
        self,
        target: str,
        timeout_seconds: int = 300,
        options: Optional[Dict[str, Any]] = None
    ) -> ScannerResult:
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
                error_log="Neither osv-scanner nor pip-audit installed on worker and ALLOW_MOCK_SCANNERS is disabled.",
                findings=[],
                is_emulated=False
            )

        start_time = time.time()
        using_osv = bool(self._osv)

        if using_osv:
            cmd = [self._osv, "scan", "--format", "json"]
            if os.path.isdir(target):
                cmd.extend(["-r", target])
            else:
                cmd.extend(["--lockfile", target])
            effective_target = target
        else:
            effective_target = target
            if os.path.isdir(target):
                for candidate in ("requirements.txt", "backend/requirements.txt"):
                    cand_path = os.path.join(target, candidate)
                    if os.path.isfile(cand_path):
                        effective_target = cand_path
                        break
            if not os.path.isfile(effective_target):
                return ScannerResult(
                    scanner_name=self.name,
                    scanner_version=ver,
                    status=ScannerExecutionStatus.SKIPPED,
                    exit_code=0,
                    execution_time_seconds=round(time.time() - start_time, 3),
                    error_log="pip-audit requires a requirements.txt file; none found in target directory.",
                    findings=[],
                    is_emulated=False
                )
            cmd = [self._pip_audit, "--format", "json", "-r", effective_target]

        proc = SandboxedSubprocessRunner.run(cmd, timeout_seconds=timeout_seconds)
        if proc.timed_out:
            return ScannerResult(
                scanner_name=self.name,
                scanner_version=ver,
                status=ScannerExecutionStatus.TIMEOUT,
                exit_code=124,
                execution_time_seconds=float(timeout_seconds),
                error_log=f"SCA scanner timed out after {timeout_seconds} seconds.",
                findings=[]
            )

        findings: List[NormalizedFindingData] = []
        if proc.stdout.strip():
            try:
                data = json.loads(proc.stdout)
                if isinstance(data, dict):
                    if "results" in data:
                        findings = self.parse_osv_json(data, effective_target)
                    elif "dependencies" in data:
                        findings = self.parse_pip_audit_json(data, effective_target)
            except Exception as parse_err:
                return ScannerResult(
                    scanner_name=self.name,
                    scanner_version=ver,
                    status=ScannerExecutionStatus.FAILED,
                    exit_code=proc.returncode,
                    execution_time_seconds=round(time.time() - start_time, 3),
                    error_log=f"Failed parsing SCA output: {parse_err}\nStderr: {proc.stderr[:500]}",
                    findings=[]
                )

        # osv-scanner exits 1 when vulnerabilities found, 128 when no packages found
        ok_codes = (0, 1) if not using_osv else (0, 1, 128)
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
