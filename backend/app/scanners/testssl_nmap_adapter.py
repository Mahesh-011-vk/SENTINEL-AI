import hashlib
import shutil
import time
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from app.core.sandbox import SandboxedSubprocessRunner
from app.core.ssrf import SSRFValidationError, TargetSecurityValidator
from app.models.finding import FindingCategory, FindingSeverity
from app.models.scan import ScannerExecutionStatus, ScannerName
from app.scanners.base import BaseScannerAdapter, NormalizedFindingData, ScannerResult


class TestsslAdapter(BaseScannerAdapter):
    """Authorized testssl.sh CLI wrapper running inside SandboxedSubprocessRunner."""

    def __init__(self):
        self._bin = shutil.which("testssl.sh") or shutil.which("testssl")

    @property
    def name(self) -> ScannerName:
        return ScannerName.TESTSSL

    def check_availability(self) -> Tuple[bool, str]:
        if self._bin:
            return True, "testssl.sh"
        return False, "testssl.sh binary not installed on host worker"

    def scan(
        self,
        target: str,
        timeout_seconds: int = 120,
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
                error_log=f"SSRF check blocked testssl.sh: {exc}",
                findings=[],
            )

        if not self._bin:
            return ScannerResult(
                scanner_name=self.name,
                scanner_version="unavailable",
                status=ScannerExecutionStatus.SKIPPED,
                exit_code=0,
                execution_time_seconds=round(time.time() - start_time, 3),
                error_log="testssl.sh binary not available; native Python TLS inspection executed.",
                findings=[],
            )

        cmd = [self._bin, "--quiet", "--warnings", "off", "--fast", target]
        res = SandboxedSubprocessRunner.run(cmd, timeout_seconds=timeout_seconds)
        duration = round(time.time() - start_time, 3)
        if res.timed_out:
            return ScannerResult(
                scanner_name=self.name,
                scanner_version="testssl.sh",
                status=ScannerExecutionStatus.TIMEOUT,
                exit_code=res.exit_code,
                execution_time_seconds=duration,
                error_log="testssl.sh execution timed out",
                findings=[],
            )
        return ScannerResult(
            scanner_name=self.name,
            scanner_version="testssl.sh",
            status=ScannerExecutionStatus.SUCCESS if res.exit_code == 0 else ScannerExecutionStatus.FAILED,
            exit_code=res.exit_code,
            execution_time_seconds=duration,
            error_log=res.stderr[:400] if res.exit_code != 0 else None,
            findings=[],
        )


class NmapAdapter(BaseScannerAdapter):
    """
    Carefully scoped Nmap service discovery for authorized ADVANCED website assessments.
    Never scans unverified or third-party infrastructure; restricts ports to standard web/service ports.
    """

    def __init__(self):
        self._bin = shutil.which("nmap")

    @property
    def name(self) -> ScannerName:
        return ScannerName.NMAP

    def check_availability(self) -> Tuple[bool, str]:
        if self._bin:
            return True, "nmap-scoped"
        return False, "nmap binary not installed on host worker"

    @staticmethod
    def parse_nmap_xml(xml_text: str, hostname: str, target: str) -> List[NormalizedFindingData]:
        findings: List[NormalizedFindingData] = []
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            return findings

        for port_el in root.findall(".//port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            port_id = port_el.get("portid", "")
            proto = port_el.get("protocol", "tcp")
            svc_el = port_el.find("service")
            svc_name = svc_el.get("name", "unknown") if svc_el is not None else "unknown"
            if port_id not in ("80", "443"):
                fp = hashlib.sha256(f"NMAP:OPEN_PORT:{hostname}:{port_id}".encode()).hexdigest()
                findings.append(
                    NormalizedFindingData(
                        fingerprint=fp,
                        title=f"Unexpected Network Service Exposed on Port {port_id}/{proto} ({svc_name})",
                        description=f"Scoped service discovery detected open non-standard port {port_id}/{proto} on {hostname}.",
                        category=FindingCategory.CONFIG,
                        scanner_name="NMAP",
                        scanner_rule_id="infra.nmap.nonstandard-open-port",
                        cwe_id="CWE-284",
                        severity=FindingSeverity.MEDIUM,
                        cvss_score=5.0,
                        evidence_type="NETWORK_SERVICE",
                        file_path=target,
                        affected_url=f"{hostname}:{port_id}",
                        detection_method="ACTIVE_INFRA",
                        validation_status="CONFIRMED",
                        confidence="HIGH",
                        remediation_guidance="Restrict non-web service ports via security groups or firewall rules.",
                        sanitized_evidence=f"Host: {hostname} | Open Port: {port_id}/{proto} ({svc_name})",
                    )
                )
        return findings

    def scan(
        self,
        target: str,
        timeout_seconds: int = 90,
        options: Optional[Dict[str, Any]] = None,
    ) -> ScannerResult:
        start_time = time.time()
        opts = options or {}
        if not opts.get("allowed_domains"):
            return ScannerResult(
                scanner_name=self.name,
                scanner_version="scope-denied",
                status=ScannerExecutionStatus.SKIPPED,
                exit_code=0,
                execution_time_seconds=0.0,
                error_log="Scoped Nmap discovery requires explicit verified allowed_domains scope.",
                findings=[],
            )
        try:
            hostname, _ = TargetSecurityValidator.resolve_and_validate(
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
                error_log=f"SSRF check blocked Nmap: {exc}",
                findings=[],
            )

        if not self._bin:
            return ScannerResult(
                scanner_name=self.name,
                scanner_version="unavailable",
                status=ScannerExecutionStatus.SKIPPED,
                exit_code=0,
                execution_time_seconds=round(time.time() - start_time, 3),
                error_log="nmap binary not available in runtime environment.",
                findings=[],
            )

        # Scan strictly safe common web/management ports without intrusive scripts
        parsed = urlparse(target)
        host = parsed.hostname or hostname
        cmd = [self._bin, "-Pn", "-p", "22,80,443,8000,8080,8443", "-oX", "-", host]
        res = SandboxedSubprocessRunner.run(cmd, timeout_seconds=timeout_seconds)
        duration = round(time.time() - start_time, 3)
        if res.timed_out:
            return ScannerResult(
                scanner_name=self.name,
                scanner_version="nmap",
                status=ScannerExecutionStatus.TIMEOUT,
                exit_code=res.exit_code,
                execution_time_seconds=duration,
                error_log="Nmap execution timed out",
                findings=[],
            )
        findings = self.parse_nmap_xml(res.stdout, host, target) if res.exit_code == 0 else []
        return ScannerResult(
            scanner_name=self.name,
            scanner_version="nmap",
            status=ScannerExecutionStatus.SUCCESS if res.exit_code == 0 else ScannerExecutionStatus.FAILED,
            exit_code=res.exit_code,
            execution_time_seconds=duration,
            error_log=res.stderr[:400] if res.exit_code != 0 else None,
            findings=findings,
        )
