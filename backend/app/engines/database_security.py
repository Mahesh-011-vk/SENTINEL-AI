import hashlib
import os
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from app.core.redactor import SecretRedactor
from app.models.finding import FindingCategory, FindingSeverity
from app.models.scan import ScannerExecutionStatus, ScannerName
from app.scanners.base import BaseScannerAdapter, NormalizedFindingData, ScannerResult


IGNORE_DIRS = {".git", "node_modules", ".venv", "__pycache__"}
DB_PORT_PATTERN = re.compile(r'0\.0\.0\.0:(5432|3306|6379|27017|1433)')


class DatabaseSecurityAdapter(BaseScannerAdapter):
    """
    Division 07: Database Security Posture Engine.
    Audits database configurations, connection strings, TLS enforcement,
    authentication policies (pg_hba.conf / redis.conf), and public DB port bindings
    without ever querying production row data.
    """

    VERSION = "1.0.0-native"

    @property
    def name(self) -> ScannerName:
        return ScannerName.DATABASE_AUDIT

    def check_availability(self) -> Tuple[bool, str]:
        return True, f"Database Security Engine v{self.VERSION}"

    @staticmethod
    def _scan_file(path: str, rel_path: str) -> List[NormalizedFindingData]:
        findings: List[NormalizedFindingData] = []
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except OSError:
            return findings

        fname = os.path.basename(path).lower()
        for idx, raw in enumerate(lines, start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue

            if "sslmode=disable" in line.lower() or "ssl=false" in line.lower():
                fp = hashlib.sha256(f"DB:SSL_DISABLED:{rel_path}:{idx}".encode()).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title="Unencrypted Database Connection Configured (sslmode=disable)",
                    description="Database client or service explicitly disables TLS encryption in transit.",
                    category=FindingCategory.CONFIG,
                    scanner_name="DATABASE_AUDIT",
                    scanner_rule_id="db.transport.ssl-disabled",
                    cwe_id="CWE-319",
                    severity=FindingSeverity.HIGH,
                    cvss_score=7.4,
                    evidence_type="CODE_SNIPPET",
                    file_path=rel_path,
                    start_line=idx,
                    end_line=idx,
                    sanitized_evidence=SecretRedactor.redact(line),
                ))

            if fname == "pg_hba.conf" and re.search(r"\btrust\s*$", line):
                fp = hashlib.sha256(f"DB:PG_TRUST_AUTH:{rel_path}:{idx}".encode()).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title="PostgreSQL pg_hba.conf Permits Passwordless 'trust' Authentication",
                    description="PostgreSQL authentication rule allows connections without verifying credentials.",
                    category=FindingCategory.CONFIG,
                    scanner_name="DATABASE_AUDIT",
                    scanner_rule_id="db.postgres.trust-auth",
                    cwe_id="CWE-287",
                    severity=FindingSeverity.CRITICAL,
                    cvss_score=9.1,
                    evidence_type="CODE_SNIPPET",
                    file_path=rel_path,
                    start_line=idx,
                    end_line=idx,
                    sanitized_evidence=line,
                ))

            if fname == "redis.conf" and re.match(r"^protected-mode\s+no\b", line, re.IGNORECASE):
                fp = hashlib.sha256(f"DB:REDIS_PROTECTED_MODE:{rel_path}:{idx}".encode()).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title="Redis Configured With protected-mode Disabled",
                    description="Disabling Redis protected-mode exposes unauthenticated cache/broker instances on non-loopback interfaces.",
                    category=FindingCategory.CONFIG,
                    scanner_name="DATABASE_AUDIT",
                    scanner_rule_id="db.redis.protected-mode-off",
                    cwe_id="CWE-284",
                    severity=FindingSeverity.HIGH,
                    cvss_score=7.5,
                    evidence_type="CODE_SNIPPET",
                    file_path=rel_path,
                    start_line=idx,
                    end_line=idx,
                    sanitized_evidence=line,
                ))

            m_port = DB_PORT_PATTERN.search(line)
            if m_port:
                fp = hashlib.sha256(f"DB:EXPOSED_PORT:{rel_path}:{idx}".encode()).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title=f"Database Port {m_port.group(1)} Bound to All Interfaces (0.0.0.0)",
                    description="Database port is exposed on 0.0.0.0 rather than an internal network interface.",
                    category=FindingCategory.CONFIG,
                    scanner_name="DATABASE_AUDIT",
                    scanner_rule_id="db.network.public-port-binding",
                    cwe_id="CWE-284",
                    severity=FindingSeverity.HIGH,
                    cvss_score=7.5,
                    evidence_type="CODE_SNIPPET",
                    file_path=rel_path,
                    start_line=idx,
                    end_line=idx,
                    sanitized_evidence=SecretRedactor.redact(line),
                ))

        return findings

    def scan(
        self,
        target: str,
        timeout_seconds: int = 300,
        options: Optional[Dict[str, Any]] = None,
    ) -> ScannerResult:
        start_time = time.time()
        if not os.path.exists(target):
            return ScannerResult(
                scanner_name=self.name,
                scanner_version=self.VERSION,
                status=ScannerExecutionStatus.SKIPPED,
                exit_code=0,
                execution_time_seconds=0.0,
                error_log=f"Database target path not found: {target}",
                findings=[],
                is_emulated=False,
            )

        findings: List[NormalizedFindingData] = []
        base = os.path.dirname(target) if os.path.isfile(target) else target
        files = [target] if os.path.isfile(target) else [
            os.path.join(dp, fn)
            for dp, dnames, fnames in os.walk(target)
            for fn in fnames
            if not any(ig in dp.split(os.sep) for ig in IGNORE_DIRS)
        ]

        for fpath in files:
            lname = os.path.basename(fpath).lower()
            if lname.startswith(".env") or lname.endswith((".conf", ".yml", ".yaml", ".env", ".py", ".ts", ".json", ".toml")):
                findings.extend(self._scan_file(fpath, os.path.relpath(fpath, base or ".")))

        return ScannerResult(
            scanner_name=self.name,
            scanner_version=self.VERSION,
            status=ScannerExecutionStatus.SUCCESS,
            exit_code=0,
            execution_time_seconds=round(time.time() - start_time, 3),
            findings=findings,
            is_emulated=False,
        )
