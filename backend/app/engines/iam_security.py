import hashlib
import os
import re
import time
from typing import Any, Dict, List, Optional, Tuple
import httpx

from app.core.redactor import SecretRedactor
from app.core.ssrf import TargetSecurityValidator, SSRFValidationError
from app.models.finding import FindingCategory, FindingSeverity
from app.models.scan import ScannerExecutionStatus, ScannerName
from app.scanners.base import BaseScannerAdapter, NormalizedFindingData, ScannerResult


IGNORE_DIRS = {".git", "node_modules", ".venv", "__pycache__", ".next"}
CODE_EXTS = {".py", ".ts", ".tsx", ".js", ".jsx"}


class IAMSecurityAdapter(BaseScannerAdapter):
    """
    Division 08: Identity & Access Security Engine.
    Detects JWT signature verification bypasses, alg=none acceptance,
    weak password hashing (MD5/SHA1), and permissive CORS credential policies.
    """

    VERSION = "1.0.0-native"

    @property
    def name(self) -> ScannerName:
        return ScannerName.IAM_AUDIT

    def check_availability(self) -> Tuple[bool, str]:
        return True, f"Identity & Access Security Engine v{self.VERSION}"

    @staticmethod
    def scan_directory(root_dir: str) -> List[NormalizedFindingData]:
        findings: List[NormalizedFindingData] = []
        for dp, dnames, fnames in os.walk(root_dir):
            dnames[:] = [d for d in dnames if d not in IGNORE_DIRS]
            for fname in fnames:
                _, ext = os.path.splitext(fname.lower())
                if ext not in CODE_EXTS:
                    continue
                fpath = os.path.join(dp, fname)
                rel = os.path.relpath(fpath, root_dir)
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                        lines = content.splitlines()
                except OSError:
                    continue

                for idx, line in enumerate(lines, start=1):
                    if re.search(r'verify_signature["\']?\s*:\s*False|jwt\.decode\([^)]*verify\s*=\s*False', line):
                        fp = hashlib.sha256(f"IAM:JWT_NOVERIFY:{rel}:{idx}".encode()).hexdigest()
                        findings.append(NormalizedFindingData(
                            fingerprint=fp,
                            title="JWT Signature Verification Disabled",
                            description="JWT token decoding explicitly disables signature verification, enabling token forgery.",
                            category=FindingCategory.SAST,
                            scanner_name="IAM_AUDIT",
                            scanner_rule_id="IAM-01-JWT-VERIFY-DISABLED",
                            cwe_id="CWE-347",
                            severity=FindingSeverity.CRITICAL,
                            cvss_score=9.1,
                            evidence_type="CODE_SNIPPET",
                            file_path=rel,
                            start_line=idx,
                            end_line=idx,
                            sanitized_evidence=SecretRedactor.redact(line.strip()),
                        ))

                    if re.search(r'algorithms?\s*=\s*(?:\[\s*)?["\']none["\']', line, re.IGNORECASE):
                        fp = hashlib.sha256(f"IAM:JWT_NONE:{rel}:{idx}".encode()).hexdigest()
                        findings.append(NormalizedFindingData(
                            fingerprint=fp,
                            title="Insecure JWT 'none' Algorithm Permitted",
                            description="JWT validation permits the unsigned 'none' algorithm.",
                            category=FindingCategory.SAST,
                            scanner_name="IAM_AUDIT",
                            scanner_rule_id="IAM-02-JWT-NONE-ALG",
                            cwe_id="CWE-327",
                            severity=FindingSeverity.CRITICAL,
                            cvss_score=9.0,
                            evidence_type="CODE_SNIPPET",
                            file_path=rel,
                            start_line=idx,
                            end_line=idx,
                            sanitized_evidence=line.strip(),
                        ))

                    if re.search(r'hashlib\.(?:md5|sha1)\s*\(', line) and re.search(r'pass|pwd|secret|token', line, re.IGNORECASE):
                        fp = hashlib.sha256(f"IAM:WEAK_HASH:{rel}:{idx}".encode()).hexdigest()
                        findings.append(NormalizedFindingData(
                            fingerprint=fp,
                            title="Weak Cryptographic Hash Used for Password/Credential Storage",
                            description="MD5/SHA1 is fast and unsalted; use Argon2id or bcrypt (cost >= 12) for passwords.",
                            category=FindingCategory.SAST,
                            scanner_name="IAM_AUDIT",
                            scanner_rule_id="IAM-03-WEAK-PASSWORD-HASH",
                            cwe_id="CWE-916",
                            severity=FindingSeverity.HIGH,
                            cvss_score=7.5,
                            evidence_type="CODE_SNIPPET",
                            file_path=rel,
                            start_line=idx,
                            end_line=idx,
                            sanitized_evidence=line.strip(),
                        ))

                if re.search(r'allow_origins\s*=\s*\[\s*["\']\*["\']\s*\]', content) and re.search(r'allow_credentials\s*=\s*True', content):
                    fp = hashlib.sha256(f"IAM:CORS_CREDS:{rel}".encode()).hexdigest()
                    findings.append(NormalizedFindingData(
                        fingerprint=fp,
                        title="CORS Wildcard Origin Combined With allow_credentials=True",
                        description="Allowing wildcard origins alongside credentials risks cross-origin session hijacking.",
                        category=FindingCategory.CONFIG,
                        scanner_name="IAM_AUDIT",
                        scanner_rule_id="IAM-04-CORS-WILDCARD-CREDENTIALS",
                        cwe_id="CWE-942",
                        severity=FindingSeverity.HIGH,
                        cvss_score=7.4,
                        evidence_type="CODE_SNIPPET",
                        file_path=rel,
                        sanitized_evidence="allow_origins=['*'] + allow_credentials=True",
                    ))

        return findings

    @staticmethod
    def probe_jwt_none_acceptance(target_url: str, allowed_domains: Optional[List[str]] = None) -> List[NormalizedFindingData]:
        findings: List[NormalizedFindingData] = []
        TargetSecurityValidator.resolve_and_validate(target_url, allowed_domains=allowed_domains)
        # Standard unsigned JWT (alg=none, sub=admin)
        unsigned_jwt = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJBRE1JTiJ9."
        with httpx.Client(timeout=10.0, follow_redirects=False, verify=True) as client:
            resp = client.get(target_url, headers={"Authorization": f"Bearer {unsigned_jwt}"})
            if resp.status_code == 200:
                fp = hashlib.sha256(f"IAM:LIVE_ALG_NONE:{target_url}".encode()).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title="Target Accepted Unsigned 'alg=none' JWT Token",
                    description="Protected endpoint returned HTTP 200 when presented with an unsigned JWT using alg=none.",
                    category=FindingCategory.DAST,
                    scanner_name="IAM_AUDIT",
                    scanner_rule_id="IAM-05-LIVE-JWT-NONE-ACCEPTED",
                    cwe_id="CWE-347",
                    severity=FindingSeverity.CRITICAL,
                    cvss_score=9.4,
                    evidence_type="HTTP_TRACE",
                    file_path=target_url,
                    sanitized_evidence=f"GET {target_url} with alg=none JWT -> HTTP 200",
                ))
        return findings

    def scan(
        self,
        target: str,
        timeout_seconds: int = 300,
        options: Optional[Dict[str, Any]] = None,
    ) -> ScannerResult:
        start_time = time.time()
        opts = options or {}

        if target.startswith(("http://", "https://")):
            if not opts.get("probe_auth_endpoint"):
                return ScannerResult(
                    scanner_name=self.name,
                    scanner_version=self.VERSION,
                    status=ScannerExecutionStatus.SKIPPED,
                    exit_code=0,
                    execution_time_seconds=0.0,
                    error_log="Live IAM endpoint check requires explicit probe_auth_endpoint authorization option.",
                    findings=[],
                    is_emulated=False,
                )
            try:
                live = self.probe_jwt_none_acceptance(target, allowed_domains=opts.get("allowed_domains"))
                return ScannerResult(
                    scanner_name=self.name,
                    scanner_version=self.VERSION,
                    status=ScannerExecutionStatus.SUCCESS,
                    exit_code=0,
                    execution_time_seconds=round(time.time() - start_time, 3),
                    findings=live,
                    is_emulated=False,
                )
            except (SSRFValidationError, Exception) as exc:
                return ScannerResult(
                    scanner_name=self.name,
                    scanner_version=self.VERSION,
                    status=ScannerExecutionStatus.FAILED,
                    exit_code=1,
                    execution_time_seconds=round(time.time() - start_time, 3),
                    error_log=f"IAM live probe failed: {exc}",
                    findings=[],
                )

        if not os.path.exists(target):
            return ScannerResult(
                scanner_name=self.name,
                scanner_version=self.VERSION,
                status=ScannerExecutionStatus.SKIPPED,
                exit_code=0,
                execution_time_seconds=0.0,
                error_log=f"IAM target path not found: {target}",
                findings=[],
                is_emulated=False,
            )

        return ScannerResult(
            scanner_name=self.name,
            scanner_version=self.VERSION,
            status=ScannerExecutionStatus.SUCCESS,
            exit_code=0,
            execution_time_seconds=round(time.time() - start_time, 3),
            findings=self.scan_directory(target),
            is_emulated=False,
        )
