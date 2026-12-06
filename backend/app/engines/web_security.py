import hashlib
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlencode
import httpx

from app.core.redactor import SecretRedactor
from app.core.ssrf import TargetSecurityValidator, SSRFValidationError
from app.models.finding import FindingCategory, FindingSeverity
from app.models.scan import ScannerExecutionStatus, ScannerName
from app.scanners.base import BaseScannerAdapter, NormalizedFindingData, ScannerResult


class WebActiveSecurityAdapter(BaseScannerAdapter):
    """
    Division 02 Expanded: Authorized Non-Destructive Active Web Application Probes.
    Checks reflected XSS canaries, open redirects, and exposed sensitive artifacts (.env, .git/HEAD).
    Strictly bounded by TargetSecurityValidator and AssetAuthorization allowed_domains.
    """

    VERSION = "1.0.0-native"

    @property
    def name(self) -> ScannerName:
        return ScannerName.WEB_ACTIVE_AUDIT

    def check_availability(self) -> Tuple[bool, str]:
        return True, f"Web Active Security Probes v{self.VERSION}"

    def scan(
        self,
        target: str,
        timeout_seconds: int = 60,
        options: Optional[Dict[str, Any]] = None,
    ) -> ScannerResult:
        start_time = time.time()
        opts = options or {}
        allowed_domains = opts.get("allowed_domains")
        allowed_ip_ranges = opts.get("allowed_ip_ranges")

        try:
            TargetSecurityValidator.resolve_and_validate(
                target,
                allowed_domains=allowed_domains,
                allowed_ip_ranges=allowed_ip_ranges,
            )
        except SSRFValidationError as exc:
            return ScannerResult(
                scanner_name=self.name,
                scanner_version=self.VERSION,
                status=ScannerExecutionStatus.FAILED,
                exit_code=1,
                execution_time_seconds=round(time.time() - start_time, 3),
                error_log=f"SSRF target validator blocked web active probe: {exc}",
                findings=[],
            )

        findings: List[NormalizedFindingData] = []
        canary = "sntl<rxss>9f"
        external_redirect_target = "https://untrusted.sentinel-check.invalid/"

        try:
            with httpx.Client(
                timeout=min(float(timeout_seconds), 15.0),
                follow_redirects=False,
                verify=True,
                trust_env=False,
            ) as client:
                # 1. Reflected XSS canary probe
                xss_url = f"{target}?{urlencode({'q': canary})}"
                r_xss = client.get(xss_url)
                ctype = r_xss.headers.get("content-type", "").lower()
                if "html" in ctype and canary in r_xss.text:
                    fp = hashlib.sha256(f"WEB:REFLECTED_XSS:{target}".encode()).hexdigest()
                    findings.append(NormalizedFindingData(
                        fingerprint=fp,
                        title="Reflected Cross-Site Scripting (XSS) Canary Unescaped in HTML Response",
                        description="Benign probe parameter containing angle brackets was reflected unescaped in an HTML response.",
                        category=FindingCategory.DAST,
                        scanner_name="WEB_ACTIVE_AUDIT",
                        scanner_rule_id="web.dast.reflected-xss-canary",
                        cwe_id="CWE-79",
                        severity=FindingSeverity.HIGH,
                        cvss_score=7.1,
                        evidence_type="HTTP_TRACE",
                        file_path=target,
                        sanitized_evidence=f"GET {xss_url} -> reflected unescaped canary '{canary}'",
                    ))

                # 2. Open Redirect probe
                redir_url = f"{target}?{urlencode({'next': external_redirect_target})}"
                r_redir = client.get(redir_url)
                loc = r_redir.headers.get("location", "")
                if r_redir.is_redirect and external_redirect_target in loc:
                    fp = hashlib.sha256(f"WEB:OPEN_REDIRECT:{target}".encode()).hexdigest()
                    findings.append(NormalizedFindingData(
                        fingerprint=fp,
                        title="Unvalidated Open Redirect via 'next' Query Parameter",
                        description="Target issues an HTTP redirect to an arbitrary external URL supplied in query parameter.",
                        category=FindingCategory.DAST,
                        scanner_name="WEB_ACTIVE_AUDIT",
                        scanner_rule_id="web.dast.open-redirect",
                        cwe_id="CWE-601",
                        severity=FindingSeverity.MEDIUM,
                        cvss_score=5.4,
                        evidence_type="HTTP_TRACE",
                        file_path=target,
                        sanitized_evidence=f"GET {redir_url} -> Location: {loc}",
                    ))

                # 3. Exposed sensitive files (.env, .git/HEAD)
                base_url = target if target.endswith("/") else target + "/"
                for rel_path, signature, title, cwe in (
                    (".git/HEAD", "ref: refs/", "Exposed Git Repository Metadata (/.git/HEAD)", "CWE-538"),
                    (".env", "=", "Exposed Environment Configuration File (/.env)", "CWE-200"),
                ):
                    probe_url = urljoin(base_url, rel_path)
                    TargetSecurityValidator.resolve_and_validate(probe_url, allowed_domains=allowed_domains)
                    r_file = client.get(probe_url)
                    if r_file.status_code == 200 and signature in r_file.text[:500]:
                        fp = hashlib.sha256(f"WEB:EXPOSED_FILE:{rel_path}:{target}".encode()).hexdigest()
                        findings.append(NormalizedFindingData(
                            fingerprint=fp,
                            title=title,
                            description=f"Sensitive internal file '{rel_path}' is publicly readable over HTTP.",
                            category=FindingCategory.DAST,
                            scanner_name="WEB_ACTIVE_AUDIT",
                            scanner_rule_id=f"web.dast.exposed-{rel_path.strip('.').replace('/', '-')}",
                            cwe_id=cwe,
                            severity=FindingSeverity.CRITICAL if rel_path == ".env" else FindingSeverity.HIGH,
                            cvss_score=9.1 if rel_path == ".env" else 7.5,
                            evidence_type="HTTP_TRACE",
                            file_path=probe_url,
                            sanitized_evidence=SecretRedactor.redact(f"GET {probe_url} -> HTTP 200\n{r_file.text[:200]}"),
                        ))
        except Exception as exc:
            return ScannerResult(
                scanner_name=self.name,
                scanner_version=self.VERSION,
                status=ScannerExecutionStatus.FAILED,
                exit_code=1,
                execution_time_seconds=round(time.time() - start_time, 3),
                error_log=f"Web active probe failed: {exc}",
                findings=findings,
            )

        return ScannerResult(
            scanner_name=self.name,
            scanner_version=self.VERSION,
            status=ScannerExecutionStatus.SUCCESS,
            exit_code=0,
            execution_time_seconds=round(time.time() - start_time, 3),
            findings=findings,
            is_emulated=False,
        )
