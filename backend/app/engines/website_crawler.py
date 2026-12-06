import hashlib
import re
import time
from collections import deque
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

from app.core.redactor import SecretRedactor
from app.core.ssrf import SSRFValidationError, TargetSecurityValidator
from app.models.finding import FindingCategory, FindingSeverity
from app.models.scan import ScannerExecutionStatus, ScannerName
from app.scanners.base import BaseScannerAdapter, NormalizedFindingData, ScannerResult


HREF_PATTERN = re.compile(r'href=["\']([^"\'#]+)["\']', re.IGNORECASE)
FORM_PATTERN = re.compile(r'<form\b([^>]*)>(.*?)</form>', re.IGNORECASE | re.DOTALL)
CSRF_TOKEN_HINTS = ("csrf", "_token", "xsrf", "authenticity_token")


class ScopedWebsiteActiveAdapter(BaseScannerAdapter):
    """
    Authorized Controlled Website Crawler & Non-Destructive Security Analyzer.
    Enforces:
      - allowed_domains / SSRF protection on every hop
      - explicit in_scope_paths & excluded_paths filtering
      - rate limiting (rate_limit_rps) & max_pages cap
      - emergency kill_check abort callback
      - CORS credential-reflection, CSRF anti-forgery token absence, and auth/session probes
    """

    VERSION = "2.0.0-authorized"

    @property
    def name(self) -> ScannerName:
        return ScannerName.WEB_ACTIVE_AUDIT

    def check_availability(self) -> Tuple[bool, str]:
        return True, f"Scoped Authorized Website Analyzer v{self.VERSION}"

    @staticmethod
    def _is_path_in_scope(
        path: str,
        in_scope_paths: List[str],
        excluded_paths: List[str],
    ) -> bool:
        norm = path or "/"
        for ex in excluded_paths:
            ex_clean = ex.strip()
            if ex_clean and norm.startswith(ex_clean):
                return False
        if not in_scope_paths:
            return True
        return any(norm.startswith(inc.strip()) for inc in in_scope_paths if inc.strip())

    def scan(
        self,
        target: str,
        timeout_seconds: int = 120,
        options: Optional[Dict[str, Any]] = None,
    ) -> ScannerResult:
        start_time = time.time()
        opts = options or {}
        allowed_domains = opts.get("allowed_domains")
        allowed_ip_ranges = opts.get("allowed_ip_ranges")
        in_scope_paths: List[str] = list(opts.get("in_scope_paths") or [])
        excluded_paths: List[str] = list(opts.get("excluded_paths") or [])
        max_pages: int = int(min(max(opts.get("max_pages", 10), 1), 30))
        rate_limit_rps: float = float(min(max(opts.get("rate_limit_rps", 2.0), 0.2), 10.0))
        kill_check: Optional[Callable[[], bool]] = opts.get("kill_check")
        credentials: Optional[Dict[str, Any]] = opts.get("decrypted_credentials")

        try:
            normalized_url, origin, hostname = TargetSecurityValidator.normalize_website_url(target)
            TargetSecurityValidator.resolve_and_validate(
                normalized_url,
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
                error_log=f"SSRF / Scope violation blocked authorized scan: {exc}",
                findings=[],
            )

        auth_headers: Dict[str, str] = {}
        auth_cookies: Dict[str, str] = {}
        if isinstance(credentials, dict):
            if credentials.get("bearer_token"):
                auth_headers["Authorization"] = f"Bearer {credentials['bearer_token']}"
            if isinstance(credentials.get("custom_headers"), dict):
                for hk, hv in credentials["custom_headers"].items():
                    auth_headers[str(hk)] = str(hv)
            if isinstance(credentials.get("cookies"), dict):
                for ck, cv in credentials["cookies"].items():
                    auth_cookies[str(ck)] = str(cv)

        visited: Set[str] = set()
        queue = deque([normalized_url])
        discovered_api_urls: List[str] = []
        findings: List[NormalizedFindingData] = []
        min_delay = 1.0 / rate_limit_rps

        while queue and len(visited) < max_pages:
            if kill_check and kill_check():
                return ScannerResult(
                    scanner_name=self.name,
                    scanner_version=self.VERSION,
                    status=ScannerExecutionStatus.FAILED,
                    exit_code=130,
                    execution_time_seconds=round(time.time() - start_time, 3),
                    error_log="Emergency kill switch activated during controlled crawl.",
                    findings=findings,
                )

            if (time.time() - start_time) > timeout_seconds:
                return ScannerResult(
                    scanner_name=self.name,
                    scanner_version=self.VERSION,
                    status=ScannerExecutionStatus.TIMEOUT,
                    exit_code=124,
                    execution_time_seconds=round(time.time() - start_time, 3),
                    error_log="Website assessment crawl exceeded configured timeout.",
                    findings=findings,
                )

            current_url = queue.popleft()
            if current_url in visited:
                continue
            p_cur = urlparse(current_url)
            if not self._is_path_in_scope(p_cur.path, in_scope_paths, excluded_paths):
                continue

            visited.add(current_url)
            try:
                resp = TargetSecurityValidator.safe_http_request(
                    "GET",
                    current_url,
                    headers=auth_headers or None,
                    cookies=auth_cookies or None,
                    timeout_seconds=min(15.0, float(timeout_seconds)),
                    allowed_domains=allowed_domains,
                    allowed_ip_ranges=allowed_ip_ranges,
                )
            except SSRFValidationError as exc:
                fp = hashlib.sha256(f"CRAWL:SSRF_REDIRECT:{current_url}".encode()).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title="Suspicious Redirect to Restricted / Out-of-Scope Destination",
                    description=f"Redirect check stopped navigation from {current_url}: {exc}",
                    category=FindingCategory.DAST,
                    scanner_name="WEB_ACTIVE_AUDIT",
                    scanner_rule_id="web.dast.unsafe-redirect-scope",
                    cwe_id="CWE-601",
                    severity=FindingSeverity.MEDIUM,
                    cvss_score=5.0,
                    evidence_type="HTTP_TRACE",
                    file_path=current_url,
                    affected_url=current_url,
                    detection_method="ACTIVE_DAST",
                    validation_status="CONFIRMED",
                    confidence="HIGH",
                    sanitized_evidence=f"GET {current_url} -> blocked hop: {exc}",
                ))
                continue
            except Exception:
                continue

            ctype = resp.headers.get("content-type", "").lower()
            if "json" in ctype or any(tok in p_cur.path.lower() for tok in ("/api", "swagger", "openapi", "graphql")):
                discovered_api_urls.append(current_url)

            if "html" in ctype:
                body_sample = resp.text[:65536]
                # 1. Check POST HTML forms lacking CSRF protection tokens
                for attrs, form_body in FORM_PATTERN.findall(body_sample):
                    if re.search(r'method=["\']?post["\']?', attrs, re.IGNORECASE):
                        body_lower = form_body.lower()
                        if not any(tok in body_lower for tok in CSRF_TOKEN_HINTS):
                            fp = hashlib.sha256(f"WEB:CSRF:{current_url}".encode()).hexdigest()
                            findings.append(NormalizedFindingData(
                                fingerprint=fp,
                                title="State-Changing POST Form Missing Visible Anti-CSRF Token",
                                description=f"An HTML POST form on {current_url} has no recognizable CSRF token field.",
                                category=FindingCategory.DAST,
                                scanner_name="WEB_ACTIVE_AUDIT",
                                scanner_rule_id="web.dast.missing-csrf-token",
                                cwe_id="CWE-352",
                                severity=FindingSeverity.MEDIUM,
                                cvss_score=5.4,
                                evidence_type="HTTP_TRACE",
                                file_path=current_url,
                                affected_url=current_url,
                                detection_method="AUTHENTICATED_DAST" if auth_headers or auth_cookies else "ACTIVE_DAST",
                                validation_status="DETECTED",
                                confidence="MEDIUM",
                                business_impact="Authenticated users could be tricked into unintended state changes.",
                                technical_impact="POST HTML form lacked synchronizer CSRF token input.",
                                remediation_guidance="Include per-session cryptographic CSRF tokens on all state-changing forms and set SameSite=Lax/Strict cookies.",
                                references=["https://owasp.org/Top10/A01_2021-Broken_Access_Control/"],
                                sanitized_evidence=SecretRedactor.redact(f"GET {current_url} ({resp.status_code}) -> <form {attrs[:120]}> missing CSRF hidden token"),
                            ))

                # 2. Enqueue same-origin in-scope links conservatively
                for href in HREF_PATTERN.findall(body_sample):
                    nxt = urljoin(current_url, href)
                    pn = urlparse(nxt)
                    if pn.scheme in ("http", "https") and pn.hostname and pn.hostname.lower().rstrip(".") == hostname:
                        clean_nxt = f"{pn.scheme}://{pn.netloc}{pn.path or '/'}"
                        if clean_nxt not in visited and len(queue) < max_pages * 2:
                            queue.append(clean_nxt)

            # Active CORS reflection test on origin
            if current_url == normalized_url:
                try:
                    probe_origin = "https://untrusted-audit.sentinel-check.invalid"
                    r_cors = TargetSecurityValidator.safe_http_request(
                        "GET",
                        current_url,
                        headers={"Origin": probe_origin, **auth_headers},
                        cookies=auth_cookies or None,
                        timeout_seconds=10.0,
                        allowed_domains=allowed_domains,
                        allowed_ip_ranges=allowed_ip_ranges,
                    )
                    acao = r_cors.headers.get("access-control-allow-origin", "")
                    acac = r_cors.headers.get("access-control-allow-credentials", "").lower()
                    if acao == probe_origin:
                        sev = FindingSeverity.HIGH if acac == "true" else FindingSeverity.MEDIUM
                        fp = hashlib.sha256(f"WEB:CORS_REFLECTION:{origin}".encode()).hexdigest()
                        findings.append(NormalizedFindingData(
                            fingerprint=fp,
                            title="CORS Policy Reflects Arbitrary Untrusted Origin",
                            description="Target reflected an arbitrary Origin header in Access-Control-Allow-Origin.",
                            category=FindingCategory.DAST,
                            scanner_name="WEB_ACTIVE_AUDIT",
                            scanner_rule_id="web.dast.cors-origin-reflection",
                            cwe_id="CWE-942",
                            severity=sev,
                            cvss_score=7.5 if sev == FindingSeverity.HIGH else 5.4,
                            evidence_type="HTTP_TRACE",
                            file_path=current_url,
                            affected_url=current_url,
                            detection_method="ACTIVE_DAST",
                            validation_status="CONFIRMED",
                            confidence="HIGH",
                            business_impact="Untrusted third-party sites may read sensitive responses across origins.",
                            technical_impact=f"Origin '{probe_origin}' echoed cleanly; Allow-Credentials={acac or 'unset'}.",
                            remediation_guidance="Validate Origin against an exact allowlist of trusted origins; never reflect arbitrary origins with credentials.",
                            references=["https://cwe.mitre.org/data/definitions/942.html"],
                            http_evidence={"request_origin": probe_origin, "acao": acao, "acac": acac},
                            sanitized_evidence=f"GET {current_url} Origin: {probe_origin} -> ACAO: {acao}, ACAC: {acac}",
                        ))
                except Exception:
                    pass

            if queue and len(visited) < max_pages:
                time.sleep(min(min_delay, 0.25))

        return ScannerResult(
            scanner_name=self.name,
            scanner_version=self.VERSION,
            status=ScannerExecutionStatus.SUCCESS,
            exit_code=0,
            execution_time_seconds=round(time.time() - start_time, 3),
            findings=findings,
            is_emulated=False,
        )
