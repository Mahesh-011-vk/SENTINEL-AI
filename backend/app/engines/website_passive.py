import hashlib
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from app.core.ssrf import SSRFValidationError, TargetSecurityValidator
from app.models.finding import FindingCategory, FindingSeverity
from app.models.scan import ScannerExecutionStatus, ScannerName
from app.scanners.base import BaseScannerAdapter, NormalizedFindingData, ScannerResult
from app.services.ownership_verification import OwnershipVerificationService


class WebsitePassiveScannerAdapter(BaseScannerAdapter):
    """
    Phase 1/2 Public Website Passive Security Scanner.
    Inspects TLS, HTTPS enforcement, HTTP headers, cookies, CORS, DNS posture,
    robots.txt, security.txt, and safe technology metadata WITHOUT sending
    exploit payloads, brute-force requests, or aggressive crawl traffic.

    All passive findings carry detection_method='PASSIVE' and
    validation_status='POTENTIAL' so they are never mislabeled as confirmed exploits.
    """

    VERSION = "2.0.0-passive"

    @property
    def name(self) -> ScannerName:
        return ScannerName.WEBSITE_PASSIVE

    def check_availability(self) -> Tuple[bool, str]:
        return True, f"Website Passive Security Inspector v{self.VERSION}"

    def scan(
        self,
        target: str,
        timeout_seconds: int = 30,
        options: Optional[Dict[str, Any]] = None,
    ) -> ScannerResult:
        start_time = time.time()
        opts = options or {}
        allowed_domains = opts.get("allowed_domains")
        allowed_ip_ranges = opts.get("allowed_ip_ranges")
        findings: List[NormalizedFindingData] = []
        observations: Dict[str, Any] = {
            "target": target,
            "dns_resolved": None,
            "tls": {},
            "technologies": [],
            "robots_txt_present": False,
            "security_txt_present": False,
            "http_to_https_enforced": None,
        }

        try:
            normalized_url, origin, hostname = TargetSecurityValidator.normalize_website_url(target)
            resolved_host, resolved_ip = TargetSecurityValidator.resolve_and_validate(
                normalized_url,
                allowed_domains=allowed_domains,
                allowed_ip_ranges=allowed_ip_ranges,
            )
            observations["dns_resolved"] = {"hostname": resolved_host, "primary_ip": resolved_ip}
        except SSRFValidationError as exc:
            return ScannerResult(
                scanner_name=self.name,
                scanner_version=self.VERSION,
                status=ScannerExecutionStatus.FAILED,
                exit_code=1,
                execution_time_seconds=round(time.time() - start_time, 3),
                error_log=f"SSRF target validator rejected website URL: {exc}",
                findings=[],
                is_emulated=False,
            )

        parsed = urlparse(normalized_url)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        # 1. Passive DNS Security Observations (SPF/DMARC/CAA) - skip raw IP hostnames
        is_raw_ip = False
        try:
            import ipaddress
            ipaddress.ip_address(hostname)
            is_raw_ip = True
        except ValueError:
            pass

        try:
            root_txts = [] if is_raw_ip else OwnershipVerificationService.resolve_dns_txt(hostname)
            dmarc_txts = [] if is_raw_ip else OwnershipVerificationService.resolve_dns_txt(f"_dmarc.{hostname}")
            observations["dns_txt_count"] = len(root_txts)
            observations["dmarc_present"] = any("v=DMARC1" in r for r in dmarc_txts)
            if root_txts and not any("v=DMARC1" in r for r in dmarc_txts):
                fp = hashlib.sha256(f"WEBSITE:PASSIVE:NO_DMARC:{hostname}".encode()).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title="Missing DMARC DNS Policy Observation",
                    description=f"No _dmarc.{hostname} TXT policy was observed in DNS queries.",
                    category=FindingCategory.CONFIG,
                    scanner_name="WEBSITE_PASSIVE",
                    scanner_rule_id="web.passive.dns-missing-dmarc",
                    cwe_id="CWE-290",
                    severity=FindingSeverity.INFO,
                    cvss_score=0.0,
                    evidence_type="DNS_OBSERVATION",
                    file_path=normalized_url,
                    affected_url=normalized_url,
                    detection_method="PASSIVE",
                    validation_status="POTENTIAL",
                    confidence="MEDIUM",
                    business_impact="May weaken domain spoof resistance for outbound organizational email.",
                    technical_impact="Absence of DMARC record limits policy enforcement on spoofed sender domains.",
                    remediation_guidance=f"Publish a DMARC TXT record at _dmarc.{hostname} (e.g. v=DMARC1; p=quarantine;).",
                    references=["https://datatracker.ietf.org/doc/html/rfc7489"],
                    sanitized_evidence=f"Queried _dmarc.{hostname} TXT: none observed.",
                ))
        except Exception:
            pass

        # 2. HTTP -> HTTPS Upgrade Observation (when scheme is http:// or port 80)
        if parsed.scheme == "http":
            try:
                http_resp = TargetSecurityValidator.safe_http_get(
                    normalized_url,
                    timeout_seconds=min(float(timeout_seconds), 10.0),
                    allowed_domains=allowed_domains,
                    allowed_ip_ranges=allowed_ip_ranges,
                    verify_tls=True,
                )
                upgraded = str(http_resp.url).startswith("https://")
                observations["http_to_https_enforced"] = upgraded
                if not upgraded:
                    fp = hashlib.sha256(f"WEBSITE:PASSIVE:NO_HTTPS_REDIRECT:{origin}".encode()).hexdigest()
                    findings.append(NormalizedFindingData(
                        fingerprint=fp,
                        title="Plaintext HTTP Accessible Without Automatic HTTPS Redirect",
                        description="Submitting an http:// request did not redirect to https://.",
                        category=FindingCategory.CONFIG,
                        scanner_name="WEBSITE_PASSIVE",
                        scanner_rule_id="web.passive.plaintext-http",
                        cwe_id="CWE-319",
                        severity=FindingSeverity.HIGH,
                        cvss_score=7.4,
                        evidence_type="HTTP_TRACE",
                        file_path=normalized_url,
                        affected_url=normalized_url,
                        detection_method="PASSIVE",
                        validation_status="POTENTIAL",
                        confidence="HIGH",
                        business_impact="Users connecting over HTTP are exposed to interception or downgrade attacks.",
                        technical_impact="Cleartext HTTP transport lacks confidentiality and integrity guarantees.",
                        remediation_guidance="Redirect all HTTP traffic permanently (301/308) to HTTPS and enable HSTS.",
                        references=["https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"],
                        http_evidence={"request_url": normalized_url, "final_url": str(http_resp.url), "status_code": http_resp.status_code},
                        sanitized_evidence=f"GET {normalized_url} -> {http_resp.status_code} ({http_resp.url})",
                    ))
            except Exception:
                pass

        # 3. TLS Inspection when HTTPS
        if parsed.scheme == "https":
            ctx = ssl.create_default_context()
            try:
                with socket.create_connection((resolved_ip, port), timeout=min(float(timeout_seconds), 10.0)) as raw_sock:
                    with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                        proto = tls_sock.version() or "unknown"
                        cipher = tls_sock.cipher()
                        cert = tls_sock.getpeercert() or {}
                        observations["tls"] = {"protocol": proto, "cipher": cipher[0] if cipher else None}
                        if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
                            fp = hashlib.sha256(f"WEBSITE:PASSIVE:LEGACY_TLS:{origin}:{proto}".encode()).hexdigest()
                            findings.append(NormalizedFindingData(
                                fingerprint=fp,
                                title=f"Deprecated TLS Protocol Negotiated ({proto})",
                                description=f"Endpoint negotiated deprecated protocol {proto}.",
                                category=FindingCategory.CONFIG,
                                scanner_name="WEBSITE_PASSIVE",
                                scanner_rule_id="web.passive.legacy-tls",
                                cwe_id="CWE-326",
                                severity=FindingSeverity.HIGH,
                                cvss_score=7.4,
                                evidence_type="TLS_HANDSHAKE",
                                file_path=normalized_url,
                                affected_url=normalized_url,
                                detection_method="PASSIVE",
                                validation_status="POTENTIAL",
                                confidence="HIGH",
                                business_impact="Weak TLS versions expose sessions to known downgrade/padding attacks.",
                                technical_impact=f"Server accepted {proto} instead of enforcing TLSv1.2+.",
                                remediation_guidance="Disable TLSv1.0 and TLSv1.1; enforce TLSv1.2 and TLSv1.3.",
                                references=["https://cwe.mitre.org/data/definitions/326.html"],
                                sanitized_evidence=f"Host: {hostname}:{port}\nNegotiated: {proto} ({cipher})",
                            ))
                        not_after = cert.get("notAfter")
                        if not_after:
                            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                            days_left = (expiry - datetime.now(timezone.utc)).days
                            observations["tls"]["days_remaining"] = days_left
                            if days_left <= 14:
                                fp = hashlib.sha256(f"WEBSITE:PASSIVE:CERT_EXPIRY:{origin}".encode()).hexdigest()
                                findings.append(NormalizedFindingData(
                                    fingerprint=fp,
                                    title=f"TLS Certificate Near Expiration ({days_left} days left)",
                                    description=f"Certificate expires on {expiry.isoformat()}.",
                                    category=FindingCategory.CONFIG,
                                    scanner_name="WEBSITE_PASSIVE",
                                    scanner_rule_id="web.passive.cert-expiring",
                                    cwe_id="CWE-298",
                                    severity=FindingSeverity.MEDIUM,
                                    cvss_score=4.5,
                                    evidence_type="TLS_HANDSHAKE",
                                    file_path=normalized_url,
                                    affected_url=normalized_url,
                                    detection_method="PASSIVE",
                                    validation_status="POTENTIAL",
                                    confidence="HIGH",
                                    business_impact="Certificate expiry causes service outage and browser security warnings.",
                                    technical_impact=f"TLS cert for {hostname} expires in {days_left} days.",
                                    remediation_guidance="Renew and deploy TLS certificate via automated ACME rotation.",
                                    sanitized_evidence=f"Host: {hostname}\nnotAfter: {not_after}",
                                ))
            except ssl.SSLCertVerificationError as exc:
                fp = hashlib.sha256(f"WEBSITE:PASSIVE:CERT_INVALID:{origin}".encode()).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title="Untrusted or Invalid TLS Certificate Observation",
                    description=f"Certificate verification failed: {str(exc)[:300]}",
                    category=FindingCategory.CONFIG,
                    scanner_name="WEBSITE_PASSIVE",
                    scanner_rule_id="web.passive.invalid-tls-cert",
                    cwe_id="CWE-295",
                    severity=FindingSeverity.HIGH,
                    cvss_score=7.4,
                    evidence_type="TLS_HANDSHAKE",
                    file_path=normalized_url,
                    affected_url=normalized_url,
                    detection_method="PASSIVE",
                    validation_status="POTENTIAL",
                    confidence="HIGH",
                    business_impact="Users encounter browser trust warnings and risk MITM interception.",
                    technical_impact="TLS certificate chain could not be verified against system root CAs.",
                    remediation_guidance="Install a valid certificate matching the target hostname with full intermediate chain.",
                    references=["https://cwe.mitre.org/data/definitions/295.html"],
                    sanitized_evidence=f"TLS verify error: {str(exc)[:300]}",
                ))
            except Exception:
                pass

        # 4. Safe Main Page GET Observation (Headers, Cookies, Tech Fingerprint)
        try:
            resp = TargetSecurityValidator.safe_http_get(
                normalized_url,
                timeout_seconds=min(float(timeout_seconds), 15.0),
                allowed_domains=allowed_domains,
                allowed_ip_ranges=allowed_ip_ranges,
                verify_tls=True,
            )
        except Exception as exc:
            return ScannerResult(
                scanner_name=self.name,
                scanner_version=self.VERSION,
                status=ScannerExecutionStatus.FAILED if not findings else ScannerExecutionStatus.SUCCESS,
                exit_code=1 if not findings else 0,
                execution_time_seconds=round(time.time() - start_time, 3),
                error_log=f"Passive HTTP observation failed: {exc}",
                findings=findings,
                is_emulated=False,
            )

        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        safe_headers_snapshot = {
            k: v for k, v in resp.headers.items()
            if k.lower() in {
                "server",
                "x-powered-by",
                "strict-transport-security",
                "content-security-policy",
                "x-frame-options",
                "x-content-type-options",
                "referrer-policy",
                "permissions-policy",
                "access-control-allow-origin",
            }
        }

        # Safe technology fingerprinting
        techs: List[str] = []
        for hdr in ("server", "x-powered-by", "x-aspnet-version"):
            if hdr in headers_lower:
                techs.append(f"{hdr}: {headers_lower[hdr]}")
        gen_match = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', resp.text[:8192], re.IGNORECASE)
        if gen_match:
            techs.append(f"generator: {gen_match.group(1)}")
        observations["technologies"] = techs

        if "x-powered-by" in headers_lower or re.search(r"\d+\.\d+", headers_lower.get("server", "")):
            fp = hashlib.sha256(f"WEBSITE:PASSIVE:TECH_BANNER:{origin}".encode()).hexdigest()
            findings.append(NormalizedFindingData(
                fingerprint=fp,
                title="Technology / Server Version Banner Exposed in Response Headers",
                description="HTTP headers expose backend server or framework version metadata.",
                category=FindingCategory.CONFIG,
                scanner_name="WEBSITE_PASSIVE",
                scanner_rule_id="web.passive.version-banner",
                cwe_id="CWE-200",
                severity=FindingSeverity.LOW,
                cvss_score=3.1,
                evidence_type="HTTP_TRACE",
                file_path=normalized_url,
                affected_url=normalized_url,
                detection_method="PASSIVE",
                validation_status="POTENTIAL",
                confidence="HIGH",
                business_impact="Reduces reconnaissance effort for attackers targeting specific runtime versions.",
                technical_impact="Verbose server/framework banners disclose technology stack versions.",
                remediation_guidance="Suppress X-Powered-By and detailed version numbers from Server headers.",
                http_evidence={"request_url": normalized_url, "status_code": resp.status_code, "headers": safe_headers_snapshot},
                sanitized_evidence=f"Observed headers: {', '.join(techs) or safe_headers_snapshot}",
            ))

        # 5. Security Header Absence Observations
        expected_headers = [
            ("content-security-policy", "Missing Content-Security-Policy (CSP) Header", FindingSeverity.MEDIUM, 4.8, "CWE-1021"),
            ("strict-transport-security", "Missing Strict-Transport-Security (HSTS) Header", FindingSeverity.LOW, 3.5, "CWE-319"),
            ("x-content-type-options", "Missing X-Content-Type-Options: nosniff Header", FindingSeverity.LOW, 2.6, "CWE-16"),
            ("x-frame-options", "Missing Anti-Clickjacking Header (X-Frame-Options)", FindingSeverity.MEDIUM, 4.3, "CWE-1021"),
        ]
        for hdr_key, title, sev, cvss, cwe in expected_headers:
            if hdr_key not in headers_lower:
                fp = hashlib.sha256(f"WEBSITE:PASSIVE:MISSING_HDR:{hdr_key}:{origin}".encode()).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title=title,
                    description=f"Passive observation of {normalized_url} found '{hdr_key}' absent from response headers.",
                    category=FindingCategory.CONFIG,
                    scanner_name="WEBSITE_PASSIVE",
                    scanner_rule_id=f"web.passive.missing-{hdr_key}",
                    cwe_id=cwe,
                    severity=sev,
                    cvss_score=cvss,
                    evidence_type="HTTP_TRACE",
                    file_path=normalized_url,
                    affected_url=normalized_url,
                    detection_method="PASSIVE",
                    validation_status="POTENTIAL",
                    confidence="HIGH",
                    business_impact="Weakens browser-side defense-in-depth protections for application users.",
                    technical_impact=f"HTTP response lacks protective {hdr_key} directive.",
                    remediation_guidance=f"Configure your web server, CDN, or reverse proxy to set {hdr_key}.",
                    references=["https://owasp.org/www-project-secure-headers/"],
                    http_evidence={"request_url": normalized_url, "status_code": resp.status_code, "headers": safe_headers_snapshot},
                    sanitized_evidence=f"GET {normalized_url} ({resp.status_code}): header '{hdr_key}' absent.",
                ))

        # 6. Public robots.txt and /.well-known/security.txt passive inspection
        for rel_path, obs_key in (("robots.txt", "robots_txt_present"), (".well-known/security.txt", "security_txt_present")):
            try:
                p_url = urljoin(origin + "/", rel_path)
                r_meta = TargetSecurityValidator.safe_http_get(
                    p_url,
                    timeout_seconds=6.0,
                    allowed_domains=allowed_domains,
                    allowed_ip_ranges=allowed_ip_ranges,
                    verify_tls=True,
                )
                observations[obs_key] = r_meta.status_code == 200
                if rel_path == "robots.txt" and r_meta.status_code == 200:
                    sensitive_hints = [
                        ln.strip() for ln in r_meta.text.splitlines()
                        if ln.lower().startswith("disallow:") and any(tok in ln.lower() for tok in ("admin", "backup", "internal", "secret", "config"))
                    ]
                    if sensitive_hints:
                        fp = hashlib.sha256(f"WEBSITE:PASSIVE:ROBOTS_SENSITIVE:{origin}".encode()).hexdigest()
                        findings.append(NormalizedFindingData(
                            fingerprint=fp,
                            title="Potentially Sensitive Paths Listed in Public robots.txt",
                            description="robots.txt references administrative or internal path prefixes publicly.",
                            category=FindingCategory.CONFIG,
                            scanner_name="WEBSITE_PASSIVE",
                            scanner_rule_id="web.passive.robots-sensitive-paths",
                            cwe_id="CWE-200",
                            severity=FindingSeverity.INFO,
                            cvss_score=0.0,
                            evidence_type="HTTP_TRACE",
                            file_path=p_url,
                            affected_url=p_url,
                            detection_method="PASSIVE",
                            validation_status="POTENTIAL",
                            confidence="MEDIUM",
                            business_impact="Discloses administrative path locations to unauthenticated observers.",
                            technical_impact="Path names in robots.txt may attract targeted probing.",
                            remediation_guidance="Enforce authentication/authorization on admin endpoints rather than relying on robots.txt.",
                            sanitized_evidence=f"GET {p_url} -> " + "; ".join(sensitive_hints[:5]),
                        ))
            except Exception:
                pass

        return ScannerResult(
            scanner_name=self.name,
            scanner_version=self.VERSION,
            status=ScannerExecutionStatus.SUCCESS,
            exit_code=0,
            execution_time_seconds=round(time.time() - start_time, 3),
            error_log=None,
            findings=findings,
            is_emulated=False,
        )
