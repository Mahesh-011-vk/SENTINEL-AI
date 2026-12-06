import hashlib
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urlparse
import httpx
from typing import List, Optional, Dict, Any, Tuple
from app.scanners.base import BaseScannerAdapter, ScannerResult, NormalizedFindingData
from app.models.scan import ScannerName, ScannerExecutionStatus
from app.models.finding import FindingCategory, FindingSeverity
from app.core.ssrf import TargetSecurityValidator, SSRFValidationError


class ConfigAuditAdapter(BaseScannerAdapter):
    """
    Native security configuration, live TLS certificate/protocol inspection,
    cookie flag, CORS, and HTTP header inspection adapter.
    Enforces SSRF prevention and redirect hop validation on every target.
    """

    VERSION = "1.4.0-native"

    RECOMMENDED_HEADERS = {
        "Strict-Transport-Security": {
            "title": "Missing HTTP Strict Transport Security (HSTS) Header",
            "desc": "The server does not enforce encrypted HTTPS communication via HSTS header.",
            "cwe": "CWE-319",
            "severity": FindingSeverity.LOW,
            "cvss": 3.5
        },
        "Content-Security-Policy": {
            "title": "Missing Content-Security-Policy (CSP) Header",
            "desc": "The web application lacks a Content-Security-Policy to mitigate Cross-Site Scripting (XSS).",
            "cwe": "CWE-1021",
            "severity": FindingSeverity.MEDIUM,
            "cvss": 4.8
        },
        "X-Content-Type-Options": {
            "title": "Missing X-Content-Type-Options Header",
            "desc": "The server lacks 'X-Content-Type-Options: nosniff' header, leaving MIME-sniffing attacks possible.",
            "cwe": "CWE-16",
            "severity": FindingSeverity.LOW,
            "cvss": 2.6
        },
        "X-Frame-Options": {
            "title": "Missing Anti-Clickjacking Header (X-Frame-Options)",
            "desc": "The application lacks frame-ancestors CSP or X-Frame-Options header, risking Clickjacking.",
            "cwe": "CWE-1021",
            "severity": FindingSeverity.MEDIUM,
            "cvss": 4.3
        },
        "Referrer-Policy": {
            "title": "Missing or Permissive Referrer-Policy Header",
            "desc": "The server does not restrict referrer leakage to external domains.",
            "cwe": "CWE-200",
            "severity": FindingSeverity.INFO,
            "cvss": 2.0
        }
    }

    @property
    def name(self) -> ScannerName:
        return ScannerName.CONFIG_AUDIT

    def check_availability(self) -> Tuple[bool, str]:
        return True, self.VERSION

    @staticmethod
    def inspect_tls(target: str, hostname: str, resolved_ip: str, port: int, timeout_seconds: float) -> List[NormalizedFindingData]:
        """Inspect negotiated TLS protocol version, cipher suite, and certificate expiration."""
        tls_findings: List[NormalizedFindingData] = []
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((resolved_ip, port), timeout=min(timeout_seconds, 10.0)) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                    proto = tls_sock.version() or "unknown"
                    cipher = tls_sock.cipher()
                    cert = tls_sock.getpeercert()

                    if proto in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                        fp = hashlib.sha256(f"CONFIG:WEAK_TLS:{proto}:{target}".encode("utf-8")).hexdigest()
                        tls_findings.append(NormalizedFindingData(
                            fingerprint=fp,
                            title=f"Deprecated TLS Protocol Negotiated ({proto})",
                            description=f"Server negotiated legacy protocol {proto} with cipher {cipher}. TLS 1.2+ is required.",
                            category=FindingCategory.CONFIG,
                            scanner_name="CONFIG_AUDIT",
                            scanner_rule_id="config.tls.deprecated-protocol",
                            cwe_id="CWE-326",
                            severity=FindingSeverity.HIGH,
                            cvss_score=7.4,
                            evidence_type="HTTP_TRACE",
                            file_path=target,
                            start_line=1,
                            end_line=1,
                            sanitized_evidence=f"Target: {target}\nProtocol: {proto}\nCipher: {cipher}"
                        ))

                    not_after = cert.get("notAfter") if cert else None
                    if not_after:
                        expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days_remaining = (expiry - datetime.now(timezone.utc)).days
                        if days_remaining <= 14:
                            fp = hashlib.sha256(f"CONFIG:TLS_EXPIRING:{target}".encode("utf-8")).hexdigest()
                            tls_findings.append(NormalizedFindingData(
                                fingerprint=fp,
                                title=f"TLS Certificate Expiring Soon ({days_remaining} days remaining)",
                                description=f"Certificate for {hostname} expires at {expiry.isoformat()}.",
                                category=FindingCategory.CONFIG,
                                scanner_name="CONFIG_AUDIT",
                                scanner_rule_id="config.tls.cert-expiring-soon",
                                cwe_id="CWE-298",
                                severity=FindingSeverity.MEDIUM,
                                cvss_score=4.5,
                                evidence_type="HTTP_TRACE",
                                file_path=target,
                                start_line=1,
                                end_line=1,
                                sanitized_evidence=f"Host: {hostname}\nnotAfter: {not_after}"
                            ))
        except ssl.SSLCertVerificationError as exc:
            fp = hashlib.sha256(f"CONFIG:TLS_CERT_INVALID:{target}".encode("utf-8")).hexdigest()
            tls_findings.append(NormalizedFindingData(
                fingerprint=fp,
                title="Invalid or Untrusted TLS Certificate",
                description=f"TLS certificate validation failed for {hostname}: {exc}",
                category=FindingCategory.CONFIG,
                scanner_name="CONFIG_AUDIT",
                scanner_rule_id="config.tls.invalid-certificate",
                cwe_id="CWE-295",
                severity=FindingSeverity.HIGH,
                cvss_score=7.4,
                evidence_type="HTTP_TRACE",
                file_path=target,
                start_line=1,
                end_line=1,
                sanitized_evidence=f"Target: {target}\nTLS Verification Error: {str(exc)[:300]}"
            ))
        except Exception:
            # Non-cert socket failures are handled by the HTTP probe below
            pass
        return tls_findings

    def scan(
        self,
        target: str,
        timeout_seconds: int = 30,
        options: Optional[Dict[str, Any]] = None
    ) -> ScannerResult:
        start_time = time.time()
        findings: List[NormalizedFindingData] = []
        opts = options or {}
        allowed_domains = opts.get("allowed_domains")
        allowed_ip_ranges = opts.get("allowed_ip_ranges")

        try:
            hostname, resolved_ip = TargetSecurityValidator.resolve_and_validate(
                target,
                allowed_domains=allowed_domains,
                allowed_ip_ranges=allowed_ip_ranges,
            )
            parsed = urlparse(target)
            if parsed.scheme.lower() == "https":
                port = parsed.port or 443
                findings.extend(self.inspect_tls(target, hostname, resolved_ip, port, float(timeout_seconds)))

            response = TargetSecurityValidator.safe_http_get(
                target,
                timeout_seconds=float(timeout_seconds),
                allowed_domains=allowed_domains,
                allowed_ip_ranges=allowed_ip_ranges,
                verify_tls=True,
            )
        except SSRFValidationError as e:
            return ScannerResult(
                scanner_name=self.name,
                scanner_version=self.VERSION,
                status=ScannerExecutionStatus.FAILED,
                exit_code=1,
                execution_time_seconds=round(time.time() - start_time, 3),
                error_log=f"SSRF target security validation blocked destination: {str(e)}",
                findings=[]
            )
        except httpx.ConnectError as e:
            err_msg = str(e)
            if "CERTIFICATE_VERIFY_FAILED" in err_msg or "SSL" in err_msg.upper():
                if not any(f.scanner_rule_id == "config.tls.invalid-certificate" for f in findings):
                    fp = hashlib.sha256(f"CONFIG:TLS_CERT_INVALID:{target}".encode("utf-8")).hexdigest()
                    findings.append(NormalizedFindingData(
                        fingerprint=fp,
                        title="Invalid or Untrusted TLS Certificate",
                        description=f"TLS certificate verification failed when connecting to {target}: {err_msg}",
                        category=FindingCategory.CONFIG,
                        scanner_name="CONFIG_AUDIT",
                        scanner_rule_id="config.tls.invalid-certificate",
                        cwe_id="CWE-295",
                        severity=FindingSeverity.HIGH,
                        cvss_score=7.4,
                        evidence_type="HTTP_TRACE",
                        file_path=target,
                        start_line=1,
                        end_line=1,
                        sanitized_evidence=f"Target: {target}\nTLS Handshake Error: {err_msg[:300]}"
                    ))
                return ScannerResult(
                    scanner_name=self.name,
                    scanner_version=self.VERSION,
                    status=ScannerExecutionStatus.SUCCESS,
                    exit_code=0,
                    execution_time_seconds=round(time.time() - start_time, 3),
                    findings=findings,
                    is_emulated=False
                )
            return ScannerResult(
                scanner_name=self.name,
                scanner_version=self.VERSION,
                status=ScannerExecutionStatus.FAILED,
                exit_code=1,
                execution_time_seconds=round(time.time() - start_time, 3),
                error_log=f"HTTP connection failed during configuration audit: {err_msg}",
                findings=[]
            )
        except Exception as e:
            return ScannerResult(
                scanner_name=self.name,
                scanner_version=self.VERSION,
                status=ScannerExecutionStatus.FAILED,
                exit_code=1,
                execution_time_seconds=round(time.time() - start_time, 3),
                error_log=f"HTTP connection failed during configuration audit: {str(e)}",
                findings=[]
            )

        headers = {k.lower(): v for k, v in response.headers.items()}

        if target.lower().startswith("http://") and str(response.url).startswith("http://"):
            fp = hashlib.sha256(f"CONFIG:INSECURE_HTTP:{target}".encode("utf-8")).hexdigest()
            findings.append(NormalizedFindingData(
                fingerprint=fp,
                title="Unencrypted Plaintext HTTP Endpoint Without HTTPS Redirect",
                description="Target served content over unencrypted HTTP without upgrading to TLS.",
                category=FindingCategory.CONFIG,
                scanner_name="CONFIG_AUDIT",
                scanner_rule_id="config.tls.unencrypted-http",
                cwe_id="CWE-319",
                severity=FindingSeverity.HIGH,
                cvss_score=7.4,
                evidence_type="HTTP_TRACE",
                file_path=target,
                start_line=1,
                end_line=1,
                sanitized_evidence=f"Final URL: {response.url}\nStatus: {response.status_code}"
            ))

        for header_name, meta in self.RECOMMENDED_HEADERS.items():
            if header_name.lower() not in headers:
                raw_fp = f"CONFIG:{header_name}:{target}"
                fp = hashlib.sha256(raw_fp.encode("utf-8")).hexdigest()

                evidence_str = (
                    f"HTTP/1.1 {response.status_code} {response.reason_phrase}\n"
                    f"Target: {target}\n"
                    f"Evaluated Header: {header_name} (NOT FOUND in response headers)"
                )

                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title=meta["title"],
                    description=meta["desc"],
                    category=FindingCategory.CONFIG,
                    scanner_name="CONFIG_AUDIT",
                    scanner_rule_id=f"config.http.missing.{header_name.lower()}",
                    cwe_id=meta["cwe"],
                    severity=meta["severity"],
                    cvss_score=meta["cvss"],
                    evidence_type="HTTP_TRACE",
                    file_path=target,
                    start_line=1,
                    end_line=1,
                    sanitized_evidence=evidence_str
                ))

        # CORS wildcard inspection
        acao = headers.get("access-control-allow-origin", "").strip()
        acac = headers.get("access-control-allow-credentials", "").strip().lower()
        if acao == "*":
            sev = FindingSeverity.HIGH if acac == "true" else FindingSeverity.MEDIUM
            fp = hashlib.sha256(f"CONFIG:WILDCARD_CORS:{target}".encode("utf-8")).hexdigest()
            findings.append(NormalizedFindingData(
                fingerprint=fp,
                title="Permissive Wildcard CORS Header (Access-Control-Allow-Origin: *)",
                description="Endpoint allows cross-origin reads from any origin.",
                category=FindingCategory.CONFIG,
                scanner_name="CONFIG_AUDIT",
                scanner_rule_id="config.http.wildcard-cors",
                cwe_id="CWE-942",
                severity=sev,
                cvss_score=7.5 if sev == FindingSeverity.HIGH else 5.3,
                evidence_type="HTTP_TRACE",
                file_path=target,
                start_line=1,
                end_line=1,
                sanitized_evidence=f"Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: {acac or 'unset'}"
            ))

        # Inspect Set-Cookie flags
        for cookie_hdr in response.headers.get_list("set-cookie"):
            cookie_lower = cookie_hdr.lower()
            cookie_name = cookie_hdr.split("=", 1)[0].strip()
            missing_flags = []
            if "httponly" not in cookie_lower:
                missing_flags.append("HttpOnly")
            if "secure" not in cookie_lower and str(response.url).startswith("https://"):
                missing_flags.append("Secure")
            if "samesite" not in cookie_lower:
                missing_flags.append("SameSite")
            if missing_flags:
                fp = hashlib.sha256(f"CONFIG:COOKIE:{cookie_name}:{target}".encode("utf-8")).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title=f"Cookie '{cookie_name}' Missing Security Flags ({', '.join(missing_flags)})",
                    description="Session or application cookie lacks recommended security attributes.",
                    category=FindingCategory.CONFIG,
                    scanner_name="CONFIG_AUDIT",
                    scanner_rule_id="config.http.insecure-cookie",
                    cwe_id="CWE-614",
                    severity=FindingSeverity.MEDIUM,
                    cvss_score=5.0,
                    evidence_type="HTTP_TRACE",
                    file_path=target,
                    start_line=1,
                    end_line=1,
                    sanitized_evidence=f"Set-Cookie: {cookie_name}=<redacted>; missing {', '.join(missing_flags)}"
                ))

        duration = round(time.time() - start_time, 3)
        return ScannerResult(
            scanner_name=self.name,
            scanner_version=self.VERSION,
            status=ScannerExecutionStatus.SUCCESS,
            exit_code=0,
            execution_time_seconds=duration,
            findings=findings,
            is_emulated=False
        )
