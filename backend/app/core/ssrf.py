import ipaddress
import socket
from urllib.parse import urlparse, urljoin
from typing import Tuple, List, Optional
import httpx
from app.config import settings


class SSRFValidationError(Exception):
    """Raised when target URL violates SSRF boundaries or scope."""
    pass


class TargetSecurityValidator:
    """
    Validates web targets against SSRF, DNS rebinding, private network access,
    IPv4-mapped IPv6 bypasses, HTTP redirect hops, and cloud metadata endpoint exposure.
    """

    ALLOWED_SCHEMES = {"http", "https"}
    ALLOWED_PORTS = {80, 443, 8000, 8080, 8443, 3000, 5000}
    BLOCKED_HOSTNAMES = {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "instance-data",
        "169.254.169.254",
    }

    @classmethod
    def _validate_ip_address(cls, ip_str: str, allowed_ip_ranges: Optional[List[str]] = None) -> None:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            raise SSRFValidationError(f"Invalid IP address representation: {ip_str}")

        # Unwrap IPv4-mapped IPv6 (::ffff:a.b.c.d) and DNS64/NAT64 (RFC 6052 64:ff9b::/96)
        nat64_net = ipaddress.IPv6Network("64:ff9b::/96")
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            candidates = [ip_obj.ipv4_mapped]
        elif isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in nat64_net:
            embedded_v4 = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
            candidates = [embedded_v4]
        else:
            candidates = [ip_obj]

        if not settings.ALLOW_LOCAL_TARGETS:
            for candidate in candidates:
                if candidate.is_unspecified:
                    raise SSRFValidationError(f"Target resolves to unspecified address: {ip_str}")
                if candidate.is_loopback:
                    raise SSRFValidationError(f"Target resolves to loopback address: {ip_str}")
                if candidate.is_private:
                    raise SSRFValidationError(f"Target resolves to private network address: {ip_str}")
                if candidate.is_link_local:
                    raise SSRFValidationError(f"Target resolves to link-local address: {ip_str}")
                if candidate.is_multicast:
                    raise SSRFValidationError(f"Target resolves to multicast address: {ip_str}")
                if candidate.is_reserved:
                    raise SSRFValidationError(f"Target resolves to reserved address: {ip_str}")
                if str(candidate) == "169.254.169.254":
                    raise SSRFValidationError("Target resolves to AWS/GCP cloud metadata IP: 169.254.169.254")

        if allowed_ip_ranges:
            networks = []
            for cidr in allowed_ip_ranges:
                cidr_clean = cidr.strip()
                if cidr_clean:
                    networks.append(ipaddress.ip_network(cidr_clean, strict=False))
            if networks:
                check_ip = candidates[-1]
                if not any(check_ip in net for net in networks):
                    raise SSRFValidationError(
                        f"Resolved IP {ip_str} is outside authorized IP ranges"
                    )

    @classmethod
    def resolve_and_validate(
        cls,
        target_url: str,
        allowed_domains: Optional[List[str]] = None,
        allowed_ip_ranges: Optional[List[str]] = None,
    ) -> Tuple[str, str]:
        """
        Validate URL scheme, port, hostname, and resolve all DNS IP addresses.
        Returns (canonical_hostname, primary_resolved_ip).
        Raises SSRFValidationError on violation.
        """
        try:
            parsed = urlparse(target_url)
        except Exception as e:
            raise SSRFValidationError(f"Invalid URL structure: {str(e)}")

        if not parsed.scheme or parsed.scheme.lower() not in cls.ALLOWED_SCHEMES:
            raise SSRFValidationError(f"Disallowed scheme '{parsed.scheme}'. Only HTTP and HTTPS are permitted.")

        hostname = parsed.hostname
        if not hostname:
            raise SSRFValidationError("Target URL must specify a valid hostname.")

        hostname_lower = hostname.lower().rstrip(".")

        if hostname_lower in cls.BLOCKED_HOSTNAMES and not settings.ALLOW_LOCAL_TARGETS:
            raise SSRFValidationError(f"Destination '{hostname}' is a reserved internal or metadata host.")

        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        if port not in cls.ALLOWED_PORTS and not settings.ALLOW_LOCAL_TARGETS:
            raise SSRFValidationError(f"Port {port} is not in the allowed security scan ports.")

        if allowed_domains:
            normalized_domains = [d.strip().lower().rstrip(".") for d in allowed_domains if d.strip()]
            domain_match = any(
                hostname_lower == domain or hostname_lower.endswith("." + domain)
                for domain in normalized_domains
            )
            if not domain_match:
                raise SSRFValidationError(f"Hostname '{hostname}' is outside approved authorization scope.")

        try:
            addr_info = socket.getaddrinfo(hostname, port, proto=socket.IPPROTO_TCP)
        except socket.gaierror as e:
            raise SSRFValidationError(f"Failed to resolve DNS for host '{hostname}': {str(e)}")

        if not addr_info:
            raise SSRFValidationError(f"No IP addresses resolved for '{hostname}'.")

        primary_ip = None
        for item in addr_info:
            sockaddr = item[4]
            ip_str = sockaddr[0]
            if primary_ip is None:
                primary_ip = ip_str
            cls._validate_ip_address(ip_str, allowed_ip_ranges=allowed_ip_ranges)

        return hostname, (primary_ip or "0.0.0.0")

    @classmethod
    def normalize_website_url(cls, raw_url: str) -> Tuple[str, str, str]:
        """Validate and canonicalize a website URL -> (normalized_url, canonical_origin, hostname)."""
        candidate = (raw_url or "").strip()
        if not candidate:
            raise SSRFValidationError("Website URL cannot be empty.")
        if "://" not in candidate:
            raise SSRFValidationError("Website URL must include scheme (http:// or https://).")
        try:
            parsed = urlparse(candidate)
        except Exception as exc:
            raise SSRFValidationError(f"Malformed website URL: {exc}")

        scheme = (parsed.scheme or "").lower()
        if scheme not in cls.ALLOWED_SCHEMES:
            raise SSRFValidationError(f"Disallowed scheme '{parsed.scheme}'. Only HTTP and HTTPS are permitted.")
        if not parsed.hostname:
            raise SSRFValidationError("Website URL must include a valid hostname.")
        if parsed.username or parsed.password:
            raise SSRFValidationError("Embedded credentials in URL are not permitted.")

        hostname = parsed.hostname.lower().rstrip(".")
        port = parsed.port
        default_port = 443 if scheme == "https" else 80
        netloc = f"{hostname}:{port}" if (port and port != default_port) else hostname
        canonical_origin = f"{scheme}://{netloc}"
        path = parsed.path or "/"
        normalized_url = f"{canonical_origin}{path}"
        if parsed.query:
            normalized_url = f"{normalized_url}?{parsed.query}"
        return normalized_url, canonical_origin, hostname

    @classmethod
    def safe_http_request(
        cls,
        method: str,
        target_url: str,
        headers: Optional[dict] = None,
        cookies: Optional[dict] = None,
        data: Optional[dict] = None,
        timeout_seconds: float = 15.0,
        max_redirects: int = 5,
        allowed_domains: Optional[List[str]] = None,
        allowed_ip_ranges: Optional[List[str]] = None,
        verify_tls: bool = True,
    ) -> httpx.Response:
        """
        Execute an HTTP request while validating every redirect hop against SSRF,
        DNS rebinding (two-stage resolution check), and authorization scope.
        """
        current_url = target_url
        req_headers = {"User-Agent": "SentinelAI-Security-Assessor/2.0", **(headers or {})}
        with httpx.Client(
            timeout=timeout_seconds,
            follow_redirects=False,
            verify=verify_tls,
            trust_env=False,
        ) as client:
            for hop in range(max_redirects + 1):
                hostname, resolved_ip = cls.resolve_and_validate(
                    current_url,
                    allowed_domains=allowed_domains,
                    allowed_ip_ranges=allowed_ip_ranges,
                )
                # Second-pass resolution check right before dispatch to catch rapid TTL-0 DNS rebinding
                _, recheck_ip = cls.resolve_and_validate(
                    current_url,
                    allowed_domains=allowed_domains,
                    allowed_ip_ranges=allowed_ip_ranges,
                )
                if recheck_ip != resolved_ip:
                    cls._validate_ip_address(recheck_ip, allowed_ip_ranges=allowed_ip_ranges)

                if method.upper() == "GET" and data is None and not cookies and headers is None:
                    response = client.get(current_url)
                else:
                    response = client.request(
                        method.upper(),
                        current_url,
                        headers=req_headers,
                        cookies=cookies,
                        data=data,
                    )
                if response.is_redirect and "location" in response.headers:
                    if hop >= max_redirects:
                        break
                    current_url = urljoin(current_url, response.headers["location"])
                    continue
                return response

        raise SSRFValidationError(f"Exceeded maximum redirect limit ({max_redirects}) for target URL")

    @classmethod
    def safe_http_get(
        cls,
        target_url: str,
        timeout_seconds: float = 15.0,
        max_redirects: int = 5,
        allowed_domains: Optional[List[str]] = None,
        allowed_ip_ranges: Optional[List[str]] = None,
        verify_tls: bool = True,
    ) -> httpx.Response:
        """
        Execute a GET request while validating every redirect hop against SSRF and authorization scope.
        Disables automatic redirects so 3xx responses cannot jump to private/metadata IPs.
        """
        return cls.safe_http_request(
            "GET",
            target_url,
            timeout_seconds=timeout_seconds,
            max_redirects=max_redirects,
            allowed_domains=allowed_domains,
            allowed_ip_ranges=allowed_ip_ranges,
            verify_tls=verify_tls,
        )
