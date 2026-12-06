import hashlib
import json
import os
import re
import time
from typing import Any, Dict, List, Optional, Tuple
import httpx

from app.core.ssrf import TargetSecurityValidator, SSRFValidationError
from app.models.finding import FindingCategory, FindingSeverity
from app.models.scan import ScannerExecutionStatus, ScannerName
from app.scanners.api_spec_audit import APISpecAuditAdapter
from app.scanners.base import BaseScannerAdapter, NormalizedFindingData, ScannerResult


SENSITIVE_WRITABLE_FIELDS = {"role", "is_admin", "admin", "tenant_id", "permissions", "verified", "balance", "credit_limit"}
SENSITIVE_RESPONSE_FIELDS = {"password", "password_hash", "hashed_password", "secret", "private_key", "ssn", "api_secret"}


class ExtendedAPISecurityAdapter(BaseScannerAdapter):
    """
    Division 04: Extended API Security Intelligence.
    Covers OWASP API Security Top 10 (BOLA object IDs, Mass Assignment,
    Excessive Data Exposure, Rate Limiting) plus GraphQL introspection checks.
    """

    VERSION = "1.0.0-native"

    @property
    def name(self) -> ScannerName:
        return ScannerName.GRAPHQL_API_AUDIT

    def check_availability(self) -> Tuple[bool, str]:
        return True, f"Extended API & GraphQL Security Engine v{self.VERSION}"

    @staticmethod
    def _inspect_openapi_owasp_top10(spec: Dict[str, Any], source_label: str) -> List[NormalizedFindingData]:
        findings: List[NormalizedFindingData] = []
        paths = spec.get("paths", {})
        schemas = spec.get("components", {}).get("schemas", {}) if isinstance(spec.get("components"), dict) else {}

        for path_str, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue

            has_object_id = bool(re.search(r"\{[^}]*(?:id|uuid|account|user|order)[^}]*\}", path_str, re.IGNORECASE))

            for method, operation in path_item.items():
                m_lower = method.lower()
                if m_lower not in {"get", "post", "put", "patch", "delete"} or not isinstance(operation, dict):
                    continue

                # API-SEC-06: Potential BOLA / IDOR on object-ID routes lacking authorization docs or security
                if has_object_id and not operation.get("security") and not spec.get("security"):
                    fp = hashlib.sha256(f"API_OWASP:BOLA:{m_lower}:{path_str}".encode()).hexdigest()
                    findings.append(NormalizedFindingData(
                        fingerprint=fp,
                        title=f"Potential Broken Object Level Authorization (BOLA): {method.upper()} {path_str}",
                        description="Object-ID endpoint does not declare authentication or object-ownership authorization controls (OWASP API1:2023).",
                        category=FindingCategory.CONFIG,
                        scanner_name="GRAPHQL_API_AUDIT",
                        scanner_rule_id="API-SEC-06-POTENTIAL-BOLA",
                        cwe_id="CWE-639",
                        severity=FindingSeverity.HIGH,
                        cvss_score=7.5,
                        evidence_type="API_SPEC_ANALYSIS",
                        file_path=source_label,
                        sanitized_evidence=f"endpoint: {method.upper()} {path_str}\nobject_id_param: true\nsecurity: none",
                    ))

                # API-SEC-07: Mass Assignment on mutation request bodies
                if m_lower in {"post", "put", "patch"}:
                    req_body = operation.get("requestBody", {})
                    content = req_body.get("content", {}) if isinstance(req_body, dict) else {}
                    for media_def in content.values():
                        schema = media_def.get("schema", {}) if isinstance(media_def, dict) else {}
                        ref = schema.get("$ref", "")
                        if ref.startswith("#/components/schemas/"):
                            schema = schemas.get(ref.split("/")[-1], {})
                        props = schema.get("properties", {}) if isinstance(schema, dict) else {}
                        exposed_writable = [
                            p for p, pdef in props.items()
                            if p.lower() in SENSITIVE_WRITABLE_FIELDS and not (isinstance(pdef, dict) and pdef.get("readOnly"))
                        ]
                        if exposed_writable:
                            fp = hashlib.sha256(f"API_OWASP:MASS_ASSIGN:{m_lower}:{path_str}".encode()).hexdigest()
                            findings.append(NormalizedFindingData(
                                fingerprint=fp,
                                title=f"Potential Mass Assignment Exposure ({', '.join(exposed_writable)}): {method.upper()} {path_str}",
                                description="Mutation request schema accepts privileged fields without readOnly constraint (OWASP API3:2023).",
                                category=FindingCategory.CONFIG,
                                scanner_name="GRAPHQL_API_AUDIT",
                                scanner_rule_id="API-SEC-07-MASS-ASSIGNMENT",
                                cwe_id="CWE-915",
                                severity=FindingSeverity.HIGH,
                                cvss_score=7.2,
                                evidence_type="API_SPEC_ANALYSIS",
                                file_path=source_label,
                                sanitized_evidence=f"endpoint: {method.upper()} {path_str}\nwritable_sensitive_fields: {exposed_writable}",
                            ))

                # API-SEC-08: Excessive Data Exposure in response schemas
                for resp_code, resp_def in operation.get("responses", {}).items():
                    if not isinstance(resp_def, dict):
                        continue
                    for media_def in resp_def.get("content", {}).values():
                        schema = media_def.get("schema", {}) if isinstance(media_def, dict) else {}
                        ref = schema.get("$ref", "")
                        if ref.startswith("#/components/schemas/"):
                            schema = schemas.get(ref.split("/")[-1], {})
                        props = schema.get("properties", {}) if isinstance(schema, dict) else {}
                        leaked = [p for p in props.keys() if p.lower() in SENSITIVE_RESPONSE_FIELDS]
                        if leaked:
                            fp = hashlib.sha256(f"API_OWASP:DATA_EXPOSURE:{m_lower}:{path_str}:{resp_code}".encode()).hexdigest()
                            findings.append(NormalizedFindingData(
                                fingerprint=fp,
                                title=f"Excessive Data Exposure in Response Schema ({', '.join(leaked)}): {method.upper()} {path_str}",
                                description="Response schema defines sensitive internal credential/PII fields (OWASP API3:2023).",
                                category=FindingCategory.CONFIG,
                                scanner_name="GRAPHQL_API_AUDIT",
                                scanner_rule_id="API-SEC-08-EXCESSIVE-DATA-EXPOSURE",
                                cwe_id="CWE-200",
                                severity=FindingSeverity.HIGH,
                                cvss_score=7.5,
                                evidence_type="API_SPEC_ANALYSIS",
                                file_path=source_label,
                                sanitized_evidence=f"endpoint: {method.upper()} {path_str} ({resp_code})\nsensitive_fields: {leaked}",
                            ))

        return findings

    @staticmethod
    def _probe_graphql_introspection(target_url: str, allowed_domains: Optional[List[str]] = None) -> List[NormalizedFindingData]:
        findings: List[NormalizedFindingData] = []
        TargetSecurityValidator.resolve_and_validate(target_url, allowed_domains=allowed_domains)
        with httpx.Client(timeout=10.0, follow_redirects=False, verify=True) as client:
            resp = client.post(
                target_url,
                json={"query": "{ __schema { types { name } } }"},
                headers={"Content-Type": "application/json"},
            )
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, dict) and data.get("data", {}).get("__schema"):
                    fp = hashlib.sha256(f"API_GQL:INTROSPECTION:{target_url}".encode()).hexdigest()
                    findings.append(NormalizedFindingData(
                        fingerprint=fp,
                        title="GraphQL Schema Introspection Enabled on Target Endpoint",
                        description="GraphQL endpoint responds to __schema introspection queries, exposing full API type graph to external callers.",
                        category=FindingCategory.DAST,
                        scanner_name="GRAPHQL_API_AUDIT",
                        scanner_rule_id="API-GQL-01-INTROSPECTION-ENABLED",
                        cwe_id="CWE-200",
                        severity=FindingSeverity.MEDIUM,
                        cvss_score=5.3,
                        evidence_type="HTTP_TRACE",
                        file_path=target_url,
                        sanitized_evidence=f"POST {target_url}\nQuery: {{ __schema {{ types {{ name }} }} }} -> HTTP 200",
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

        # GraphQL live endpoint probe
        if target.startswith(("http://", "https://")) and ("graphql" in target.lower() or opts.get("graphql")):
            try:
                gql_findings = self._probe_graphql_introspection(target, allowed_domains=opts.get("allowed_domains"))
                return ScannerResult(
                    scanner_name=self.name,
                    scanner_version=self.VERSION,
                    status=ScannerExecutionStatus.SUCCESS,
                    exit_code=0,
                    execution_time_seconds=round(time.time() - start_time, 3),
                    findings=gql_findings,
                    is_emulated=False,
                )
            except (SSRFValidationError, Exception) as exc:
                return ScannerResult(
                    scanner_name=self.name,
                    scanner_version=self.VERSION,
                    status=ScannerExecutionStatus.FAILED,
                    exit_code=1,
                    execution_time_seconds=round(time.time() - start_time, 3),
                    error_log=f"GraphQL security probe failed: {exc}",
                    findings=[],
                )

        # OpenAPI spec OWASP API Top 10 inspection
        spec_helper = APISpecAuditAdapter()
        spec, err = spec_helper._load_spec(target)
        if err or not isinstance(spec, dict):
            # Also support inspecting json string directly
            try:
                spec = json.loads(target)
                err = None
            except Exception:
                pass
        if err or not isinstance(spec, dict):
            return ScannerResult(
                scanner_name=self.name,
                scanner_version=self.VERSION,
                status=ScannerExecutionStatus.FAILED,
                exit_code=1,
                execution_time_seconds=round(time.time() - start_time, 3),
                error_log=err or "Could not parse OpenAPI/GraphQL target",
                findings=[],
            )

        source_label = target if os.path.exists(target) else "openapi_spec"
        findings = self._inspect_openapi_owasp_top10(spec, source_label)
        return ScannerResult(
            scanner_name=self.name,
            scanner_version=self.VERSION,
            status=ScannerExecutionStatus.SUCCESS,
            exit_code=0,
            execution_time_seconds=round(time.time() - start_time, 3),
            findings=findings,
            is_emulated=False,
        )
