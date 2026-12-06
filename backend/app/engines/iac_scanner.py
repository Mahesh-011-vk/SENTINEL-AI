import hashlib
import os
import re
import time
import yaml
from typing import Any, Dict, List, Optional, Tuple

from app.core.redactor import SecretRedactor
from app.models.finding import FindingCategory, FindingSeverity
from app.models.scan import ScannerExecutionStatus, ScannerName
from app.scanners.base import BaseScannerAdapter, NormalizedFindingData, ScannerResult


IGNORE_DIRS = {".git", "node_modules", ".venv", "__pycache__"}


class IaCSecurityAdapter(BaseScannerAdapter):
    """
    Division 05 Extension: Infrastructure-as-Code & Container Security Analyzer.
    Inspects Dockerfiles, Kubernetes YAML manifests, and Terraform (.tf) files
    deterministically without requiring external cloud credentials.
    """

    VERSION = "1.0.0-native"

    @property
    def name(self) -> ScannerName:
        return ScannerName.IAC_AUDIT

    def check_availability(self) -> Tuple[bool, str]:
        return True, f"Native IaC & Container Security Engine v{self.VERSION}"

    @staticmethod
    def _scan_dockerfile(path: str, rel_path: str) -> List[NormalizedFindingData]:
        findings: List[NormalizedFindingData] = []
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except OSError:
            return findings

        has_non_root_user = False
        for idx, raw_line in enumerate(lines, start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            upper = line.upper()

            if upper.startswith("FROM ") and ":LATEST" in upper:
                fp = hashlib.sha256(f"IAC:DOCKER_LATEST:{rel_path}:{idx}".encode()).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title="Mutable ':latest' Container Base Image Tag",
                    description="Using mutable ':latest' image tags weakens supply-chain reproducibility and can pull unverified builds.",
                    category=FindingCategory.CONFIG,
                    scanner_name="IAC_AUDIT",
                    scanner_rule_id="iac.docker.mutable-latest-tag",
                    cwe_id="CWE-1104",
                    severity=FindingSeverity.MEDIUM,
                    cvss_score=4.5,
                    evidence_type="CODE_SNIPPET",
                    file_path=rel_path,
                    start_line=idx,
                    end_line=idx,
                    sanitized_evidence=SecretRedactor.redact(line),
                ))

            if upper.startswith("USER "):
                user_val = line.split(None, 1)[1].strip().lower()
                if user_val in ("root", "0"):
                    fp = hashlib.sha256(f"IAC:DOCKER_ROOT:{rel_path}:{idx}".encode()).hexdigest()
                    findings.append(NormalizedFindingData(
                        fingerprint=fp,
                        title="Container Explicitly Configured to Run as Root User",
                        description="Container sets 'USER root', violating least-privilege isolation.",
                        category=FindingCategory.CONFIG,
                        scanner_name="IAC_AUDIT",
                        scanner_rule_id="iac.docker.user-root",
                        cwe_id="CWE-250",
                        severity=FindingSeverity.HIGH,
                        cvss_score=7.0,
                        evidence_type="CODE_SNIPPET",
                        file_path=rel_path,
                        start_line=idx,
                        end_line=idx,
                        sanitized_evidence=line,
                    ))
                else:
                    has_non_root_user = True

        if lines and not has_non_root_user:
            fp = hashlib.sha256(f"IAC:DOCKER_NO_USER:{rel_path}".encode()).hexdigest()
            findings.append(NormalizedFindingData(
                fingerprint=fp,
                title="Dockerfile Missing Non-Root USER Directive",
                description="Container image defaults to root UID 0 at runtime because no non-root USER instruction is present.",
                category=FindingCategory.CONFIG,
                scanner_name="IAC_AUDIT",
                scanner_rule_id="iac.docker.missing-nonroot-user",
                cwe_id="CWE-250",
                severity=FindingSeverity.MEDIUM,
                cvss_score=5.5,
                evidence_type="CODE_SNIPPET",
                file_path=rel_path,
                start_line=1,
                end_line=1,
                sanitized_evidence=f"File: {rel_path} (no non-root USER directive)",
            ))

        return findings

    @staticmethod
    def _scan_k8s_yaml(path: str, rel_path: str) -> List[NormalizedFindingData]:
        findings: List[NormalizedFindingData] = []
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                docs = list(yaml.safe_load_all(f))
        except Exception:
            return findings

        for doc in docs:
            if not isinstance(doc, dict) or "kind" not in doc or "apiVersion" not in doc:
                continue
            spec = doc.get("spec", {})
            pod_spec = spec.get("template", {}).get("spec", {}) if isinstance(spec.get("template"), dict) else spec
            if not isinstance(pod_spec, dict):
                continue

            if pod_spec.get("hostNetwork") is True or pod_spec.get("hostPID") is True:
                fp = hashlib.sha256(f"IAC:K8S_HOST_NS:{rel_path}".encode()).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title="Kubernetes Pod Shares Host Network or PID Namespace",
                    description="Pod enables hostNetwork/hostPID, weakening container boundary isolation.",
                    category=FindingCategory.CONFIG,
                    scanner_name="IAC_AUDIT",
                    scanner_rule_id="iac.k8s.host-namespace",
                    cwe_id="CWE-250",
                    severity=FindingSeverity.HIGH,
                    cvss_score=7.5,
                    evidence_type="CODE_SNIPPET",
                    file_path=rel_path,
                    sanitized_evidence=f"kind: {doc.get('kind')}\nhostNetwork: {pod_spec.get('hostNetwork')}\nhostPID: {pod_spec.get('hostPID')}",
                ))

            for container in pod_spec.get("containers", []) or []:
                if not isinstance(container, dict):
                    continue
                sec_ctx = container.get("securityContext", {}) or {}
                c_name = container.get("name", "container")
                if sec_ctx.get("privileged") is True:
                    fp = hashlib.sha256(f"IAC:K8S_PRIV:{rel_path}:{c_name}".encode()).hexdigest()
                    findings.append(NormalizedFindingData(
                        fingerprint=fp,
                        title=f"Privileged Kubernetes Container '{c_name}'",
                        description="Container securityContext sets privileged: true, granting near-host root capabilities.",
                        category=FindingCategory.CONFIG,
                        scanner_name="IAC_AUDIT",
                        scanner_rule_id="iac.k8s.privileged-container",
                        cwe_id="CWE-250",
                        severity=FindingSeverity.CRITICAL,
                        cvss_score=9.0,
                        evidence_type="CODE_SNIPPET",
                        file_path=rel_path,
                        sanitized_evidence=f"container: {c_name}\nsecurityContext.privileged: true",
                    ))
                if sec_ctx.get("allowPrivilegeEscalation") is True:
                    fp = hashlib.sha256(f"IAC:K8S_PRIVESC:{rel_path}:{c_name}".encode()).hexdigest()
                    findings.append(NormalizedFindingData(
                        fingerprint=fp,
                        title=f"Container '{c_name}' Allows Privilege Escalation",
                        description="allowPrivilegeEscalation: true permits setuid/capability escalation.",
                        category=FindingCategory.CONFIG,
                        scanner_name="IAC_AUDIT",
                        scanner_rule_id="iac.k8s.allow-privilege-escalation",
                        cwe_id="CWE-269",
                        severity=FindingSeverity.HIGH,
                        cvss_score=7.2,
                        evidence_type="CODE_SNIPPET",
                        file_path=rel_path,
                        sanitized_evidence=f"container: {c_name}\nallowPrivilegeEscalation: true",
                    ))

        return findings

    @staticmethod
    def _scan_terraform(path: str, rel_path: str) -> List[NormalizedFindingData]:
        findings: List[NormalizedFindingData] = []
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except OSError:
            return findings

        if re.search(r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]', content):
            fp = hashlib.sha256(f"IAC:TF_OPEN_CIDR:{rel_path}".encode()).hexdigest()
            findings.append(NormalizedFindingData(
                fingerprint=fp,
                title="Terraform Security Group Permits Unrestricted 0.0.0.0/0 CIDR Access",
                description="Ingress rule allows traffic from any IPv4 address (0.0.0.0/0).",
                category=FindingCategory.CONFIG,
                scanner_name="IAC_AUDIT",
                scanner_rule_id="iac.terraform.open-cidr",
                cwe_id="CWE-284",
                severity=FindingSeverity.HIGH,
                cvss_score=7.5,
                evidence_type="CODE_SNIPPET",
                file_path=rel_path,
                sanitized_evidence='cidr_blocks = ["0.0.0.0/0"]',
            ))

        if re.search(r'acl\s*=\s*"public-read(?:-write)?"', content):
            fp = hashlib.sha256(f"IAC:TF_PUBLIC_S3:{rel_path}".encode()).hexdigest()
            findings.append(NormalizedFindingData(
                fingerprint=fp,
                title="Terraform Storage Bucket Configured With Public ACL",
                description="Storage resource declares public-read or public-read-write ACL.",
                category=FindingCategory.CONFIG,
                scanner_name="IAC_AUDIT",
                scanner_rule_id="iac.terraform.public-storage-acl",
                cwe_id="CWE-732",
                severity=FindingSeverity.CRITICAL,
                cvss_score=9.1,
                evidence_type="CODE_SNIPPET",
                file_path=rel_path,
                sanitized_evidence='acl = "public-read*"',
            ))

        return findings

    def scan(
        self,
        target: str,
        timeout_seconds: int = 300,
        options: Optional[Dict[str, Any]] = None,
    ) -> ScannerResult:
        start_time = time.time()
        findings: List[NormalizedFindingData] = []

        if not os.path.exists(target):
            return ScannerResult(
                scanner_name=self.name,
                scanner_version=self.VERSION,
                status=ScannerExecutionStatus.SKIPPED,
                exit_code=0,
                execution_time_seconds=0.0,
                error_log=f"IaC target path does not exist locally: {target}",
                findings=[],
                is_emulated=False,
            )

        files_to_check: List[str] = []
        if os.path.isfile(target):
            files_to_check.append(target)
            base_dir = os.path.dirname(target) or "."
        else:
            base_dir = target
            for dp, dnames, fnames in os.walk(target):
                dnames[:] = [d for d in dnames if d not in IGNORE_DIRS]
                for fn in fnames:
                    files_to_check.append(os.path.join(dp, fn))

        for fpath in files_to_check:
            rel = os.path.relpath(fpath, base_dir)
            fname = os.path.basename(fpath).lower()
            if fname == "dockerfile" or fname.startswith("dockerfile."):
                findings.extend(self._scan_dockerfile(fpath, rel))
            elif fname.endswith((".yml", ".yaml")):
                findings.extend(self._scan_k8s_yaml(fpath, rel))
            elif fname.endswith(".tf"):
                findings.extend(self._scan_terraform(fpath, rel))

        return ScannerResult(
            scanner_name=self.name,
            scanner_version=self.VERSION,
            status=ScannerExecutionStatus.SUCCESS,
            exit_code=0,
            execution_time_seconds=round(time.time() - start_time, 3),
            findings=findings,
            is_emulated=False,
        )
