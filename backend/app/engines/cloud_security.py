import hashlib
import json
import os
import time
import yaml
from typing import Any, Dict, List, Optional, Tuple

from app.models.finding import FindingCategory, FindingSeverity
from app.models.scan import ScannerExecutionStatus, ScannerName
from app.scanners.base import BaseScannerAdapter, NormalizedFindingData, ScannerResult


IGNORE_DIRS = {".git", "node_modules", ".venv", "__pycache__"}


class CloudInfraSecurityAdapter(BaseScannerAdapter):
    """
    Division 06: Cloud & Infrastructure Security Engine.
    Audits AWS/GCP/Azure IAM policy documents and Docker Compose / container host bindings
    for wildcard admin privileges, public principals, and host Docker socket exposure.
    """

    VERSION = "1.0.0-native"

    @property
    def name(self) -> ScannerName:
        return ScannerName.CLOUD_INFRA_AUDIT

    def check_availability(self) -> Tuple[bool, str]:
        return True, f"Cloud & Infrastructure Security Engine v{self.VERSION}"

    @staticmethod
    def _scan_iam_json(path: str, rel_path: str) -> List[NormalizedFindingData]:
        findings: List[NormalizedFindingData] = []
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                data = json.load(f)
        except Exception:
            return findings

        if not isinstance(data, dict) or "Statement" not in data:
            return findings

        statements = data.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        if not isinstance(statements, list):
            return findings

        for idx, stmt in enumerate(statements):
            if not isinstance(stmt, dict):
                continue
            if stmt.get("Effect") != "Allow":
                continue
            action = stmt.get("Action")
            resource = stmt.get("Resource")
            principal = stmt.get("Principal")

            actions = action if isinstance(action, list) else [action]
            resources = resource if isinstance(resource, list) else [resource]

            if "*" in actions and "*" in resources:
                fp = hashlib.sha256(f"CLOUD:IAM_WILDCARD:{rel_path}:{idx}".encode()).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title="Overly Permissive Cloud IAM Policy (Action: * on Resource: *)",
                    description="IAM policy statement grants unrestricted administrative permissions across all actions and resources.",
                    category=FindingCategory.CONFIG,
                    scanner_name="CLOUD_INFRA_AUDIT",
                    scanner_rule_id="cloud.iam.wildcard-admin",
                    cwe_id="CWE-269",
                    severity=FindingSeverity.CRITICAL,
                    cvss_score=9.1,
                    evidence_type="CODE_SNIPPET",
                    file_path=rel_path,
                    sanitized_evidence=json.dumps(stmt)[:400],
                ))

            if principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*"):
                fp = hashlib.sha256(f"CLOUD:IAM_PUBLIC_PRINCIPAL:{rel_path}:{idx}".encode()).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title="Cloud Resource Policy Exposes Public Principal ('*')",
                    description="Resource-based policy grants Effect=Allow to Principal='*' without restrictive conditions.",
                    category=FindingCategory.CONFIG,
                    scanner_name="CLOUD_INFRA_AUDIT",
                    scanner_rule_id="cloud.iam.public-principal",
                    cwe_id="CWE-732",
                    severity=FindingSeverity.CRITICAL,
                    cvss_score=9.0,
                    evidence_type="CODE_SNIPPET",
                    file_path=rel_path,
                    sanitized_evidence=json.dumps(stmt)[:400],
                ))

        return findings

    @staticmethod
    def _scan_compose_yaml(path: str, rel_path: str) -> List[NormalizedFindingData]:
        findings: List[NormalizedFindingData] = []
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                data = yaml.safe_load(f)
        except Exception:
            return findings

        if not isinstance(data, dict) or "services" not in data:
            return findings
        services = data.get("services") or {}
        if not isinstance(services, dict):
            return findings

        for svc_name, svc_def in services.items():
            if not isinstance(svc_def, dict):
                continue
            if svc_def.get("privileged") is True:
                fp = hashlib.sha256(f"CLOUD:COMPOSE_PRIV:{rel_path}:{svc_name}".encode()).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title=f"Docker Compose Service '{svc_name}' Runs in Privileged Mode",
                    description="privileged: true disables container isolation and grants host kernel capabilities.",
                    category=FindingCategory.CONFIG,
                    scanner_name="CLOUD_INFRA_AUDIT",
                    scanner_rule_id="cloud.container.privileged-service",
                    cwe_id="CWE-250",
                    severity=FindingSeverity.CRITICAL,
                    cvss_score=9.0,
                    evidence_type="CODE_SNIPPET",
                    file_path=rel_path,
                    sanitized_evidence=f"service: {svc_name}\nprivileged: true",
                ))
            for vol in svc_def.get("volumes", []) or []:
                if "/var/run/docker.sock" in str(vol):
                    fp = hashlib.sha256(f"CLOUD:DOCKER_SOCK:{rel_path}:{svc_name}".encode()).hexdigest()
                    findings.append(NormalizedFindingData(
                        fingerprint=fp,
                        title=f"Service '{svc_name}' Mounts Host Docker Daemon Socket",
                        description="Mounting /var/run/docker.sock grants root-equivalent host container control.",
                        category=FindingCategory.CONFIG,
                        scanner_name="CLOUD_INFRA_AUDIT",
                        scanner_rule_id="cloud.container.docker-socket-mount",
                        cwe_id="CWE-250",
                        severity=FindingSeverity.CRITICAL,
                        cvss_score=9.3,
                        evidence_type="CODE_SNIPPET",
                        file_path=rel_path,
                        sanitized_evidence=f"service: {svc_name}\nvolume: {vol}",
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
                error_log=f"Cloud/Infra target path not found: {target}",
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
            rel = os.path.relpath(fpath, base or ".")
            lname = os.path.basename(fpath).lower()
            if lname.endswith(".json"):
                findings.extend(self._scan_iam_json(fpath, rel))
            elif "compose" in lname and lname.endswith((".yml", ".yaml")):
                findings.extend(self._scan_compose_yaml(fpath, rel))

        return ScannerResult(
            scanner_name=self.name,
            scanner_version=self.VERSION,
            status=ScannerExecutionStatus.SUCCESS,
            exit_code=0,
            execution_time_seconds=round(time.time() - start_time, 3),
            findings=findings,
            is_emulated=False,
        )
