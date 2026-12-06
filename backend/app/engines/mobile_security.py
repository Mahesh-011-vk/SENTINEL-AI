import hashlib
import os
import plistlib
import re
import shutil
import tempfile
import time
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple

from app.core.archive_validator import ArchiveSecurityValidator, ArchiveSecurityError
from app.core.redactor import SecretRedactor
from app.models.finding import FindingCategory, FindingSeverity
from app.models.scan import ScannerExecutionStatus, ScannerName
from app.scanners.base import BaseScannerAdapter, NormalizedFindingData, ScannerResult


ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
IGNORE_DIRS = {".git", "node_modules", ".venv", "__pycache__", "build"}


class MobileSecurityAdapter(BaseScannerAdapter):
    """
    Division 03: Mobile Application Security Engine (Android & iOS).
    Inspects AndroidManifest.xml, Info.plist, APK/IPA archives, and Kotlin/Java/Swift source
    for debuggable flags, cleartext traffic, exported components, ATS bypasses, and insecure storage.
    """

    VERSION = "1.0.0-native"

    @property
    def name(self) -> ScannerName:
        return ScannerName.MOBILE_AUDIT

    def check_availability(self) -> Tuple[bool, str]:
        return True, f"Mobile App Security Engine v{self.VERSION}"

    @staticmethod
    def _scan_android_manifest(path: str, rel_path: str) -> List[NormalizedFindingData]:
        findings: List[NormalizedFindingData] = []
        try:
            tree = ET.parse(path)
            root = tree.getroot()
        except Exception:
            return findings

        app_elem = root.find("application")
        if app_elem is not None:
            if app_elem.get(f"{ANDROID_NS}debuggable") == "true":
                fp = hashlib.sha256(f"MOBILE:ANDROID_DEBUG:{rel_path}".encode()).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title="Android Application Configured With android:debuggable='true'",
                    description="Debuggable production Android builds allow runtime debugger attachment and memory inspection.",
                    category=FindingCategory.CONFIG,
                    scanner_name="MOBILE_AUDIT",
                    scanner_rule_id="mobile.android.debuggable-enabled",
                    cwe_id="CWE-489",
                    severity=FindingSeverity.HIGH,
                    cvss_score=7.5,
                    evidence_type="CODE_SNIPPET",
                    file_path=rel_path,
                    sanitized_evidence='android:debuggable="true"',
                ))

            if app_elem.get(f"{ANDROID_NS}allowBackup") == "true":
                fp = hashlib.sha256(f"MOBILE:ANDROID_BACKUP:{rel_path}".encode()).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title="Android Cloud/ADB Backup Enabled (android:allowBackup='true')",
                    description="Enables extraction of app private data via adb backup on unlocked devices.",
                    category=FindingCategory.CONFIG,
                    scanner_name="MOBILE_AUDIT",
                    scanner_rule_id="mobile.android.allow-backup",
                    cwe_id="CWE-921",
                    severity=FindingSeverity.MEDIUM,
                    cvss_score=4.8,
                    evidence_type="CODE_SNIPPET",
                    file_path=rel_path,
                    sanitized_evidence='android:allowBackup="true"',
                ))

            if app_elem.get(f"{ANDROID_NS}usesCleartextTraffic") == "true":
                fp = hashlib.sha256(f"MOBILE:ANDROID_CLEARTEXT:{rel_path}".encode()).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title="Android App Permits Unencrypted Cleartext HTTP Traffic",
                    description="android:usesCleartextTraffic='true' disables platform cleartext network restrictions.",
                    category=FindingCategory.CONFIG,
                    scanner_name="MOBILE_AUDIT",
                    scanner_rule_id="mobile.android.cleartext-traffic",
                    cwe_id="CWE-319",
                    severity=FindingSeverity.HIGH,
                    cvss_score=7.4,
                    evidence_type="CODE_SNIPPET",
                    file_path=rel_path,
                    sanitized_evidence='android:usesCleartextTraffic="true"',
                ))

            for tag in ("activity", "service", "receiver", "provider"):
                for comp in app_elem.findall(tag):
                    exported = comp.get(f"{ANDROID_NS}exported")
                    perm = comp.get(f"{ANDROID_NS}permission")
                    comp_name = comp.get(f"{ANDROID_NS}name", tag)
                    has_intent_filter = comp.find("intent-filter") is not None
                    is_launcher = False
                    if has_intent_filter:
                        for cat in comp.findall("intent-filter/category"):
                            if cat.get(f"{ANDROID_NS}name") == "android.intent.category.LAUNCHER":
                                is_launcher = True
                    if exported == "true" and not perm and not is_launcher:
                        fp = hashlib.sha256(f"MOBILE:ANDROID_EXPORTED:{rel_path}:{comp_name}".encode()).hexdigest()
                        findings.append(NormalizedFindingData(
                            fingerprint=fp,
                            title=f"Unprotected Exported Android {tag.title()}: {comp_name}",
                            description=f"Android {tag} '{comp_name}' is exported without android:permission protection.",
                            category=FindingCategory.CONFIG,
                            scanner_name="MOBILE_AUDIT",
                            scanner_rule_id="mobile.android.exported-component",
                            cwe_id="CWE-926",
                            severity=FindingSeverity.HIGH,
                            cvss_score=7.1,
                            evidence_type="CODE_SNIPPET",
                            file_path=rel_path,
                            sanitized_evidence=f"<{tag} android:name='{comp_name}' android:exported='true' />",
                        ))

        return findings

    @staticmethod
    def _scan_ios_plist(path: str, rel_path: str) -> List[NormalizedFindingData]:
        findings: List[NormalizedFindingData] = []
        try:
            with open(path, "rb") as f:
                plist_data = plistlib.load(f)
        except Exception:
            return findings

        if not isinstance(plist_data, dict):
            return findings

        ats = plist_data.get("NSAppTransportSecurity", {})
        if isinstance(ats, dict) and ats.get("NSAllowsArbitraryLoads") is True:
            fp = hashlib.sha256(f"MOBILE:IOS_ATS:{rel_path}".encode()).hexdigest()
            findings.append(NormalizedFindingData(
                fingerprint=fp,
                title="iOS App Transport Security Disabled (NSAllowsArbitraryLoads=true)",
                description="Info.plist disables ATS, permitting unencrypted HTTP requests across the iOS app.",
                category=FindingCategory.CONFIG,
                scanner_name="MOBILE_AUDIT",
                scanner_rule_id="mobile.ios.ats-arbitrary-loads",
                cwe_id="CWE-319",
                severity=FindingSeverity.HIGH,
                cvss_score=7.4,
                evidence_type="CODE_SNIPPET",
                file_path=rel_path,
                sanitized_evidence="NSAppTransportSecurity -> NSAllowsArbitraryLoads = true",
            ))

        return findings

    @staticmethod
    def _scan_mobile_code(path: str, rel_path: str) -> List[NormalizedFindingData]:
        findings: List[NormalizedFindingData] = []
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except OSError:
            return findings

        for idx, raw in enumerate(lines, start=1):
            line = raw.strip()
            if "MODE_WORLD_READABLE" in line or "MODE_WORLD_WRITEABLE" in line:
                fp = hashlib.sha256(f"MOBILE:WORLD_MODE:{rel_path}:{idx}".encode()).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title="Insecure World-Readable/Writable Android Local Storage Mode",
                    description="File created with MODE_WORLD_READABLE/WRITEABLE exposes app data to other installed apps.",
                    category=FindingCategory.SAST,
                    scanner_name="MOBILE_AUDIT",
                    scanner_rule_id="mobile.android.world-readable-storage",
                    cwe_id="CWE-276",
                    severity=FindingSeverity.HIGH,
                    cvss_score=7.0,
                    evidence_type="CODE_SNIPPET",
                    file_path=rel_path,
                    start_line=idx,
                    end_line=idx,
                    sanitized_evidence=SecretRedactor.redact(line),
                ))
            if "addJavascriptInterface" in line:
                fp = hashlib.sha256(f"MOBILE:WEBVIEW_JS_BRIDGE:{rel_path}:{idx}".encode()).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title="Android WebView JavaScript Bridge Exposed (addJavascriptInterface)",
                    description="Exposing native Java/Kotlin objects to WebView JavaScript requires strict origin validation.",
                    category=FindingCategory.SAST,
                    scanner_name="MOBILE_AUDIT",
                    scanner_rule_id="mobile.android.webview-js-interface",
                    cwe_id="CWE-749",
                    severity=FindingSeverity.MEDIUM,
                    cvss_score=5.9,
                    evidence_type="CODE_SNIPPET",
                    file_path=rel_path,
                    start_line=idx,
                    end_line=idx,
                    sanitized_evidence=line,
                ))
            if re.search(r"kSecAttrAccessibleAlways", line):
                fp = hashlib.sha256(f"MOBILE:IOS_KEYCHAIN:{rel_path}:{idx}".encode()).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title="Weak iOS Keychain Accessibility (kSecAttrAccessibleAlways)",
                    description="Keychain item remains accessible even when device is locked.",
                    category=FindingCategory.SAST,
                    scanner_name="MOBILE_AUDIT",
                    scanner_rule_id="mobile.ios.weak-keychain-accessibility",
                    cwe_id="CWE-311",
                    severity=FindingSeverity.MEDIUM,
                    cvss_score=5.3,
                    evidence_type="CODE_SNIPPET",
                    file_path=rel_path,
                    start_line=idx,
                    end_line=idx,
                    sanitized_evidence=line,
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
        tmp_dir: Optional[str] = None

        try:
            scan_root = target
            if os.path.isfile(target) and target.lower().endswith((".apk", ".ipa", ".zip")):
                tmp_dir = tempfile.mkdtemp(prefix="sentinel_mobile_")
                try:
                    ArchiveSecurityValidator.validate_and_extract_zip(target, tmp_dir)
                    scan_root = tmp_dir
                except ArchiveSecurityError as exc:
                    return ScannerResult(
                        scanner_name=self.name,
                        scanner_version=self.VERSION,
                        status=ScannerExecutionStatus.FAILED,
                        exit_code=1,
                        execution_time_seconds=round(time.time() - start_time, 3),
                        error_log=f"Mobile archive validation failed: {exc}",
                        findings=[],
                    )

            if not os.path.exists(scan_root):
                return ScannerResult(
                    scanner_name=self.name,
                    scanner_version=self.VERSION,
                    status=ScannerExecutionStatus.SKIPPED,
                    exit_code=0,
                    execution_time_seconds=0.0,
                    error_log=f"Mobile target path not found: {target}",
                    findings=[],
                    is_emulated=False,
                )

            if os.path.isfile(scan_root):
                files = [scan_root]
                base = os.path.dirname(scan_root) or "."
            else:
                base = scan_root
                files = []
                for dp, dnames, fnames in os.walk(scan_root):
                    dnames[:] = [d for d in dnames if d not in IGNORE_DIRS]
                    for fn in fnames:
                        files.append(os.path.join(dp, fn))

            for fpath in files:
                rel = os.path.relpath(fpath, base)
                fname = os.path.basename(fpath).lower()
                if fname == "androidmanifest.xml":
                    findings.extend(self._scan_android_manifest(fpath, rel))
                elif fname == "info.plist":
                    findings.extend(self._scan_ios_plist(fpath, rel))
                elif fname.endswith((".kt", ".java", ".swift")):
                    findings.extend(self._scan_mobile_code(fpath, rel))

            return ScannerResult(
                scanner_name=self.name,
                scanner_version=self.VERSION,
                status=ScannerExecutionStatus.SUCCESS,
                exit_code=0,
                execution_time_seconds=round(time.time() - start_time, 3),
                findings=findings,
                is_emulated=False,
            )
        finally:
            if tmp_dir and os.path.exists(tmp_dir):
                shutil.rmtree(tmp_dir, ignore_errors=True)
