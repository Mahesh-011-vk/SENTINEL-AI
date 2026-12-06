import os
import re
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import List
from sqlalchemy.orm import Session

from app.core.sandbox import SandboxedSubprocessRunner
from app.models.finding import Finding, FindingStatus
from app.models.remediation import RemediationRecord, PatchReviewStatus
from app.models.scan import ScanJob, ScanType, ScanStatus, ScannerExecution, ScannerExecutionStatus
from app.models.verification import VerificationRecord, VerificationOutcome
from app.scanners.manager import scanner_manager
from app.scanners.workspace import WorkspaceError, WorkspaceManager


class PatchVerificationSandbox:
    """
    Isolated sandbox runner that applies an APPROVED RemediationRecord patch
    to an ephemeral copy of a workspace, runs deterministic regression tests (if present),
    and re-executes the originating scanner to verify whether the finding is gone.
    """

    @staticmethod
    def _apply_unified_diff_python(repo_root: str, diff_text: str) -> None:
        """
        Pure-Python unified diff applier with strict path-traversal protection.
        """
        root_path = Path(repo_root).resolve()
        lines = diff_text.splitlines()
        idx = 0
        applied_files = 0

        while idx < len(lines):
            line = lines[idx]
            if not line.startswith("--- "):
                idx += 1
                continue
            if idx + 1 >= len(lines) or not lines[idx + 1].startswith("+++ "):
                raise ValueError("Malformed unified diff header")

            target_rel = lines[idx + 1][4:].strip()
            if target_rel.startswith(("a/", "b/")):
                target_rel = target_rel[2:]
            if ".." in Path(target_rel).parts or target_rel.startswith(("/", "\\")):
                raise ValueError(f"Path traversal blocked in patch: {target_rel}")

            target_path = (root_path / target_rel).resolve()
            if not target_path.is_relative_to(root_path):
                raise ValueError(f"Patch path escapes sandbox workspace: {target_rel}")
            if not target_path.exists():
                raise ValueError(f"Patch target file does not exist: {target_rel}")

            orig_lines = target_path.read_text(encoding="utf-8").splitlines()
            new_lines: List[str] = []
            orig_cursor = 0
            idx += 2

            while idx < len(lines) and not lines[idx].startswith("--- "):
                if not lines[idx].startswith("@@ "):
                    idx += 1
                    continue
                m = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", lines[idx])
                if not m:
                    raise ValueError(f"Malformed hunk header: {lines[idx]}")
                hunk_start = max(int(m.group(1)) - 1, 0)
                while orig_cursor < hunk_start and orig_cursor < len(orig_lines):
                    new_lines.append(orig_lines[orig_cursor])
                    orig_cursor += 1
                idx += 1

                while idx < len(lines) and not lines[idx].startswith(("@@ ", "--- ")):
                    hline = lines[idx]
                    if hline.startswith(" "):
                        if orig_cursor >= len(orig_lines) or orig_lines[orig_cursor] != hline[1:]:
                            raise ValueError(f"Patch context mismatch in {target_rel}")
                        new_lines.append(orig_lines[orig_cursor])
                        orig_cursor += 1
                    elif hline.startswith("-"):
                        if orig_cursor >= len(orig_lines) or orig_lines[orig_cursor] != hline[1:]:
                            raise ValueError(f"Patch removal mismatch in {target_rel}")
                        orig_cursor += 1
                    elif hline.startswith("+"):
                        new_lines.append(hline[1:])
                    elif hline.startswith("\\"):
                        pass
                    idx += 1

            while orig_cursor < len(orig_lines):
                new_lines.append(orig_lines[orig_cursor])
                orig_cursor += 1

            target_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
            applied_files += 1

        if applied_files == 0:
            raise ValueError("No valid file hunks found in proposed_patch")

    @classmethod
    def apply_and_verify(
        cls,
        db: Session,
        remediation: RemediationRecord,
        actor_id: str,
        workspace_path: str,
        run_pytest: bool = True,
    ) -> VerificationRecord:
        if remediation.patch_review_status != PatchReviewStatus.APPROVED:
            raise ValueError("Patch must be APPROVED by a Security Admin prior to sandbox execution")
        if not remediation.proposed_patch:
            raise ValueError("Remediation record has no proposed_patch diff")

        cloned_ws = None
        cleanup_clone = False
        source_dir = workspace_path
        if workspace_path.startswith(("http://", "https://")):
            try:
                cloned_ws, cleanup_clone = WorkspaceManager.prepare_workspace(workspace_path)
                source_dir = cloned_ws
            except WorkspaceError as exc:
                raise ValueError(f"Could not prepare remote repository for sandbox verification: {exc}") from exc

        if not os.path.isdir(source_dir):
            WorkspaceManager.cleanup(cloned_ws, cleanup_clone)
            raise ValueError("Sandbox verification requires a local directory workspace or GitHub URL")

        finding: Finding = remediation.finding
        tmp_dir = tempfile.mkdtemp(prefix="sentinel_patch_sbx_")
        sbx_repo = os.path.join(tmp_dir, "repo")
        shutil.copytree(source_dir, sbx_repo, symlinks=False)
        WorkspaceManager.cleanup(cloned_ws, cleanup_clone)

        now = datetime.now(timezone.utc)
        scan = ScanJob(
            project_id=finding.project_id,
            asset_id=finding.asset_id,
            triggered_by_id=actor_id,
            scan_type=ScanType.SAST,
            status=ScanStatus.RUNNING,
            started_at=now,
        )
        db.add(scan)
        db.flush()

        try:
            applied = False
            git_bin = shutil.which("git")
            if git_bin:
                patch_file = os.path.join(tmp_dir, "fix.patch")
                with open(patch_file, "w", encoding="utf-8") as f:
                    f.write(remediation.proposed_patch)
                    if not remediation.proposed_patch.endswith("\n"):
                        f.write("\n")
                apply_res = SandboxedSubprocessRunner.run(
                    [git_bin, "apply", "--whitespace=nowarn", patch_file],
                    cwd=sbx_repo,
                    timeout_seconds=30,
                )
                if apply_res.returncode == 0:
                    applied = True

            if not applied:
                try:
                    cls._apply_unified_diff_python(sbx_repo, remediation.proposed_patch)
                except ValueError as exc:
                    scan.status = ScanStatus.FAILED
                    scan.completed_at = datetime.now(timezone.utc)
                    rec = VerificationRecord(
                        finding_id=finding.id,
                        scan_job_id=scan.id,
                        outcome=VerificationOutcome.INCONCLUSIVE,
                        comparison_notes=f"Failed applying approved patch cleanly: {exc}",
                    )
                    db.add(rec)
                    db.commit()
                    return rec

            pytest_notes = ""
            if run_pytest and os.path.exists(os.path.join(sbx_repo, "tests")):
                py_bin = shutil.which("pytest")
                if py_bin:
                    test_res = SandboxedSubprocessRunner.run([py_bin, "-q"], cwd=sbx_repo, timeout_seconds=60)
                    if test_res.returncode != 0:
                        scan.status = ScanStatus.FAILED
                        scan.completed_at = datetime.now(timezone.utc)
                        rec = VerificationRecord(
                            finding_id=finding.id,
                            scan_job_id=scan.id,
                            outcome=VerificationOutcome.INCONCLUSIVE,
                            comparison_notes=f"Regression tests failed after patch application: {test_res.stdout[:300]}",
                        )
                        db.add(rec)
                        db.commit()
                        return rec
                    pytest_notes = " Regression tests passed."

            adapter = scanner_manager.adapters.get(
                next((s for s in scanner_manager.adapters if s.value == finding.scanner_name), None)
            )
            if adapter is None:
                scan.status = ScanStatus.FAILED
                scan.completed_at = datetime.now(timezone.utc)
                rec = VerificationRecord(
                    finding_id=finding.id,
                    scan_job_id=scan.id,
                    outcome=VerificationOutcome.INCONCLUSIVE,
                    comparison_notes=f"No scanner adapter registered for {finding.scanner_name}.",
                )
                db.add(rec)
                db.commit()
                return rec

            scan_res = adapter.scan(sbx_repo, timeout_seconds=120)
            db.add(ScannerExecution(
                scan_job_id=scan.id,
                scanner_name=scan_res.scanner_name,
                scanner_version=scan_res.scanner_version,
                status=scan_res.status,
                exit_code=scan_res.exit_code,
                execution_time_seconds=scan_res.execution_time_seconds,
                error_log=scan_res.error_log,
            ))
            scan.completed_at = datetime.now(timezone.utc)

            if scan_res.status != ScannerExecutionStatus.SUCCESS:
                scan.status = ScanStatus.FAILED
                rec = VerificationRecord(
                    finding_id=finding.id,
                    scan_job_id=scan.id,
                    outcome=VerificationOutcome.INCONCLUSIVE,
                    comparison_notes=f"Scanner {finding.scanner_name} did not succeed ({scan_res.status.value}).{pytest_notes}",
                )
                db.add(rec)
                db.commit()
                return rec

            scan.status = ScanStatus.COMPLETED
            still_present = any(
                nf.fingerprint == finding.fingerprint or nf.scanner_rule_id == finding.scanner_rule_id
                for nf in scan_res.findings
            )
            if still_present:
                outcome = VerificationOutcome.STILL_DETECTED
                finding.status = FindingStatus.REOPENED
                notes = f"Finding rule '{finding.scanner_rule_id}' still detected in patched sandbox.{pytest_notes}"
            else:
                outcome = VerificationOutcome.VERIFIED_RESOLVED
                finding.status = FindingStatus.VERIFIED_RESOLVED
                notes = f"Approved patch applied and verified clean by {finding.scanner_name}.{pytest_notes}"

            rec = VerificationRecord(
                finding_id=finding.id,
                scan_job_id=scan.id,
                outcome=outcome,
                comparison_notes=notes,
                verified_at=datetime.now(timezone.utc),
            )
            db.add(rec)
            db.commit()
            db.refresh(rec)
            return rec
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
