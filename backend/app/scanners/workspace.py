import os
import re
import shutil
import tempfile
from typing import Optional, Tuple
from urllib.parse import urlparse

from app.config import settings
from app.core.archive_validator import ArchiveSecurityError, ArchiveSecurityValidator
from app.core.sandbox import SandboxedSubprocessRunner
from app.core.ssrf import SSRFValidationError, TargetSecurityValidator


GITHUB_REPO_RE = re.compile(r"^/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")


class WorkspaceError(Exception):
    """Raised when a target repository or archive cannot be safely materialized."""
    pass


class WorkspaceManager:
    """
    Safely materializes source code targets (local path, .zip archive, or GitHub/Git URL)
    into isolated temporary directories for SAST, Secret, SCA, and Architecture analyzers.
    """

    @classmethod
    def _download_github_archive(cls, repo_url: str, timeout_seconds: int = 90) -> Optional[str]:
        """Fallback for GitHub public repositories when host git binary is unavailable or blocked."""
        parsed = urlparse(repo_url.strip())
        if (parsed.hostname or "").lower() != "github.com":
            return None
        match = GITHUB_REPO_RE.match(parsed.path or "")
        if not match:
            return None
        owner, repo = match.group(1), match.group(2)
        zip_url = f"https://github.com/{owner}/{repo}/archive/HEAD.zip"

        tmp_parent = tempfile.mkdtemp(prefix="sentinel_ghzip_")
        archive_path = os.path.join(tmp_parent, "repo.zip")
        extract_dir = os.path.join(tmp_parent, "src")
        try:
            resp = TargetSecurityValidator.safe_http_get(
                zip_url,
                timeout_seconds=min(float(timeout_seconds), 45.0),
                max_redirects=5,
                allowed_domains=["github.com", "codeload.github.com", "objects.githubusercontent.com"],
            )
            if resp.status_code != 200:
                shutil.rmtree(tmp_parent, ignore_errors=True)
                return None
            if len(resp.content) > settings.MAX_ARCHIVE_SIZE_BYTES:
                shutil.rmtree(tmp_parent, ignore_errors=True)
                raise WorkspaceError("Remote repository archive exceeds MAX_ARCHIVE_SIZE_BYTES limit.")
            with open(archive_path, "wb") as f:
                f.write(resp.content)
            ArchiveSecurityValidator.validate_and_extract_zip(archive_path, extract_dir)
            os.remove(archive_path)
            return extract_dir
        except SSRFValidationError:
            shutil.rmtree(tmp_parent, ignore_errors=True)
            raise
        except ArchiveSecurityError as exc:
            shutil.rmtree(tmp_parent, ignore_errors=True)
            raise WorkspaceError(f"Repository archive failed security validation: {exc}") from exc
        except WorkspaceError:
            raise
        except Exception:
            shutil.rmtree(tmp_parent, ignore_errors=True)
            return None

    @classmethod
    def prepare_workspace(cls, target_locator: str, timeout_seconds: int = 120) -> Tuple[str, bool]:
        """
        Resolve target_locator into a local directory path.
        Returns (workspace_dir, should_cleanup).
        Raises WorkspaceError if validation, extraction, or cloning fails.
        """
        target = target_locator.strip()

        # 1. Local .zip / .apk / .ipa archive
        if os.path.isfile(target) and target.lower().endswith((".zip", ".apk", ".ipa")):
            tmp_dir = tempfile.mkdtemp(prefix="sentinel_ws_")
            try:
                ArchiveSecurityValidator.validate_and_extract_zip(target, tmp_dir)
                return tmp_dir, True
            except ArchiveSecurityError as exc:
                shutil.rmtree(tmp_dir, ignore_errors=True)
                raise WorkspaceError(f"Archive security validation failed: {exc}") from exc

        # 2. Existing local directory or manifest file
        if os.path.exists(target):
            return target, False

        # 3. Remote Git / GitHub repository URL (HTTP/HTTPS)
        if target.startswith(("http://", "https://")):
            try:
                TargetSecurityValidator.resolve_and_validate(target)
            except SSRFValidationError as exc:
                raise WorkspaceError(f"SSRF validation blocked repository URL: {exc}") from exc

            git_bin = shutil.which("git")
            tmp_dir: Optional[str] = None
            detail = "git binary not installed on worker"
            if git_bin:
                tmp_dir = tempfile.mkdtemp(prefix="sentinel_git_")
                cmd = [
                    git_bin,
                    "clone",
                    "--depth",
                    "1",
                    "--single-branch",
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "core.symlinks=false",
                    target,
                    tmp_dir,
                ]
                res = SandboxedSubprocessRunner.run(cmd, timeout_seconds=timeout_seconds)
                if not res.timed_out and res.returncode == 0:
                    return tmp_dir, True
                shutil.rmtree(tmp_dir, ignore_errors=True)
                detail = "timed out" if res.timed_out else (res.stderr.strip()[:400] or f"exit {res.returncode}")

            # Try secure GitHub zipball download fallback cleanly if clone failed or git missing
            gh_dir = cls._download_github_archive(target, timeout_seconds=timeout_seconds)
            if gh_dir:
                return gh_dir, True

            raise WorkspaceError(f"Failed cloning repository '{target}': {detail}")

        raise WorkspaceError(f"Unsupported or inaccessible repository target locator: {target}")

    @classmethod
    def cleanup(cls, workspace_dir: Optional[str], should_cleanup: bool) -> None:
        if should_cleanup and workspace_dir and os.path.exists(workspace_dir):
            # Clean parent sentinel_ghzip_ directory if nested /src
            parent = os.path.dirname(workspace_dir)
            if os.path.basename(workspace_dir) == "src" and "sentinel_ghzip_" in os.path.basename(parent):
                shutil.rmtree(parent, ignore_errors=True)
            else:
                shutil.rmtree(workspace_dir, ignore_errors=True)
