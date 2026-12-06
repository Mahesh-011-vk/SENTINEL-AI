import os
import subprocess
from dataclasses import dataclass
from typing import Dict, List, Optional


SAFE_ENV_KEYS = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE")


@dataclass
class SandboxedProcessResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


class SandboxedSubprocessRunner:
    """
    Executes external security tools and git commands in a hardened subprocess:
    - Never uses shell=True (zero shell interpolation).
    - Strips all platform secrets (SECRET_KEY, DATABASE_URL, REDIS_URL, AI_API_KEY, cloud keys).
    - Enforces hard timeouts and optional extra safe environment overrides.
    """

    @staticmethod
    def build_sanitized_env(extra_env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        clean_env: Dict[str, str] = {}
        for key in SAFE_ENV_KEYS:
            val = os.environ.get(key)
            if val is not None:
                clean_env[key] = val
        # Never prompt interactively during git/tool invocations
        clean_env["GIT_TERMINAL_PROMPT"] = "0"
        if extra_env:
            for k, v in extra_env.items():
                clean_env[k] = v
        return clean_env

    @classmethod
    def run(
        cls,
        cmd: List[str],
        cwd: Optional[str] = None,
        timeout_seconds: int = 300,
        extra_env: Optional[Dict[str, str]] = None,
    ) -> SandboxedProcessResult:
        env = cls.build_sanitized_env(extra_env=extra_env)
        try:
            proc = subprocess.run(
                cmd,
                cwd=cwd,
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                shell=False,
            )
            return SandboxedProcessResult(
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                timed_out=False,
            )
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            return SandboxedProcessResult(
                returncode=124,
                stdout=stdout,
                stderr=stderr,
                timed_out=True,
            )
