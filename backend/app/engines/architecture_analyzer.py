import ast
import hashlib
import os
import re
from typing import Any, Dict, List, Set, Tuple

from app.core.redactor import SecretRedactor
from app.models.finding import FindingCategory, FindingSeverity
from app.scanners.base import NormalizedFindingData


IGNORE_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".next", "dist", "build"}
MAX_INSPECTED_FILES = 600
MAX_FILE_BYTES = 256 * 1024

PY_ROUTE_RE = re.compile(r'@(?:router|app)\.(get|post|put|patch|delete|route)\(\s*["\']([^"\']+)["\']')
JS_ROUTE_RE = re.compile(r'(?:app|router)\.(get|post|put|patch|delete)\(\s*["\']([^"\']+)["\']')
FASTAPI_AUTH_HINTS = ("get_current_user", "require_roles", "depends(", "verify_token", "login_required", "authenticate", "req.user", "is_authenticated")


class UniversalArchitectureAnalyzer:
    """
    Deep codebase architecture, frontend/backend security, data-flow, and workflow analyzer.
    Inspects real project trees to build a concrete Application Model and produce
    evidence-backed security findings across frontend, backend, database queries,
    file handling, cryptography, and business-logic authorization workflows.
    """

    @staticmethod
    def _detect_stack_signals(files: List[str], base_dir: str) -> Dict[str, Any]:
        frontend_frameworks: Set[str] = set()
        backend_frameworks: Set[str] = set()
        databases: Set[str] = set()
        auth_mechanisms: Set[str] = set()
        external_services: Set[str] = set()
        infra_artifacts: Set[str] = set()
        languages: Set[str] = set()
        apis: List[Dict[str, str]] = []
        workflows: List[Dict[str, Any]] = []
        frontend_components: List[str] = []
        backend_modules: List[str] = []

        for path in files:
            rel = os.path.relpath(path, base_dir)
            lname = os.path.basename(path).lower()
            ext = os.path.splitext(lname)[1]

            if ext in (".py",):
                languages.add("Python")
            elif ext in (".ts", ".tsx"):
                languages.add("TypeScript")
            elif ext in (".js", ".jsx"):
                languages.add("JavaScript")
            elif ext == ".go":
                languages.add("Go")
            elif ext == ".java":
                languages.add("Java")
            elif ext == ".php":
                languages.add("PHP")
            elif ext == ".sql":
                languages.add("SQL")

            if lname == "dockerfile" or lname.startswith("dockerfile."):
                infra_artifacts.add(rel)
            elif lname.startswith("docker-compose"):
                infra_artifacts.add(rel)
            elif ext == ".tf":
                infra_artifacts.add(rel)

            if ext in (".tsx", ".jsx", ".vue") and ("components/" in rel or "pages/" in rel or "app/" in rel):
                if len(frontend_components) < 40:
                    frontend_components.append(rel)

            if ext == ".py" and any(k in rel.lower() for k in ("api/", "routes/", "views", "controllers", "services/")):
                if len(backend_modules) < 40:
                    backend_modules.append(rel)

            try:
                if os.path.getsize(path) > MAX_FILE_BYTES:
                    continue
                with open(path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
            except OSError:
                continue

            lower = content.lower()
            # Framework & technology signals
            if "from fastapi" in lower or "import fastapi" in lower:
                backend_frameworks.add("FastAPI")
            if "from django" in lower or "import django" in lower:
                backend_frameworks.add("Django")
            if "from flask" in lower or "import flask" in lower:
                backend_frameworks.add("Flask")
            if "express(" in lower or 'require("express")' in lower or "from 'express'" in lower:
                backend_frameworks.add("Express")
            if "next/" in lower or "next.config" in lname:
                frontend_frameworks.add("Next.js")
            if "react" in lower and ext in (".tsx", ".jsx", ".ts", ".js"):
                frontend_frameworks.add("React")
            if "@angular/core" in lower:
                frontend_frameworks.add("Angular")
            if "<template>" in lower and ext == ".vue":
                frontend_frameworks.add("Vue.js")

            if any(db in lower for db in ("sqlalchemy", "psycopg", "asyncpg", "postgresql")):
                databases.add("PostgreSQL / SQLAlchemy")
            if "sqlite" in lower:
                databases.add("SQLite")
            if "pymongo" in lower or "mongoose" in lower or "mongodb" in lower:
                databases.add("MongoDB")
            if "redis" in lower:
                databases.add("Redis")
            if any(v in lower for v in ("chromadb", "pinecone", "qdrant", "pgvector", "faiss")):
                databases.add("Vector Store (RAG)")

            if "jwt" in lower or "jsonwebtoken" in lower or "pyjwt" in lower:
                auth_mechanisms.add("JWT Bearer Tokens")
            if "oauth" in lower:
                auth_mechanisms.add("OAuth 2.0")
            if "bcrypt" in lower or "argon2" in lower or "passlib" in lower:
                auth_mechanisms.add("Password Hashing")
            if "session" in lower and "cookie" in lower:
                auth_mechanisms.add("Session Cookies")

            for svc, marker in (
                ("OpenAI API", "openai"),
                ("Anthropic Claude API", "anthropic"),
                ("Google Gemini API", "google.generativeai"),
                ("LangChain / Agent", "langchain"),
                ("Stripe Payments", "stripe"),
                ("AWS SDK", "boto3"),
                ("Supabase", "supabase"),
            ):
                if marker in lower:
                    external_services.add(svc)

            # Extract API routes and security workflows
            for match in PY_ROUTE_RE.finditer(content):
                method, route_path = match.group(1).upper(), match.group(2)
                if len(apis) < 50:
                    apis.append({"method": method, "path": route_path, "source": rel})
                snippet_window = content[match.start(): match.start() + 600].lower()
                has_auth = any(h in snippet_window for h in FASTAPI_AUTH_HINTS)
                if any(wf in route_path.lower() for wf in ("login", "register", "auth", "admin", "role", "payment", "upload", "password", "user", "delete")):
                    workflows.append({
                        "workflow": f"{method} {route_path}",
                        "source": rel,
                        "auth_signal_detected": has_auth,
                    })

            for match in JS_ROUTE_RE.finditer(content):
                method, route_path = match.group(1).upper(), match.group(2)
                if len(apis) < 50:
                    apis.append({"method": method, "path": route_path, "source": rel})
                snippet_window = content[match.start(): match.start() + 500].lower()
                has_auth = any(h in snippet_window for h in FASTAPI_AUTH_HINTS)
                if any(wf in route_path.lower() for wf in ("login", "register", "auth", "admin", "role", "payment", "upload", "password")):
                    workflows.append({
                        "workflow": f"{method} {route_path}",
                        "source": rel,
                        "auth_signal_detected": has_auth,
                    })

        return {
            "languages": sorted(languages),
            "frontend": {
                "frameworks": sorted(frontend_frameworks),
                "components_sample": frontend_components[:15],
                "observable": bool(frontend_frameworks or frontend_components),
            },
            "backend": {
                "frameworks": sorted(backend_frameworks),
                "modules_sample": backend_modules[:15],
                "observable": bool(backend_frameworks or backend_modules),
            },
            "apis": apis[:30],
            "databases": sorted(databases),
            "authentication": sorted(auth_mechanisms),
            "external_services": sorted(external_services),
            "infrastructure": sorted(infra_artifacts),
            "workflows": workflows[:25],
        }

    @staticmethod
    def analyze_workspace(workspace_dir: str) -> Tuple[Dict[str, Any], List[NormalizedFindingData]]:
        if not os.path.exists(workspace_dir):
            return {"unknowns": ["Workspace path unavailable"]}, []

        all_files: List[str] = []
        if os.path.isfile(workspace_dir):
            all_files = [workspace_dir]
            base_dir = os.path.dirname(workspace_dir) or "."
        else:
            base_dir = workspace_dir
            for dp, dnames, fnames in os.walk(workspace_dir):
                dnames[:] = [d for d in dnames if d not in IGNORE_DIRS]
                for fn in fnames:
                    all_files.append(os.path.join(dp, fn))
                    if len(all_files) >= MAX_INSPECTED_FILES:
                        break
                if len(all_files) >= MAX_INSPECTED_FILES:
                    break

        app_model = UniversalArchitectureAnalyzer._detect_stack_signals(all_files, base_dir)
        findings: List[NormalizedFindingData] = []

        for fpath in all_files:
            ext = os.path.splitext(fpath)[1].lower()
            if ext not in (".py", ".js", ".jsx", ".ts", ".tsx", ".vue", ".html", ".php", ".env", ".txt"):
                continue
            try:
                if os.path.getsize(fpath) > MAX_FILE_BYTES:
                    continue
                with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                    lines = fh.readlines()
            except OSError:
                continue

            rel_path = os.path.relpath(fpath, base_dir)
            for idx, raw in enumerate(lines, start=1):
                line = raw.strip()
                if not line or line.startswith(("#", "//")):
                    continue

                # --- Frontend Security Rules ---
                if ext in (".js", ".jsx", ".ts", ".tsx", ".vue", ".html"):
                    if "dangerouslySetInnerHTML" in line or ".innerHTML" in line or "document.write(" in line or "v-html=" in line:
                        fp = hashlib.sha256(f"ARCH:FE_XSS:{rel_path}:{idx}".encode()).hexdigest()
                        findings.append(NormalizedFindingData(
                            fingerprint=fp,
                            title="Unsafe HTML Rendering / DOM XSS Sink in Frontend Code",
                            description="Frontend component uses raw HTML injection sink (dangerouslySetInnerHTML/innerHTML/document.write/v-html).",
                            category=FindingCategory.SAST,
                            scanner_name="ARCH_ANALYZER",
                            scanner_rule_id="frontend.xss.unsafe-dom-sink",
                            cwe_id="CWE-79",
                            severity=FindingSeverity.HIGH,
                            cvss_score=7.1,
                            evidence_type="CODE_SNIPPET",
                            file_path=rel_path,
                            start_line=idx,
                            end_line=idx,
                            detection_method="SAST_FRONTEND",
                            validation_status="DETECTED",
                            confidence="HIGH",
                            remediation_guidance="Render text safely via framework bindings or sanitize markup with DOMPurify before rendering.",
                            sanitized_evidence=SecretRedactor.redact(line[:250]),
                        ))

                    if ("localStorage.setItem" in line or "sessionStorage.setItem" in line) and any(
                        tok in line.lower() for tok in ("token", "jwt", "secret", "password", "apikey", "api_key")
                    ):
                        fp = hashlib.sha256(f"ARCH:FE_STORAGE:{rel_path}:{idx}".encode()).hexdigest()
                        findings.append(NormalizedFindingData(
                            fingerprint=fp,
                            title="Sensitive Token or Credential Persisted in Browser Web Storage",
                            description="Client-side code stores authentication tokens or secrets in localStorage/sessionStorage, leaving them readable to any XSS script.",
                            category=FindingCategory.SAST,
                            scanner_name="ARCH_ANALYZER",
                            scanner_rule_id="frontend.storage.sensitive-web-storage",
                            cwe_id="CWE-922",
                            severity=FindingSeverity.MEDIUM,
                            cvss_score=5.3,
                            evidence_type="CODE_SNIPPET",
                            file_path=rel_path,
                            start_line=idx,
                            end_line=idx,
                            detection_method="SAST_FRONTEND",
                            validation_status="DETECTED",
                            confidence="MEDIUM",
                            remediation_guidance="Prefer HttpOnly, Secure, SameSite cookies managed by the backend for session credentials.",
                            sanitized_evidence=SecretRedactor.redact(line[:250]),
                        ))

                    if re.search(r"(?:NEXT_PUBLIC_|VITE_|REACT_APP_)[A-Z0-9_]*(?:SECRET|PASSWORD|PRIVATE_KEY|SERVICE_ROLE|API_SECRET)", line):
                        fp = hashlib.sha256(f"ARCH:FE_PUBLIC_ENV:{rel_path}:{idx}".encode()).hexdigest()
                        findings.append(NormalizedFindingData(
                            fingerprint=fp,
                            title="Sensitive Backend Secret Variable Exposed via Public Frontend Env Prefix",
                            description="A secret-named environment variable uses a public client-bundle prefix (NEXT_PUBLIC_/VITE_/REACT_APP_), bundling it into browser JavaScript.",
                            category=FindingCategory.SECRET,
                            scanner_name="ARCH_ANALYZER",
                            scanner_rule_id="frontend.secrets.public-env-exposure",
                            cwe_id="CWE-200",
                            severity=FindingSeverity.HIGH,
                            cvss_score=7.5,
                            evidence_type="CODE_SNIPPET",
                            file_path=rel_path,
                            start_line=idx,
                            end_line=idx,
                            detection_method="SAST_FRONTEND",
                            validation_status="DETECTED",
                            confidence="HIGH",
                            remediation_guidance="Move secret credentials strictly to server-side environment variables and proxy requests through authenticated API routes.",
                            sanitized_evidence=SecretRedactor.redact(line[:250]),
                        ))

                # --- Backend & Dataflow Security Rules ---
                if ext in (".py", ".js", ".ts", ".php"):
                    if re.search(r'\.execute\(\s*f["\']|\bSELECT\b.*\{\w+\}|\.raw\(\s*`SELECT', line, re.IGNORECASE):
                        fp = hashlib.sha256(f"ARCH:BE_SQLI:{rel_path}:{idx}".encode()).hexdigest()
                        findings.append(NormalizedFindingData(
                            fingerprint=fp,
                            title="Potential SQL Injection via Dynamic String Query Construction",
                            description="Database query constructs SQL statements with string interpolation instead of parameterized bindings.",
                            category=FindingCategory.SAST,
                            scanner_name="ARCH_ANALYZER",
                            scanner_rule_id="backend.sqli.dynamic-query",
                            cwe_id="CWE-89",
                            severity=FindingSeverity.CRITICAL,
                            cvss_score=9.1,
                            evidence_type="CODE_SNIPPET",
                            file_path=rel_path,
                            start_line=idx,
                            end_line=idx,
                            detection_method="SAST_BACKEND",
                            validation_status="DETECTED",
                            confidence="HIGH",
                            remediation_guidance="Replace string interpolation with parameterized queries / ORM bound parameters.",
                            sanitized_evidence=SecretRedactor.redact(line[:250]),
                        ))

                    if re.search(r"subprocess\.(?:run|Popen|call)\([^)]*shell\s*=\s*True|os\.system\(|child_process\.exec\(", line):
                        fp = hashlib.sha256(f"ARCH:BE_CMDI:{rel_path}:{idx}".encode()).hexdigest()
                        findings.append(NormalizedFindingData(
                            fingerprint=fp,
                            title="OS Command Injection Risk via Shell Execution",
                            description="Backend executes operating system commands with shell invocation (shell=True / os.system / exec).",
                            category=FindingCategory.SAST,
                            scanner_name="ARCH_ANALYZER",
                            scanner_rule_id="backend.cmdi.shell-execution",
                            cwe_id="CWE-78",
                            severity=FindingSeverity.HIGH,
                            cvss_score=8.1,
                            evidence_type="CODE_SNIPPET",
                            file_path=rel_path,
                            start_line=idx,
                            end_line=idx,
                            detection_method="SAST_BACKEND",
                            validation_status="DETECTED",
                            confidence="HIGH",
                            remediation_guidance="Use argument arrays with shell=False (or execFile) and strict input allowlists.",
                            sanitized_evidence=SecretRedactor.redact(line[:250]),
                        ))

                    if re.search(r"\bpickle\.loads?\(|\byaml\.load\(", line) and "SafeLoader" not in line:
                        fp = hashlib.sha256(f"ARCH:BE_DESER:{rel_path}:{idx}".encode()).hexdigest()
                        findings.append(NormalizedFindingData(
                            fingerprint=fp,
                            title="Unsafe Object Deserialization (pickle / unsafe yaml.load)",
                            description="Deserializing untrusted data with pickle or yaml.load without SafeLoader allows arbitrary code execution.",
                            category=FindingCategory.SAST,
                            scanner_name="ARCH_ANALYZER",
                            scanner_rule_id="backend.deserialization.unsafe",
                            cwe_id="CWE-502",
                            severity=FindingSeverity.HIGH,
                            cvss_score=8.1,
                            evidence_type="CODE_SNIPPET",
                            file_path=rel_path,
                            start_line=idx,
                            end_line=idx,
                            detection_method="SAST_BACKEND",
                            validation_status="DETECTED",
                            confidence="HIGH",
                            remediation_guidance="Use JSON or yaml.safe_load() instead of pickle or unsafe YAML loaders.",
                            sanitized_evidence=SecretRedactor.redact(line[:250]),
                        ))

                    if re.search(r"app\.run\([^)]*debug\s*=\s*True|DEBUG\s*=\s*True\b", line):
                        fp = hashlib.sha256(f"ARCH:BE_DEBUG:{rel_path}:{idx}".encode()).hexdigest()
                        findings.append(NormalizedFindingData(
                            fingerprint=fp,
                            title="Application Debug Mode Enabled in Configuration",
                            description="Debug mode exposes interactive debuggers, verbose stack traces, and internal configuration.",
                            category=FindingCategory.CONFIG,
                            scanner_name="ARCH_ANALYZER",
                            scanner_rule_id="backend.config.debug-enabled",
                            cwe_id="CWE-215",
                            severity=FindingSeverity.MEDIUM,
                            cvss_score=5.3,
                            evidence_type="CODE_SNIPPET",
                            file_path=rel_path,
                            start_line=idx,
                            end_line=idx,
                            detection_method="SAST_BACKEND",
                            validation_status="DETECTED",
                            confidence="HIGH",
                            remediation_guidance="Disable DEBUG mode in production and load environment toggles explicitly.",
                            sanitized_evidence=SecretRedactor.redact(line[:250]),
                        ))

        # --- Business-Logic / Workflow Missing Auth Heuristic ---
        for wf in app_model.get("workflows", []):
            name = wf["workflow"]
            if not wf["auth_signal_detected"] and any(k in name.lower() for k in ("admin", "role", "delete", "payment", "upload")):
                fp = hashlib.sha256(f"ARCH:WF_NO_AUTH:{wf['source']}:{name}".encode()).hexdigest()
                findings.append(NormalizedFindingData(
                    fingerprint=fp,
                    title=f"Sensitive Workflow Endpoint May Lack Authentication Guard ({name})",
                    description=(
                        f"Route handler '{name}' in {wf['source']} handles a privileged/state-changing workflow "
                        "without an immediately visible auth dependency/middleware signature."
                    ),
                    category=FindingCategory.SAST,
                    scanner_name="ARCH_ANALYZER",
                    scanner_rule_id="workflow.auth.missing-guard-heuristic",
                    cwe_id="CWE-306",
                    severity=FindingSeverity.MEDIUM,
                    cvss_score=6.5,
                    evidence_type="CODE_SNIPPET",
                    file_path=wf["source"],
                    start_line=1,
                    end_line=1,
                    detection_method="WORKFLOW_HEURISTIC",
                    validation_status="POTENTIAL",
                    confidence="MEDIUM",
                    remediation_guidance="Verify router-level or endpoint-level authentication + RBAC middleware protects this workflow.",
                    sanitized_evidence=f"Workflow route '{name}' in {wf['source']} lacked local auth guard token (check router middleware if applied globally).",
                ))

        unknowns: List[str] = []
        if not app_model["frontend"]["observable"]:
            unknowns.append("No frontend UI framework files observed in workspace.")
        if not app_model["backend"]["observable"]:
            unknowns.append("No backend server framework files observed in workspace.")
        if not app_model["databases"]:
            unknowns.append("No database driver or schema files observed.")
        app_model["unknowns"] = unknowns
        app_model["files_analyzed_count"] = len(all_files)
        return app_model, UniversalArchitectureAnalyzer._python_ast_refine(all_files, base_dir, findings)

    @staticmethod
    def _python_ast_refine(
        all_files: List[str],
        base_dir: str,
        findings: List[NormalizedFindingData],
    ) -> List[NormalizedFindingData]:
        """AST-verify Python findings to eliminate false positives in comments/docstrings."""
        by_rel_ast: Dict[str, Set[int]] = {}
        for fpath in all_files:
            if not fpath.endswith(".py"):
                continue
            rel = os.path.relpath(fpath, base_dir)
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                    tree = ast.parse(fh.read())
                call_lines: Set[int] = set()
                for node in ast.walk(tree):
                    if isinstance(node, ast.Call) and hasattr(node, "lineno"):
                        end_ln = getattr(node, "end_lineno", node.lineno) or node.lineno
                        for ln in range(node.lineno, end_ln + 1):
                            call_lines.add(ln)
                by_rel_ast[rel] = call_lines
            except Exception:
                continue

        refined: List[NormalizedFindingData] = []
        for item in findings:
            if item.file_path and item.file_path.endswith(".py") and item.file_path in by_rel_ast:
                if item.scanner_rule_id in (
                    "backend.sqli.dynamic-query",
                    "backend.cmdi.shell-execution",
                    "backend.deserialization.unsafe",
                ):
                    if item.start_line and item.start_line not in by_rel_ast[item.file_path]:
                        continue
            refined.append(item)
        return refined
