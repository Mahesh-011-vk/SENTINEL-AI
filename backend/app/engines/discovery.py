import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from app.core.ssrf import TargetSecurityValidator, SSRFValidationError
from app.models.asset import Asset, AssetType, AssetAuthorization
from app.models.intelligence import AssetComponent
from app.scanners.workspace import WorkspaceManager, WorkspaceError


IGNORE_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".next", "dist", "build"}

EXT_TO_LANGUAGE = {
    ".py": "Python",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".go": "Go",
    ".java": "Java",
    ".kt": "Kotlin",
    ".rs": "Rust",
    ".rb": "Ruby",
    ".php": "PHP",
    ".swift": "Swift",
    ".tf": "Terraform",
}

KNOWN_FRAMEWORKS = {
    "fastapi": "FastAPI",
    "django": "Django",
    "flask": "Flask",
    "sqlalchemy": "SQLAlchemy",
    "celery": "Celery",
    "next": "Next.js",
    "react": "React",
    "express": "Express",
    "nestjs": "NestJS",
}

KNOWN_AI_SDKS = {
    "openai": "OpenAI SDK",
    "anthropic": "Anthropic SDK",
    "google-generativeai": "Google Gemini SDK",
    "google-genai": "Google GenAI SDK",
    "langchain": "LangChain",
    "llama-index": "LlamaIndex",
    "chromadb": "ChromaDB",
    "pinecone": "Pinecone",
    "mcp": "Model Context Protocol (MCP)",
    "transformers": "HuggingFace Transformers",
}


@dataclass
class DiscoveredComponentData:
    component_type: str
    name: str
    version: Optional[str] = None
    ecosystem: Optional[str] = None
    purl: Optional[str] = None
    source_file: Optional[str] = None
    discovery_mode: str = "WHITE_BOX"
    metadata_json: Dict[str, Any] = field(default_factory=dict)


class AppDiscoveryEngine:
    """
    Division 01: Application Discovery Intelligence.
    Identifies languages, frameworks, AI/LLM SDKs, dependency manifests,
    infrastructure artifacts, and external HTTP technology stacks.
    """

    @classmethod
    def discover_directory(cls, root_dir: str, max_files: int = 3000) -> List[DiscoveredComponentData]:
        results: List[DiscoveredComponentData] = []
        seen_keys = set()

        def add_comp(comp: DiscoveredComponentData) -> None:
            key = (comp.component_type, comp.name.lower(), comp.version or "", comp.source_file or "")
            if key not in seen_keys:
                seen_keys.add(key)
                results.append(comp)

        file_count = 0
        for dirpath, dirnames, filenames in os.walk(root_dir):
            dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
            for fname in filenames:
                file_count += 1
                if file_count > max_files:
                    return results

                full_path = os.path.join(dirpath, fname)
                rel_path = os.path.relpath(full_path, root_dir)
                lower_name = fname.lower()
                _, ext = os.path.splitext(lower_name)

                if ext in EXT_TO_LANGUAGE:
                    add_comp(DiscoveredComponentData(
                        component_type="LANGUAGE",
                        name=EXT_TO_LANGUAGE[ext],
                        source_file=rel_path,
                    ))

                if lower_name in ("dockerfile", "docker-compose.yml", "docker-compose.yaml") or ext == ".tf":
                    add_comp(DiscoveredComponentData(
                        component_type="INFRA",
                        name="Docker" if "docker" in lower_name else "Terraform",
                        source_file=rel_path,
                    ))

                if lower_name in ("androidmanifest.xml", "info.plist"):
                    add_comp(DiscoveredComponentData(
                        component_type="MOBILE",
                        name="Android" if "android" in lower_name else "iOS",
                        source_file=rel_path,
                    ))

                if lower_name in ("requirements.txt", "requirements-dev.txt"):
                    cls._parse_requirements_txt(full_path, rel_path, add_comp)
                elif lower_name == "package.json":
                    cls._parse_package_json(full_path, rel_path, add_comp)
                elif lower_name in ("openapi.json", "swagger.json"):
                    add_comp(DiscoveredComponentData(
                        component_type="ENDPOINT",
                        name="OpenAPI Specification",
                        source_file=rel_path,
                    ))

        return results

    @staticmethod
    def _classify_package(pkg_name: str, version: Optional[str], ecosystem: str, rel_path: str, add_comp) -> None:
        norm = pkg_name.lower().strip()
        purl = f"pkg:{ecosystem}/{norm}" + (f"@{version}" if version else "")
        add_comp(DiscoveredComponentData(
            component_type="PACKAGE",
            name=norm,
            version=version,
            ecosystem=ecosystem,
            purl=purl,
            source_file=rel_path,
        ))
        if norm in KNOWN_FRAMEWORKS:
            add_comp(DiscoveredComponentData(
                component_type="FRAMEWORK",
                name=KNOWN_FRAMEWORKS[norm],
                version=version,
                ecosystem=ecosystem,
                source_file=rel_path,
            ))
        if norm in KNOWN_AI_SDKS:
            add_comp(DiscoveredComponentData(
                component_type="AI_SDK",
                name=KNOWN_AI_SDKS[norm],
                version=version,
                ecosystem=ecosystem,
                source_file=rel_path,
            ))

    @classmethod
    def _parse_requirements_txt(cls, full_path: str, rel_path: str, add_comp) -> None:
        try:
            with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    stripped = line.strip()
                    if not stripped or stripped.startswith("#") or stripped.startswith("-"):
                        continue
                    match = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[.*?\])?\s*(?:==|>=|<=|~=|!=)?\s*([A-Za-z0-9_.\-*]+)?", stripped)
                    if match:
                        cls._classify_package(match.group(1), match.group(2), "pypi", rel_path, add_comp)
        except OSError:
            pass

    @classmethod
    def _parse_package_json(cls, full_path: str, rel_path: str, add_comp) -> None:
        try:
            with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                return
            for section in ("dependencies", "devDependencies"):
                deps = data.get(section, {})
                if isinstance(deps, dict):
                    for name, ver in deps.items():
                        clean_ver = str(ver).lstrip("^~>=< ")
                        cls._classify_package(name, clean_ver, "npm", rel_path, add_comp)
        except Exception:
            pass

    @classmethod
    def discover_external_url(
        cls,
        target_url: str,
        allowed_domains: Optional[List[str]] = None,
    ) -> List[DiscoveredComponentData]:
        results: List[DiscoveredComponentData] = []
        try:
            resp = TargetSecurityValidator.safe_http_get(
                target_url,
                timeout_seconds=10.0,
                allowed_domains=allowed_domains,
            )
        except (SSRFValidationError, Exception):
            return results

        headers = {k.lower(): v for k, v in resp.headers.items()}
        if "server" in headers:
            results.append(DiscoveredComponentData(
                component_type="INFRA",
                name=f"HTTP Server: {headers['server'][:100]}",
                source_file=target_url,
                discovery_mode="BLACK_BOX",
            ))
        if "x-powered-by" in headers:
            results.append(DiscoveredComponentData(
                component_type="FRAMEWORK",
                name=headers["x-powered-by"][:100],
                source_file=target_url,
                discovery_mode="BLACK_BOX",
            ))

        body = resp.text[:50000] if resp.text else ""
        if "/_next/static" in body or "__NEXT_DATA__" in body:
            results.append(DiscoveredComponentData(
                component_type="FRAMEWORK",
                name="Next.js",
                source_file=target_url,
                discovery_mode="BLACK_BOX",
            ))
        return results

    @classmethod
    def discover_and_persist(
        cls,
        db: Session,
        asset: Asset,
        workspace_dir: Optional[str] = None,
    ) -> List[AssetComponent]:
        discovered: List[DiscoveredComponentData] = []
        used_source = False

        if workspace_dir and os.path.isdir(workspace_dir):
            used_source = True
            discovered = cls.discover_directory(workspace_dir)
        elif asset.asset_type == AssetType.REPOSITORY and os.path.isdir(asset.target_locator):
            used_source = True
            discovered = cls.discover_directory(asset.target_locator)
        elif asset.asset_type == AssetType.REPOSITORY and asset.target_locator.startswith(("http://", "https://")):
            ws_dir = None
            cleanup = False
            try:
                ws_dir, cleanup = WorkspaceManager.prepare_workspace(asset.target_locator)
                used_source = True
                discovered = cls.discover_directory(ws_dir)
            except (WorkspaceError, Exception):
                discovered = []
            finally:
                WorkspaceManager.cleanup(ws_dir, cleanup)
        elif asset.asset_type in (AssetType.WEB_APPLICATION, AssetType.API_ENDPOINT):
            auth_rec = (
                db.query(AssetAuthorization)
                .filter(AssetAuthorization.asset_id == asset.id, AssetAuthorization.is_revoked.is_(False))
                .first()
            )
            allowed = [d.strip() for d in auth_rec.allowed_domains.split(",")] if auth_rec and auth_rec.allowed_domains else None
            discovered = cls.discover_external_url(asset.target_locator, allowed_domains=allowed)
            if discovered:
                used_source = True

        existing_rows = db.query(AssetComponent).filter(AssetComponent.asset_id == asset.id).all()
        if not discovered and not used_source and existing_rows:
            # Preserve components previously indexed from an ephemeral archive upload
            return existing_rows

        # Replace previous discovered components for this asset cleanly
        db.query(AssetComponent).filter(AssetComponent.asset_id == asset.id).delete()
        persisted: List[AssetComponent] = []
        for item in discovered:
            row = AssetComponent(
                project_id=asset.project_id,
                asset_id=asset.id,
                component_type=item.component_type,
                name=item.name,
                version=item.version,
                ecosystem=item.ecosystem,
                purl=item.purl,
                source_file=item.source_file,
                discovery_mode=item.discovery_mode,
                metadata_json=item.metadata_json,
            )
            db.add(row)
            persisted.append(row)

        db.commit()
        for row in persisted:
            db.refresh(row)
        return persisted
