import json
from pathlib import Path
from typing import List, Optional, Union
from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parents[2]
DEFAULT_DB_PATH = str(ROOT_DIR / "sentinelai.db")
DEFAULT_DEV_SECRET_KEY = "09d25e094faa6ca2556c818166b7a9563b93f7099f6f0f4caa6cf63b88e8d3e7"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )

    PROJECT_NAME: str = "SentinelAI Security Intelligence Platform"
    API_V1_STR: str = "/api/v1"
    ENVIRONMENT: str = Field(
        default="development",
        description="Environment: development, test, staging, production"
    )

    # Secret Key for JWT & Security signing
    SECRET_KEY: str = Field(
        default=DEFAULT_DEV_SECRET_KEY,
        description="JWT Secret key. Must be overridden with >=32 char random secret in staging/production."
    )
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_MINUTES: int = 60 * 24 * 7  # 7 days

    # Database
    DATABASE_URL: str = Field(
        default=f"sqlite:///{DEFAULT_DB_PATH}",
        description="Database URL. SQLite for local dev; PostgreSQL in production."
    )
    AUTO_CREATE_TABLES: bool = Field(
        default=False,
        description="Auto-create SQLAlchemy tables on startup (dev/test only; production uses Alembic)."
    )

    # Reverse Proxy & CORS
    TRUST_PROXY_HEADERS: bool = Field(
        default=False,
        description="Trust X-Forwarded-For only when deployed behind a verified TLS reverse proxy."
    )
    BACKEND_CORS_ORIGINS: Union[List[str], str] = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ]
    BACKEND_CORS_ORIGIN_REGEX: Optional[str] = r"^https?://(localhost|127\.0\.0\.1)(:[0-9]+)?$"

    # AI Service Settings
    AI_PROVIDER: str = Field(default="mock", description="AI Provider: mock, openai, anthropic, or gemini")
    AI_API_KEY: Optional[str] = None
    AI_MODEL_NAME: str = "sentinel-security-reasoner"
    AI_TOKEN_BUDGET: int = 2000
    AI_REQUEST_TIMEOUT_SECONDS: int = 30

    # Risk Engine
    RISK_ENGINE_VERSION: str = "1.0.0"

    # Scanner Sandbox & Resource Limits
    USE_CELERY_WORKER: bool = Field(
        default=False,
        description="Dispatch asynchronous scan jobs to Celery/Redis workers instead of in-process BackgroundTasks."
    )
    REDIS_URL: str = Field(
        default="redis://localhost:6379/0",
        description="Redis broker and revocation store URL."
    )
    SCAN_EXECUTION_TIMEOUT_SECONDS: int = 300
    MAX_ARCHIVE_SIZE_BYTES: int = 100 * 1024 * 1024  # 100 MB
    MAX_ARCHIVE_FILES: int = 5000
    ALLOW_LOCAL_TARGETS: bool = Field(
        default=False,
        description="Set to true ONLY in strictly isolated local test lab environments"
    )
    ALLOW_MOCK_SCANNERS: bool = Field(
        default=False,
        description="Allow MockScannerAdapter fallback when binaries are missing (never allowed in staging/production)."
    )

    @field_validator("BACKEND_CORS_ORIGINS", mode="before")
    @classmethod
    def parse_cors_origins(cls, v: Union[List[str], str]) -> List[str]:
        if isinstance(v, list):
            return [str(item).strip() for item in v if str(item).strip()]
        if isinstance(v, str):
            stripped = v.strip()
            if not stripped:
                return []
            if stripped.startswith("["):
                parsed = json.loads(stripped)
                return [str(item).strip() for item in parsed if str(item).strip()]
            return [item.strip() for item in stripped.split(",") if item.strip()]
        return []

    @model_validator(mode="after")
    def validate_production_security(self) -> "Settings":
        env = self.ENVIRONMENT.strip().lower()
        if env in ("production", "staging"):
            if self.SECRET_KEY == DEFAULT_DEV_SECRET_KEY or len(self.SECRET_KEY.strip()) < 32:
                raise ValueError(
                    "SECURITY VIOLATION: SECRET_KEY must be overridden with a cryptographically random "
                    "secret (>= 32 characters) when ENVIRONMENT is staging or production."
                )
            if self.ALLOW_MOCK_SCANNERS:
                raise ValueError(
                    "SECURITY VIOLATION: ALLOW_MOCK_SCANNERS cannot be enabled in staging or production."
                )
        return self


settings = Settings()
