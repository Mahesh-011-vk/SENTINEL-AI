import uuid
from datetime import datetime, timezone
from typing import Generator, Optional
from sqlalchemy import create_engine, DateTime, text
from sqlalchemy.orm import declarative_base, sessionmaker, Session, Mapped, mapped_column
from app.config import settings

# Normalize postgres URLs to psycopg v3 dialect and configure dialect-specific options
database_url = settings.DATABASE_URL
if database_url.startswith("postgresql://"):
    database_url = database_url.replace("postgresql://", "postgresql+psycopg://", 1)
elif database_url.startswith("postgres://"):
    database_url = database_url.replace("postgres://", "postgresql+psycopg://", 1)

connect_args = {}
if database_url.startswith("sqlite"):
    connect_args = {"check_same_thread": False}

engine = create_engine(
    database_url,
    connect_args=connect_args,
    echo=False,
    future=True
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()


class TimestampMixin:
    """Standardized timestamp mixin for auditability."""
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False
    )


def generate_uuid() -> str:
    """Generate RFC 4122 UUID4 string."""
    return str(uuid.uuid4())


def set_rls_tenant_context(db: Session, tenant_id: Optional[str]) -> None:
    """Bind PostgreSQL session-local RLS tenant context GUC (no-op on SQLite)."""
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql" and tenant_id:
        db.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )


def get_db() -> Generator[Session, None, None]:
    """FastAPI database dependency yielding an isolated session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
