from datetime import datetime, timezone
from sqlalchemy import String, Boolean, Float, ForeignKey, DateTime, Text, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database import Base, TimestampMixin, generate_uuid


class AssetComponent(Base, TimestampMixin):
    """Discovered technology stack, framework, package dependency, or endpoint for an Asset."""
    __tablename__ = "asset_components"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    project_id: Mapped[str] = mapped_column(String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id: Mapped[str] = mapped_column(String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    component_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)  # LANGUAGE, FRAMEWORK, PACKAGE, AI_SDK, INFRA, ENDPOINT
    name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(100), nullable=True)
    ecosystem: Mapped[str] = mapped_column(String(50), nullable=True)
    purl: Mapped[str] = mapped_column(String(512), nullable=True)
    source_file: Mapped[str] = mapped_column(String(512), nullable=True)
    discovery_mode: Mapped[str] = mapped_column(String(30), default="WHITE_BOX", nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, nullable=True)

    asset = relationship("Asset")


class VulnerabilityIntel(Base, TimestampMixin):
    """Authoritative external threat intelligence cache (CVE, CVSS, CISA KEV, EPSS, OSV)."""
    __tablename__ = "vulnerability_intel"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    cve_id: Mapped[str] = mapped_column(String(50), nullable=False, unique=True, index=True)
    osv_id: Mapped[str] = mapped_column(String(100), nullable=True, index=True)
    cvss_v3_score: Mapped[float] = mapped_column(Float, nullable=True)
    cvss_v3_vector: Mapped[str] = mapped_column(String(120), nullable=True)
    epss_score: Mapped[float] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float] = mapped_column(Float, nullable=True)
    is_kev: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    kev_date_added: Mapped[str] = mapped_column(String(30), nullable=True)
    kev_due_date: Mapped[str] = mapped_column(String(30), nullable=True)
    exploit_available: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    source_name: Mapped[str] = mapped_column(String(100), nullable=False)
    source_url: Mapped[str] = mapped_column(String(512), nullable=True)
    summary: Mapped[str] = mapped_column(Text, nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class FindingRelationship(Base, TimestampMixin):
    """Cross-scanner finding correlation and attack-surface relationship edge."""
    __tablename__ = "finding_relationships"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    project_id: Mapped[str] = mapped_column(String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    source_finding_id: Mapped[str] = mapped_column(String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    target_finding_id: Mapped[str] = mapped_column(String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    relationship_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)  # SAME_ROOT_CAUSE, AMPLIFIES_EXPOSURE, ATTACK_PATH
    confidence: Mapped[float] = mapped_column(Float, default=0.85, nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
