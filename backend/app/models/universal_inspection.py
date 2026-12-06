from datetime import datetime
from sqlalchemy import DateTime, ForeignKey, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database import Base, TimestampMixin, generate_uuid


class UniversalInspection(Base, TimestampMixin):
    """
    Unified inspection record for SentinelAI's primary 'Inspect Anything' entry point.
    Links the auto-identified target (Website, GitHub Repo, Archive, Mobile APK, IaC, API Spec, or File)
    with its discovered Application Model, 10 transparent 0-100 posture scores,
    4-tier action plan, coverage boundaries, and underlying ScanJob/Asset.
    """
    __tablename__ = "universal_inspections"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_job_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    triggered_by_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id"), nullable=False)

    input_kind: Mapped[str] = mapped_column(String(32), nullable=False)  # URL, GITHUB_REPO, FILE_UPLOAD
    submitted_input: Mapped[str] = mapped_column(String(2048), nullable=False)
    detected_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    inspection_mode: Mapped[str] = mapped_column(String(48), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False, index=True)
    error_message: Mapped[str] = mapped_column(Text, nullable=True)

    application_model_json: Mapped[dict] = mapped_column(JSON, nullable=True)
    planned_stages_json: Mapped[list] = mapped_column(JSON, nullable=True)
    stage_progress_json: Mapped[list] = mapped_column(JSON, nullable=True)
    scores_json: Mapped[dict] = mapped_column(JSON, nullable=True)
    action_plan_json: Mapped[dict] = mapped_column(JSON, nullable=True)
    coverage_json: Mapped[dict] = mapped_column(JSON, nullable=True)

    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=True)

    project = relationship("Project")
    asset = relationship("Asset")
    scan_job = relationship("ScanJob")
