import enum
from datetime import datetime
from sqlalchemy import Boolean, DateTime, Enum, ForeignKey, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database import Base, TimestampMixin, generate_uuid


class WebsiteAssessmentType(str, enum.Enum):
    PUBLIC_PASSIVE = "PUBLIC_PASSIVE"
    AUTHORIZED = "AUTHORIZED"


class WebsiteScanProfile(str, enum.Enum):
    PASSIVE = "PASSIVE"
    STANDARD = "STANDARD"
    ADVANCED = "ADVANCED"


class OwnershipVerificationMethod(str, enum.Enum):
    DNS_TXT = "DNS_TXT"
    HTTP_WELL_KNOWN = "HTTP_WELL_KNOWN"
    GITHUB_INTEGRATION = "GITHUB_INTEGRATION"
    ADMIN_ATTESTATION = "ADMIN_ATTESTATION"


class OwnershipVerificationStatus(str, enum.Enum):
    PENDING = "PENDING"
    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    EXPIRED = "EXPIRED"


class WebsiteTarget(Base, TimestampMixin):
    __tablename__ = "website_targets"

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
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    canonical_origin: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(255), nullable=False)
    business_description: Mapped[str] = mapped_column(Text, nullable=True)
    created_by_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id"), nullable=False)

    asset = relationship("Asset")
    project = relationship("Project")
    verifications = relationship(
        "TargetOwnershipVerification", back_populates="website_target", cascade="all, delete-orphan"
    )
    assessments = relationship(
        "WebsiteAssessment", back_populates="website_target", cascade="all, delete-orphan"
    )


class TargetOwnershipVerification(Base, TimestampMixin):
    __tablename__ = "target_ownership_verifications"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    website_target_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("website_targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    verification_method: Mapped[OwnershipVerificationMethod] = mapped_column(
        Enum(OwnershipVerificationMethod), nullable=False
    )
    challenge_token: Mapped[str] = mapped_column(String(128), nullable=False)
    verification_target: Mapped[str] = mapped_column(String(1024), nullable=False)
    status: Mapped[OwnershipVerificationStatus] = mapped_column(
        Enum(OwnershipVerificationStatus), default=OwnershipVerificationStatus.PENDING, nullable=False
    )
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_by_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id"), nullable=True)
    evidence_detail: Mapped[str] = mapped_column(Text, nullable=True)

    website_target = relationship("WebsiteTarget", back_populates="verifications")


class WebsiteAssessment(Base, TimestampMixin):
    __tablename__ = "website_assessments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    website_target_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("website_targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_job_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    triggered_by_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id"), nullable=False)

    assessment_type: Mapped[WebsiteAssessmentType] = mapped_column(
        Enum(WebsiteAssessmentType), default=WebsiteAssessmentType.PUBLIC_PASSIVE, nullable=False
    )
    scan_profile: Mapped[WebsiteScanProfile] = mapped_column(
        Enum(WebsiteScanProfile), default=WebsiteScanProfile.PASSIVE, nullable=False
    )
    authorization_state: Mapped[str] = mapped_column(String(50), default="UNVERIFIED_PUBLIC", nullable=False)
    verification_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("target_ownership_verifications.id", ondelete="SET NULL"), nullable=True
    )

    scope_json: Mapped[dict] = mapped_column(JSON, nullable=True)
    encrypted_credentials_blob: Mapped[str] = mapped_column(Text, nullable=True)
    category_matrix_json: Mapped[list] = mapped_column(JSON, nullable=True)
    coverage_json: Mapped[dict] = mapped_column(JSON, nullable=True)
    posture_summary_json: Mapped[dict] = mapped_column(JSON, nullable=True)
    kill_switched: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=True)

    website_target = relationship("WebsiteTarget", back_populates="assessments")
    scan_job = relationship("ScanJob")
