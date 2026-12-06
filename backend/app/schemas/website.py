from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field

from app.models.website_assessment import (
    OwnershipVerificationMethod,
    OwnershipVerificationStatus,
    WebsiteAssessmentType,
    WebsiteScanProfile,
)
from app.schemas.finding import FindingResponse
from app.schemas.scan import ScannerExecutionResponse


class WebsiteTargetCreateRequest(BaseModel):
    project_id: str
    url: str = Field(..., min_length=7, max_length=2048)
    display_name: Optional[str] = Field(default=None, max_length=255)
    business_description: Optional[str] = Field(default=None, max_length=2000)


class WebsiteTargetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    project_id: str
    asset_id: str
    url: str
    canonical_origin: str
    hostname: str
    display_name: str
    business_description: Optional[str] = None
    created_at: datetime


class OwnershipChallengeRequest(BaseModel):
    verification_method: OwnershipVerificationMethod


class OwnershipVerificationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    website_target_id: str
    verification_method: OwnershipVerificationMethod
    challenge_token: str
    verification_target: str
    status: OwnershipVerificationStatus
    verified_at: Optional[datetime] = None
    evidence_detail: Optional[str] = None
    created_at: datetime


class WebsiteCredentialsInput(BaseModel):
    """Write-only optional test credentials encrypted at rest; never returned in responses."""
    bearer_token: Optional[str] = None
    cookies: Optional[Dict[str, str]] = None
    custom_headers: Optional[Dict[str, str]] = None
    username: Optional[str] = None
    password: Optional[str] = None


class WebsiteAssessmentCreateRequest(BaseModel):
    project_id: str
    url: str = Field(..., min_length=7, max_length=2048)
    display_name: Optional[str] = Field(default=None, max_length=255)
    business_description: Optional[str] = Field(default=None, max_length=2000)
    assessment_type: WebsiteAssessmentType = WebsiteAssessmentType.PUBLIC_PASSIVE
    scan_profile: WebsiteScanProfile = WebsiteScanProfile.PASSIVE
    ownership_declaration_confirmed: bool = False
    verification_id: Optional[str] = None

    # Authorized scope & safety limits
    allowed_domains: Optional[List[str]] = None
    in_scope_paths: Optional[List[str]] = None
    excluded_paths: Optional[List[str]] = None
    rate_limit_rps: float = Field(default=2.0, ge=0.2, le=10.0)
    max_pages: int = Field(default=10, ge=1, le=30)
    timeout_seconds: int = Field(default=120, ge=10, le=600)
    testing_window_note: Optional[str] = None
    test_credentials: Optional[WebsiteCredentialsInput] = None


class WebsiteAssessmentSummaryResponse(BaseModel):
    id: str
    project_id: str
    website_target_id: str
    asset_id: str
    scan_job_id: str
    url: str
    canonical_origin: str
    display_name: str
    assessment_type: WebsiteAssessmentType
    scan_profile: WebsiteScanProfile
    authorization_state: str
    scan_status: str
    kill_switched: bool
    posture_summary_json: Optional[Dict[str, Any]] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    created_at: datetime


class WebsiteAssessmentDetailResponse(WebsiteAssessmentSummaryResponse):
    scope_json: Optional[Dict[str, Any]] = None
    category_matrix_json: Optional[List[Dict[str, Any]]] = None
    coverage_json: Optional[Dict[str, Any]] = None
    executions: List[ScannerExecutionResponse] = []
    findings: List[FindingResponse] = []
