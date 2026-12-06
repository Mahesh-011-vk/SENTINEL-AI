from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict

from app.schemas.finding import FindingResponse
from app.schemas.scan import ScannerExecutionResponse


class InspectPreviewRequest(BaseModel):
    input_value: Optional[str] = None
    filename: Optional[str] = None
    content_type: Optional[str] = None


class InspectPreviewResponse(BaseModel):
    supported: bool
    input_kind: str
    detected_type: str
    inspection_mode: str
    summary: str
    planned_stages: List[str]
    selected_engines: List[str]
    unsupported_reason: Optional[str] = None
    recommended_alternative: Optional[str] = None


class InspectJsonRequest(BaseModel):
    project_id: str
    input_value: str
    authorized_scope: bool = False


class AIDeepReviewRequest(BaseModel):
    provider: Optional[str] = None
    api_key: Optional[str] = None
    model_name: Optional[str] = None


class UniversalInspectionSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    project_id: str
    asset_id: str
    scan_job_id: str
    input_kind: str
    submitted_input: str
    detected_type: str
    inspection_mode: str
    status: str
    error_message: Optional[str] = None
    scores_json: Optional[Dict[str, Any]] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    created_at: datetime


class UniversalInspectionDetail(UniversalInspectionSummary):
    application_model_json: Optional[Dict[str, Any]] = None
    planned_stages_json: Optional[List[str]] = None
    stage_progress_json: Optional[List[Dict[str, Any]]] = None
    action_plan_json: Optional[Dict[str, Any]] = None
    coverage_json: Optional[Dict[str, Any]] = None
    executions: List[ScannerExecutionResponse] = []
    findings: List[FindingResponse] = []
