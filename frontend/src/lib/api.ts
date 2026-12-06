export type UserRole = 'SUPERADMIN' | 'SECURITY_ADMIN' | 'ENGINEER' | 'AUDITOR';

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: UserRole;
  tenant_id: string;
  is_active?: boolean;
}

export interface TenantOrg {
  id: string;
  name: string;
  slug: string;
  is_active: boolean;
  created_at: string;
}

export interface Project {
  id: string;
  tenant_id: string;
  name: string;
  description: string | null;
  created_at: string;
}

export type AssetType =
  | 'REPOSITORY'
  | 'WEB_APPLICATION'
  | 'CONTAINER_IMAGE'
  | 'API_ENDPOINT'
  | 'MOBILE_APP'
  | 'CLOUD_INFRA'
  | 'DATABASE';

export interface Asset {
  id: string;
  project_id: string;
  name: string;
  asset_type: AssetType;
  target_locator: string;
  environment: 'PRODUCTION' | 'STAGING' | 'DEVELOPMENT';
  business_criticality: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  exposure: 'INTERNET_FACING' | 'INTERNAL' | 'RESTRICTED';
}

export interface AssetComponent {
  id: string;
  asset_id: string;
  component_type: string;
  name: string;
  version: string | null;
  ecosystem: string | null;
  purl: string | null;
  source_file: string | null;
  discovery_mode: string;
}

export interface FindingEvidence {
  id: string;
  evidence_type: string;
  file_path: string | null;
  start_line: number | null;
  end_line: number | null;
  sanitized_snippet: string;
}

export interface Finding {
  id: string;
  project_id: string;
  asset_id: string;
  scan_job_id: string;
  fingerprint: string;
  title: string;
  description: string;
  category: 'SAST' | 'SCA' | 'SECRET' | 'DAST' | 'CONFIG' | string;
  scanner_name: string;
  scanner_rule_id: string;
  cwe_id: string | null;
  original_severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  internal_risk_level: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  internal_risk_score: number;
  risk_rationale: string | null;
  status:
    | 'OPEN'
    | 'TRIAGED'
    | 'ACCEPTED_RISK'
    | 'FALSE_POSITIVE'
    | 'REMEDIATION_IN_PROGRESS'
    | 'RESOLVED_VERIFICATION_PENDING'
    | 'VERIFIED_RESOLVED'
    | 'REOPENED';
  first_seen_at: string;
  last_seen_at: string;
  detection_method?: string;
  validation_status?: string;
  confidence?: string;
  affected_url?: string | null;
  http_evidence_json?: Record<string, unknown> | null;
  business_impact?: string | null;
  technical_impact?: string | null;
  remediation_guidance?: string | null;
  evidence: FindingEvidence[];
}

export type WebsiteAssessmentType = 'PUBLIC_PASSIVE' | 'AUTHORIZED';
export type WebsiteScanProfile = 'PASSIVE' | 'STANDARD' | 'ADVANCED';
export type OwnershipVerificationMethod =
  | 'DNS_TXT'
  | 'HTTP_WELL_KNOWN'
  | 'GITHUB_INTEGRATION'
  | 'ADMIN_ATTESTATION';

export interface WebsiteTarget {
  id: string;
  project_id: string;
  asset_id: string;
  url: string;
  canonical_origin: string;
  hostname: string;
  display_name: string;
  business_description: string | null;
  created_at: string;
}

export interface OwnershipVerification {
  id: string;
  website_target_id: string;
  verification_method: OwnershipVerificationMethod;
  challenge_token: string;
  verification_target: string;
  status: 'PENDING' | 'VERIFIED' | 'FAILED' | 'EXPIRED';
  verified_at: string | null;
  evidence_detail: string | null;
  created_at: string;
}

export interface WebsiteAssessmentSummary {
  id: string;
  project_id: string;
  website_target_id: string;
  asset_id: string;
  scan_job_id: string;
  url: string;
  canonical_origin: string;
  display_name: string;
  assessment_type: WebsiteAssessmentType;
  scan_profile: WebsiteScanProfile;
  authorization_state: string;
  scan_status: string;
  kill_switched: boolean;
  posture_summary_json: Record<string, number> | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export interface WebsiteCategoryMatrixItem {
  category: string;
  status: string;
  findings_count: number;
  reason: string;
}

export interface WebsiteAssessmentDetail extends WebsiteAssessmentSummary {
  scope_json: Record<string, unknown> | null;
  category_matrix_json: WebsiteCategoryMatrixItem[] | null;
  coverage_json: {
    tested_scanners?: string[];
    skipped_or_failed_scanners?: Array<{ scanner: string; reason: string }>;
    not_tested_categories?: string[];
    limitations?: string[];
  } | null;
  executions: ScannerExecution[];
  findings: Finding[];
}

export interface InspectPreview {
  supported: boolean;
  input_kind: string;
  detected_type: string;
  inspection_mode: string;
  summary: string;
  planned_stages: string[];
  selected_engines: string[];
  unsupported_reason?: string | null;
  recommended_alternative?: string | null;
}

export interface UniversalRecommendation {
  finding_id: string;
  title: string;
  priority: string;
  risk_score: number;
  validation_status: string;
  smart_action_tier: string;
  smart_action_label: string;
  required_role: string;
  estimated_complexity: string;
  what_is_problem: string;
  where_is_problem: string;
  why_it_matters: string;
  how_to_fix: string;
  what_to_execute: string[];
  how_to_verify: string;
  if_not_fixed: string;
}

export interface UniversalInspectionSummary {
  id: string;
  project_id: string;
  asset_id: string;
  scan_job_id: string;
  input_kind: string;
  submitted_input: string;
  detected_type: string;
  inspection_mode: string;
  status: string;
  error_message?: string | null;
  scores_json?: Record<string, unknown> | null;
  started_at?: string | null;
  completed_at?: string | null;
  created_at: string;
}

export interface UniversalInspectionDetail extends UniversalInspectionSummary {
  application_model_json?: Record<string, unknown> | null;
  planned_stages_json?: string[] | null;
  stage_progress_json?: Array<{ stage: string; status: string; detail: string }> | null;
  action_plan_json?: {
    immediate_actions?: UniversalRecommendation[];
    high_priority_actions?: UniversalRecommendation[];
    medium_priority_improvements?: UniversalRecommendation[];
    low_priority_improvements?: UniversalRecommendation[];
    all_recommendations?: UniversalRecommendation[];
    generated_test_cases?: Array<{ id: string; title: string; type: string; target: string; snippet: string }>;
    production_architecture_hardening?: Array<{ layer: string; recommendation: string }>;
  } | null;
  coverage_json?: {
    tested_scanners?: string[];
    skipped_or_failed_scanners?: Array<{ scanner: string; status: string; reason: string }>;
    inspected_domains?: string[];
    uninspected_domains?: string[];
    unknowns?: string[];
    limitations?: string[];
  } | null;
  executions: ScannerExecution[];
  findings: Finding[];
}

export interface FindingRelationship {
  id: string;
  source_finding_id: string;
  target_finding_id: string;
  relationship_type: string;
  confidence: number;
  rationale: string;
}

export interface VulnerabilityIntel {
  cve_id: string;
  osv_id: string | null;
  cvss_v3_score: number | null;
  epss_score: number | null;
  epss_percentile: number | null;
  is_kev: boolean;
  kev_date_added: string | null;
  exploit_available: boolean;
  source_name: string;
  source_url: string | null;
  summary: string | null;
}

export interface ScannerExecution {
  id: string;
  scanner_name: string;
  scanner_version: string;
  status: 'SUCCESS' | 'FAILED' | 'TIMEOUT' | 'SKIPPED';
  exit_code: number;
  execution_time_seconds: number;
  error_log: string | null;
}

export type AssessmentMode = 'BLACK_BOX' | 'GRAY_BOX' | 'WHITE_BOX' | 'CONTINUOUS';

export interface ScanJob {
  id: string;
  project_id: string;
  asset_id: string;
  scan_type: 'FULL' | 'SAST' | 'SCA' | 'SECRET' | 'DAST' | 'CONFIG';
  assessment_mode?: AssessmentMode;
  coverage_summary_json?: Record<string, unknown> | null;
  status: 'PENDING' | 'RUNNING' | 'COMPLETED' | 'PARTIAL_SUCCESS' | 'FAILED' | 'CANCELLED';
  error_message?: string | null;
  started_at: string | null;
  completed_at: string | null;
  executions: ScannerExecution[];
}

export interface RemediationRecord {
  id: string;
  finding_id: string;
  assigned_to_id: string;
  proposed_patch: string | null;
  patch_review_status: 'PROPOSED' | 'APPROVED' | 'REJECTED';
  remediation_notes: string | null;
  target_completion_date: string | null;
  created_at: string;
  updated_at: string;
}

export interface PolicyDefinition {
  id: string;
  project_id: string;
  name: string;
  max_critical_findings: number;
  max_high_findings: number;
  max_risk_score: number;
  allow_unresolved_secrets: boolean;
  max_cvss_threshold: number;
  enforce_production_tls: boolean;
  is_active: boolean;
  created_at: string;
}

export interface ScanSchedule {
  id: string;
  project_id: string;
  asset_id: string;
  scan_type: string;
  assessment_mode: string;
  cron_expression: string;
  is_active: boolean;
  last_run_at: string | null;
  created_at: string;
}

export interface IntegrationConfig {
  id: string;
  provider: string;
  name: string;
  endpoint_url: string | null;
  has_webhook_secret: boolean;
  is_active: boolean;
  created_at: string;
}

export interface PostureSnapshot {
  id: string;
  project_id: string;
  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  avg_risk_score: number;
  policy_status: string;
  captured_at: string;
}

export interface NotificationEvent {
  id: string;
  project_id: string | null;
  severity: string;
  channel: string;
  title: string;
  message: string;
  is_read: boolean;
  created_at: string;
}

export interface AuditLog {
  id: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  client_ip: string | null;
  created_at: string;
  details_json: Record<string, unknown> | null;
}

export interface AIExplanation {
  finding_id: string;
  summary: string;
  technical_root_cause: string;
  exploitability_assessment: string;
  remediation_guidance: string;
  illustrative_patch_diff: string | null;
  suggested_unit_tests: string[];
  authoritative_references: string[];
  limitations_and_disclaimer: string;
  is_unverified_proposal: boolean;
}

export interface PolicyRuleResult {
  rule_id: string;
  title: string;
  status: 'PASS' | 'FAIL' | 'WARN';
  severity: string;
  threshold: string | number | boolean;
  observed_value: string | number;
  message: string;
}

export interface PolicyEvaluationResult {
  project_id: string;
  overall_status: 'PASSED' | 'FAILED' | 'WARNING';
  summary: string;
  evaluated_at: string;
  engine_version: string;
  total_active_findings: number;
  blocking_findings_count: number;
  rule_results: PolicyRuleResult[];
  blocking_finding_ids: string[];
}

export interface VerificationResult {
  finding_id: string;
  verification_record_id: string;
  outcome: 'VERIFIED_RESOLVED' | 'STILL_DETECTED' | 'INCONCLUSIVE';
  comparison_notes: string;
  new_finding_status: string;
  verified_at?: string;
}

export interface CycloneDXSbom {
  bomFormat: string;
  specVersion: string;
  components?: Array<{ name: string; version?: string; type?: string; purl?: string }>;
  vulnerabilities?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export const API_BASE = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000/api/v1';
export const IS_DEMO_MODE = process.env.NEXT_PUBLIC_DEMO_MODE === 'true';

export const apiClient = {
  getToken: () => (typeof window !== 'undefined' ? localStorage.getItem('sentinel_token') : null),
  getRefreshToken: () => (typeof window !== 'undefined' ? localStorage.getItem('sentinel_refresh_token') : null),
  setTokens: (accessToken: string, refreshToken?: string | null) => {
    if (typeof window !== 'undefined') {
      localStorage.setItem('sentinel_token', accessToken);
      if (refreshToken) {
        localStorage.setItem('sentinel_refresh_token', refreshToken);
      }
    }
  },
  clearToken: () => {
    if (typeof window !== 'undefined') {
      localStorage.removeItem('sentinel_token');
      localStorage.removeItem('sentinel_refresh_token');
    }
  },

  async request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
    if (IS_DEMO_MODE) {
      const demo = getDemoPreviewFixture<T>(endpoint, options.method || 'GET');
      if (demo !== undefined) {
        return demo;
      }
    }

    const token = this.getToken();
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      ...(options.headers as Record<string, string>),
    };
    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }

    let res: Response;
    try {
      res = await fetch(`${API_BASE}${endpoint}`, {
        ...options,
        headers,
      });
    } catch {
      throw new Error(
        `Cannot reach SentinelAI API at ${API_BASE}. Check that the backend server is running and CORS permits this origin.`
      );
    }

    if (!res.ok) {
      const errorData = await res.json().catch(() => ({ detail: res.statusText }));
      const detail =
        typeof errorData.detail === 'string'
          ? errorData.detail
          : JSON.stringify(errorData.detail || res.statusText);
      throw new Error(detail || `Request failed with code ${res.status}`);
    }

    if (res.status === 204) {
      return undefined as T;
    }

    return (await res.json()) as T;
  },

  async login(email: string, password: string) {
    const data = await this.request<{
      access_token: string;
      refresh_token?: string;
      user_id: string;
      email: string;
      role: string;
      tenant_id: string;
    }>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    });
    this.setTokens(data.access_token, data.refresh_token);
    return data;
  },

  async register(payload: {
    email: string;
    password: string;
    full_name: string;
    tenant_name: string;
  }) {
    return this.request<User>('/auth/register', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async logout() {
    const refreshToken = this.getRefreshToken();
    try {
      if (this.getToken()) {
        await this.request<void>('/auth/logout', {
          method: 'POST',
          body: JSON.stringify({ refresh_token: refreshToken }),
        });
      }
    } finally {
      this.clearToken();
    }
  },

  async getMe() {
    return this.request<User>('/auth/me');
  },

  async getCurrentOrg() {
    return this.request<TenantOrg>('/orgs/current');
  },

  async getOrgUsers() {
    return this.request<User[]>('/orgs/users');
  },

  async updateOrgUserRole(userId: string, role: UserRole) {
    return this.request<User>(`/orgs/users/${userId}/role`, {
      method: 'PATCH',
      body: JSON.stringify({ role }),
    });
  },

  async provisionUser(payload: {
    email: string;
    password: string;
    full_name: string;
    role: UserRole;
  }) {
    return this.request<User>('/auth/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async getProjects() {
    return this.request<Project[]>('/projects');
  },

  async createProject(name: string, description?: string) {
    return this.request<Project>('/projects', {
      method: 'POST',
      body: JSON.stringify({ name, description }),
    });
  },

  async getAssets(projectId: string) {
    return this.request<Asset[]>(`/projects/${projectId}/assets`);
  },

  async createAsset(
    projectId: string,
    data: {
      name: string;
      asset_type: AssetType;
      target_locator: string;
      environment: string;
      business_criticality: string;
      exposure: string;
    }
  ) {
    return this.request<Asset>(`/projects/${projectId}/assets`, {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  async authorizeAsset(
    assetId: string,
    data: {
      scope_description: string;
      allowed_domains: string;
      expires_at: string;
    }
  ) {
    return this.request<Record<string, unknown>>(`/assets/${assetId}/authorizations`, {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  async discoverAsset(assetId: string) {
    return this.request<AssetComponent[]>(`/assets/${assetId}/discover`, { method: 'POST' });
  },

  async getAssetComponents(assetId: string) {
    return this.request<AssetComponent[]>(`/assets/${assetId}/components`);
  },

  async getProjectComponents(projectId: string) {
    return this.request<AssetComponent[]>(`/projects/${projectId}/components`);
  },

  async getProjectRelationships(projectId: string) {
    return this.request<FindingRelationship[]>(`/projects/${projectId}/relationships`);
  },

  async getScans(projectId: string) {
    return this.request<ScanJob[]>(`/projects/${projectId}/scans`);
  },

  async getScanStatus(scanId: string) {
    return this.request<ScanJob>(`/scans/${scanId}`);
  },

  async cancelScan(scanId: string) {
    return this.request<ScanJob>(`/scans/${scanId}/cancel`, { method: 'POST' });
  },

  async triggerScan(
    projectId: string,
    assetId: string,
    scanType: string,
    assessmentMode: AssessmentMode = 'WHITE_BOX',
    executeSync: boolean = true
  ) {
    return this.request<ScanJob>(
      `/projects/${projectId}/scans?execute_sync=${executeSync ? 'true' : 'false'}`,
      {
        method: 'POST',
        body: JSON.stringify({
          asset_id: assetId,
          scan_type: scanType,
          assessment_mode: assessmentMode,
        }),
      }
    );
  },

  async uploadScanArchive(projectId: string, assetId: string, scanType: string, file: File) {
    if (IS_DEMO_MODE) {
      return getDemoPreviewFixture<ScanJob>('/scans/upload', 'POST') as ScanJob;
    }
    const formData = new FormData();
    formData.append('asset_id', assetId);
    formData.append('scan_type', scanType);
    formData.append('archive', file);

    const token = this.getToken();
    const headers: Record<string, string> = {};
    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }
    const res = await fetch(`${API_BASE}/projects/${projectId}/scans/upload`, {
      method: 'POST',
      headers,
      body: formData,
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(typeof err.detail === 'string' ? err.detail : 'Archive upload scan failed');
    }
    return (await res.json()) as ScanJob;
  },

  async getFindings(projectId: string, filterStatus?: string) {
    const query = filterStatus ? `?status=${filterStatus}` : '';
    return this.request<Finding[]>(`/projects/${projectId}/findings${query}`);
  },

  async updateFindingStatus(findingId: string, newStatus: string, rationale: string) {
    return this.request<Finding>(`/findings/${findingId}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ new_status: newStatus, rationale }),
    });
  },

  async correlateProject(projectId: string) {
    return this.request<FindingRelationship[]>(`/projects/${projectId}/correlate`, {
      method: 'POST',
    });
  },

  async getFindingRelationships(findingId: string) {
    return this.request<FindingRelationship[]>(`/findings/${findingId}/relationships`);
  },

  async getCveIntel(cveId: string, fetchRemote: boolean = false) {
    return this.request<VulnerabilityIntel>(
      `/intel/cves/${encodeURIComponent(cveId)}?fetch_remote=${fetchRemote ? 'true' : 'false'}`
    );
  },

  async enrichThreatIntel(projectId: string, fetchRemote: boolean = false) {
    return this.request<Record<string, unknown>>(
      `/projects/${projectId}/intel/enrich?fetch_remote=${fetchRemote ? 'true' : 'false'}`,
      { method: 'POST' }
    );
  },

  async recalculateRisk(findingId: string) {
    return this.request<Record<string, unknown>>(`/risk/findings/${findingId}/recalculate`, {
      method: 'POST',
    });
  },

  async getAIExplanation(findingId: string) {
    return this.request<AIExplanation>(`/ai/findings/${findingId}/explain`, {
      method: 'POST',
    });
  },

  async getProjectRemediations(projectId: string) {
    return this.request<RemediationRecord[]>(`/projects/${projectId}/remediations`);
  },

  async createRemediation(
    findingId: string,
    payload: {
      finding_id: string;
      assigned_to_id: string;
      proposed_patch?: string;
      remediation_notes?: string;
    }
  ) {
    return this.request<RemediationRecord>(`/findings/${findingId}/remediations`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async reviewRemediation(
    remediationId: string,
    status: 'APPROVED' | 'REJECTED',
    reviewNotes?: string
  ) {
    return this.request<RemediationRecord>(`/remediations/${remediationId}/review`, {
      method: 'PATCH',
      body: JSON.stringify({ patch_review_status: status, review_notes: reviewNotes }),
    });
  },

  async applyAndVerifyRemediation(remediationId: string, workspacePath: string) {
    return this.request<VerificationResult>(
      `/remediations/${remediationId}/apply-and-verify?workspace_path=${encodeURIComponent(workspacePath)}`,
      { method: 'POST' }
    );
  },

  async verifyFindingFix(findingId: string, verificationScanId: string) {
    return this.request<VerificationResult>(
      `/findings/${findingId}/verify?verification_scan_id=${encodeURIComponent(verificationScanId)}`,
      { method: 'POST' }
    );
  },

  async getAuditLogs() {
    return this.request<AuditLog[]>('/audit');
  },

  async generateReport(projectId: string, reportType: 'PDF' | 'JSON') {
    return this.request<{ id: string; report_type: string; title: string }>(
      `/projects/${projectId}/reports`,
      {
        method: 'POST',
        body: JSON.stringify({ project_id: projectId, report_type: reportType }),
      }
    );
  },

  async downloadReportBlob(reportId: string): Promise<Blob> {
    if (IS_DEMO_MODE) {
      return new Blob(['%PDF-1.4\n% Demo preview placeholder'], { type: 'application/pdf' });
    }
    const token = this.getToken();
    const headers: Record<string, string> = {};
    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }
    const res = await fetch(`${API_BASE}/reports/${reportId}/download`, { headers });
    if (!res.ok) {
      throw new Error(`Failed to download report (${res.status})`);
    }
    return await res.blob();
  },

  async downloadReportJson(reportId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/reports/${reportId}/download`);
  },

  async getSBOM(projectId: string) {
    return this.request<CycloneDXSbom>(`/projects/${projectId}/sbom`);
  },

  async getProjectPolicies(projectId: string) {
    return this.request<PolicyDefinition[]>(`/projects/${projectId}/policies`);
  },

  async createProjectPolicy(
    projectId: string,
    payload: {
      name: string;
      max_critical_findings: number;
      max_high_findings: number;
      max_risk_score: number;
      allow_unresolved_secrets: boolean;
      max_cvss_threshold: number;
      enforce_production_tls: boolean;
    }
  ) {
    return this.request<PolicyDefinition>(`/projects/${projectId}/policies`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async evaluatePolicy(
    projectId: string,
    config?: {
      max_critical_findings: number;
      max_high_findings: number;
      max_risk_score: number;
      allow_unresolved_secrets: boolean;
      max_cvss_threshold: number;
      enforce_production_tls: boolean;
    }
  ) {
    return this.request<PolicyEvaluationResult>(`/projects/${projectId}/policy/evaluate`, {
      method: 'POST',
      body: config ? JSON.stringify(config) : undefined,
    });
  },

  async getSchedules(projectId: string) {
    return this.request<ScanSchedule[]>(`/projects/${projectId}/schedules`);
  },

  async createSchedule(
    projectId: string,
    payload: {
      asset_id: string;
      scan_type: string;
      assessment_mode: AssessmentMode;
      cron_expression: string;
    }
  ) {
    return this.request<ScanSchedule>(`/projects/${projectId}/schedules`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async capturePostureSnapshot(projectId: string) {
    return this.request<PostureSnapshot>(`/projects/${projectId}/posture/snapshot`, {
      method: 'POST',
    });
  },

  async getPostureHistory(projectId: string) {
    return this.request<PostureSnapshot[]>(`/projects/${projectId}/posture/history`);
  },

  async getNotifications() {
    return this.request<NotificationEvent[]>('/notifications');
  },

  async markNotificationRead(notificationId: string) {
    return this.request<NotificationEvent>(`/notifications/${notificationId}/read`, {
      method: 'PATCH',
    });
  },

  async getIntegrations() {
    return this.request<IntegrationConfig[]>('/integrations');
  },

  async createIntegration(payload: {
    provider: string;
    name: string;
    endpoint_url?: string;
    webhook_secret?: string;
  }) {
    return this.request<IntegrationConfig>('/integrations', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async listWebsiteAssessments(projectId: string) {
    return this.request<WebsiteAssessmentSummary[]>(`/websites/assessments?project_id=${encodeURIComponent(projectId)}`);
  },

  async registerWebsiteTarget(payload: {
    project_id: string;
    url: string;
    display_name?: string;
    business_description?: string;
  }) {
    return this.request<WebsiteTarget>('/websites/targets', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async createOwnershipChallenge(targetId: string, method: OwnershipVerificationMethod) {
    return this.request<OwnershipVerification>(`/websites/targets/${targetId}/ownership/challenge`, {
      method: 'POST',
      body: JSON.stringify({ verification_method: method }),
    });
  },

  async verifyOwnershipChallenge(targetId: string, verificationId: string) {
    return this.request<OwnershipVerification>(
      `/websites/targets/${targetId}/ownership/verify?verification_id=${encodeURIComponent(verificationId)}`,
      { method: 'POST' }
    );
  },

  async submitWebsiteAssessment(payload: {
    project_id: string;
    url: string;
    display_name?: string;
    business_description?: string;
    assessment_type: WebsiteAssessmentType;
    scan_profile: WebsiteScanProfile;
    ownership_declaration_confirmed?: boolean;
    verification_id?: string;
    allowed_domains?: string[];
    in_scope_paths?: string[];
    excluded_paths?: string[];
    rate_limit_rps?: number;
    max_pages?: number;
    timeout_seconds?: number;
    testing_window_note?: string;
    test_credentials?: {
      bearer_token?: string;
      cookies?: Record<string, string>;
      custom_headers?: Record<string, string>;
    };
  }) {
    return this.request<WebsiteAssessmentDetail>('/websites/assessments?execute_sync=true', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async getWebsiteAssessment(assessmentId: string) {
    return this.request<WebsiteAssessmentDetail>(`/websites/assessments/${assessmentId}`);
  },

  async killWebsiteAssessment(assessmentId: string) {
    return this.request<WebsiteAssessmentSummary>(`/websites/assessments/${assessmentId}/kill`, {
      method: 'POST',
    });
  },

  async reassessWebsite(assessmentId: string) {
    return this.request<WebsiteAssessmentDetail>(`/websites/assessments/${assessmentId}/reassess`, {
      method: 'POST',
    });
  },

  async exportWebsiteReportJson(assessmentId: string) {
    return this.request<Record<string, unknown>>(`/websites/assessments/${assessmentId}/report?format=json`);
  },

  async exportWebsiteReportPdfBlob(assessmentId: string): Promise<Blob> {
    if (IS_DEMO_MODE) {
      return new Blob(['%PDF-1.4\n% Website assessment demo placeholder'], { type: 'application/pdf' });
    }
    const token = this.getToken();
    const headers: Record<string, string> = {};
    if (token) headers['Authorization'] = `Bearer ${token}`;
    const res = await fetch(`${API_BASE}/websites/assessments/${assessmentId}/report?format=pdf`, { headers });
    if (!res.ok) throw new Error(`Failed to export PDF report (${res.status})`);
    return await res.blob();
  },

  async previewInspect(payload: { input_value?: string; filename?: string }) {
    return this.request<InspectPreview>('/inspect/preview', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async executeInspect(projectId: string, inputValue?: string, file?: File | null) {
    if (IS_DEMO_MODE) {
      throw new Error('Demo preview mode cannot execute live universal inspections.');
    }
    const formData = new FormData();
    formData.append('project_id', projectId);
    if (inputValue) formData.append('input_value', inputValue);
    if (file) formData.append('file', file);

    const token = this.getToken();
    const headers: Record<string, string> = {};
    if (token) headers['Authorization'] = `Bearer ${token}`;

    const res = await fetch(`${API_BASE}/inspect`, {
      method: 'POST',
      headers,
      body: formData,
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(typeof err.detail === 'string' ? err.detail : 'Universal inspection failed');
    }
    return (await res.json()) as UniversalInspectionDetail;
  },

  async listInspections(projectId: string) {
    return this.request<UniversalInspectionSummary[]>(`/inspect?project_id=${encodeURIComponent(projectId)}`);
  },

  async getInspection(inspectionId: string) {
    return this.request<UniversalInspectionDetail>(`/inspect/${inspectionId}`);
  },

  async reverifyInspection(inspectionId: string) {
    return this.request<UniversalInspectionDetail>(`/inspect/${inspectionId}/reverify`, {
      method: 'POST',
    });
  },

  async exportInspectReportJson(inspectionId: string) {
    return this.request<Record<string, unknown>>(`/inspect/${inspectionId}/report?format=json`);
  },

  async exportInspectReportPdfBlob(inspectionId: string): Promise<Blob> {
    const token = this.getToken();
    const headers: Record<string, string> = {};
    if (token) headers['Authorization'] = `Bearer ${token}`;
    const res = await fetch(`${API_BASE}/inspect/${inspectionId}/report?format=pdf`, { headers });
    if (!res.ok) throw new Error(`Failed to export inspection PDF (${res.status})`);
    return await res.blob();
  },

  async runAiDeepReview(
    inspectionId: string,
    payload: { provider?: string; api_key?: string; model_name?: string }
  ) {
    return this.request<{
      mode: string;
      provider_used: string;
      tool_trace: string[];
      executive_verdict: string;
      false_positive_checks: Array<{ finding_title: string; assessment: string; confidence: string }>;
      priority_attack_path: string;
      production_architecture_steps: string[];
      error_note?: string;
    }>(`/inspect/${inspectionId}/ai-deep-review`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },
};

function getDemoPreviewFixture<T>(endpoint: string, method: string): T | undefined {
  if (!IS_DEMO_MODE) return undefined;

  if (endpoint.startsWith('/auth/me')) {
    return {
      id: '00000000-0000-0000-0000-000000000002',
      email: 'demo-preview@sentinelai.io',
      full_name: 'Demo Preview Admin',
      role: 'SECURITY_ADMIN',
      tenant_id: '00000000-0000-0000-0000-000000000001',
    } as unknown as T;
  }
  if (endpoint.startsWith('/auth/login')) {
    return {
      access_token: 'demo-preview-token',
      user_id: '00000000-0000-0000-0000-000000000002',
      email: 'demo-preview@sentinelai.io',
      role: 'SECURITY_ADMIN',
      tenant_id: '00000000-0000-0000-0000-000000000001',
    } as unknown as T;
  }
  if (endpoint === '/orgs/current') {
    return {
      id: '00000000-0000-0000-0000-000000000001',
      name: 'Nexus Security Org (Demo)',
      slug: 'nexus-demo',
      is_active: true,
      created_at: '2026-10-24T00:00:00Z',
    } as unknown as T;
  }
  if (endpoint === '/orgs/users') {
    return [
      {
        id: '00000000-0000-0000-0000-000000000002',
        email: 'demo-preview@sentinelai.io',
        full_name: 'Demo Preview Admin',
        role: 'SECURITY_ADMIN',
        tenant_id: '00000000-0000-0000-0000-000000000001',
        is_active: true,
      },
      {
        id: '00000000-0000-0000-0000-000000000003',
        email: 'engineer@nexus.io',
        full_name: 'Maya Lin',
        role: 'ENGINEER',
        tenant_id: '00000000-0000-0000-0000-000000000001',
        is_active: true,
      },
    ] as unknown as T;
  }
  if (endpoint === '/projects' && method === 'GET') {
    return [
      {
        id: 'f1bd54a7-538b-46c0-8955-32a8ca1f06ca',
        tenant_id: '00000000-0000-0000-0000-000000000001',
        name: 'Nexus Enterprise Services (Seeded Demo)',
        description: 'Seeded preview workspace for UI demonstration only',
        created_at: '2026-10-24T00:00:00Z',
      },
    ] as unknown as T;
  }
  if (endpoint.includes('/assets') && !endpoint.includes('/components') && !endpoint.includes('/discover')) {
    return [
      {
        id: 'asset-01',
        project_id: 'f1bd54a7-538b-46c0-8955-32a8ca1f06ca',
        name: 'nexus-core-backend',
        asset_type: 'REPOSITORY',
        target_locator: 'https://github.com/sentinel-demo/nexus-core',
        environment: 'PRODUCTION',
        business_criticality: 'CRITICAL',
        exposure: 'INTERNET_FACING',
      },
    ] as unknown as T;
  }
  if (endpoint.includes('/components') || endpoint.includes('/discover')) {
    return [
      {
        id: 'comp-01',
        asset_id: 'asset-01',
        component_type: 'FRAMEWORK',
        name: 'fastapi',
        version: '0.115.0',
        ecosystem: 'pypi',
        purl: 'pkg:pypi/fastapi@0.115.0',
        source_file: 'requirements.txt',
        discovery_mode: 'REPOSITORY',
      },
      {
        id: 'comp-02',
        asset_id: 'asset-01',
        component_type: 'AI_SDK',
        name: 'openai',
        version: '1.50.0',
        ecosystem: 'pypi',
        purl: 'pkg:pypi/openai@1.50.0',
        source_file: 'requirements.txt',
        discovery_mode: 'REPOSITORY',
      },
    ] as unknown as T;
  }
  if (endpoint.includes('/correlate') || endpoint.includes('/relationships')) {
    return [
      {
        id: 'rel-01',
        source_finding_id: 'find-01',
        target_finding_id: 'find-02',
        relationship_type: 'EXPOSED_ATTACK_PATH',
        confidence: 0.92,
        rationale: 'Shared internet-facing asset exposes SQL injection & LLM prompt injection risk',
      },
    ] as unknown as T;
  }
  if (endpoint.includes('/remediations') && method === 'GET') {
    return [
      {
        id: 'rem-01',
        finding_id: 'find-01',
        assigned_to_id: '00000000-0000-0000-0000-000000000003',
        proposed_patch: '--- a/nexus/auth/service.py\n+++ b/nexus/auth/service.py\n-cursor.execute(f"...")\n+cursor.execute("SELECT ...", (user_input,))',
        patch_review_status: 'APPROVED',
        remediation_notes: 'Parameterized SQL query pending sandbox check',
        target_completion_date: null,
        created_at: '2026-10-24T00:00:00Z',
        updated_at: '2026-10-24T00:00:00Z',
      },
    ] as unknown as T;
  }
  if (endpoint.includes('/policies') && method === 'GET') {
    return [
      {
        id: 'pol-01',
        project_id: 'f1bd54a7-538b-46c0-8955-32a8ca1f06ca',
        name: 'Enterprise Zero-Critical Gate',
        max_critical_findings: 0,
        max_high_findings: 2,
        max_risk_score: 60,
        allow_unresolved_secrets: false,
        max_cvss_threshold: 8.5,
        enforce_production_tls: true,
        is_active: true,
        created_at: '2026-10-24T00:00:00Z',
      },
    ] as unknown as T;
  }
  if (endpoint.includes('/schedules') && method === 'GET') {
    return [
      {
        id: 'sched-01',
        project_id: 'f1bd54a7-538b-46c0-8955-32a8ca1f06ca',
        asset_id: 'asset-01',
        scan_type: 'FULL',
        assessment_mode: 'CONTINUOUS',
        cron_expression: '0 2 * * *',
        is_active: true,
        last_run_at: null,
        created_at: '2026-10-24T00:00:00Z',
      },
    ] as unknown as T;
  }
  if (endpoint.includes('/posture/history')) {
    return [
      {
        id: 'snap-01',
        project_id: 'f1bd54a7-538b-46c0-8955-32a8ca1f06ca',
        total_findings: 2,
        critical_count: 1,
        high_count: 1,
        medium_count: 0,
        low_count: 0,
        avg_risk_score: 88.5,
        policy_status: 'FAILED',
        captured_at: '2026-10-24T00:00:00Z',
      },
    ] as unknown as T;
  }
  if (endpoint === '/notifications') {
    return [
      {
        id: 'notif-01',
        project_id: 'f1bd54a7-538b-46c0-8955-32a8ca1f06ca',
        severity: 'CRITICAL',
        channel: 'IN_APP',
        title: 'Policy Gate Failed (Demo)',
        message: '1 unresolved critical finding blocks release.',
        is_read: false,
        created_at: '2026-10-24T00:00:00Z',
      },
    ] as unknown as T;
  }
  if (endpoint === '/integrations' && method === 'GET') {
    return [
      {
        id: 'int-01',
        provider: 'GITHUB',
        name: 'GitHub Enterprise Push Hook',
        endpoint_url: 'https://github.com/sentinel-demo/nexus-core',
        has_webhook_secret: true,
        is_active: true,
        created_at: '2026-10-24T00:00:00Z',
      },
    ] as unknown as T;
  }
  if (endpoint.includes('/scans') && method === 'GET') {
    return [
      {
        id: 'scan-demo-01',
        project_id: 'f1bd54a7-538b-46c0-8955-32a8ca1f06ca',
        asset_id: 'asset-01',
        scan_type: 'FULL',
        assessment_mode: 'WHITE_BOX',
        status: 'COMPLETED',
        started_at: '2026-10-24T00:00:00Z',
        completed_at: '2026-10-24T00:05:00Z',
        executions: [],
      },
    ] as unknown as T;
  }
  if (endpoint.includes('/findings') && !endpoint.includes('/explain') && !endpoint.includes('/verify') && !endpoint.includes('/status') && !endpoint.includes('/remediations')) {
    return [
      {
        id: 'find-01',
        project_id: 'f1bd54a7-538b-46c0-8955-32a8ca1f06ca',
        asset_id: 'asset-01',
        scan_job_id: 'scan-demo-01',
        fingerprint: 'fp-demo-01',
        title: '[DEMO] SQL Injection via Unsanitized Formatting',
        description: 'Seeded preview finding for demonstration mode.',
        category: 'SAST',
        scanner_name: 'SEMGREP',
        scanner_rule_id: 'python.sqlalchemy.injection.raw-format',
        cwe_id: 'CWE-89',
        original_severity: 'CRITICAL',
        internal_risk_level: 'CRITICAL',
        internal_risk_score: 100.0,
        risk_rationale: 'Seeded preview rationale',
        status: 'OPEN',
        first_seen_at: '2026-10-24T00:00:00Z',
        last_seen_at: '2026-10-24T00:00:00Z',
        evidence: [
          {
            id: 'ev-01',
            evidence_type: 'CODE_SNIPPET',
            file_path: 'nexus/auth/service.py',
            start_line: 40,
            end_line: 45,
            sanitized_snippet: 'cursor.execute(f\'SELECT * FROM accounts WHERE email = "{user_input}"\')',
          },
        ],
      },
      {
        id: 'find-02',
        project_id: 'f1bd54a7-538b-46c0-8955-32a8ca1f06ca',
        asset_id: 'asset-01',
        scan_job_id: 'scan-demo-01',
        fingerprint: 'fp-demo-02',
        title: '[DEMO] OWASP LLM01 Direct Prompt Injection',
        description: 'Unsanitized request input interpolated directly into system prompt.',
        category: 'SAST',
        scanner_name: 'AI_SECURITY',
        scanner_rule_id: 'ai.llm01.prompt-injection',
        cwe_id: 'CWE-77',
        original_severity: 'HIGH',
        internal_risk_level: 'HIGH',
        internal_risk_score: 82.0,
        risk_rationale: 'AI agent has tool invocation access.',
        status: 'OPEN',
        first_seen_at: '2026-10-24T00:00:00Z',
        last_seen_at: '2026-10-24T00:00:00Z',
        evidence: [
          {
            id: 'ev-02',
            evidence_type: 'CODE_SNIPPET',
            file_path: 'nexus/ai/agent.py',
            start_line: 18,
            end_line: 22,
            sanitized_snippet: 'client.chat.completions.create(messages=[{"role": "system", "content": user_prompt}])',
          },
        ],
      },
    ] as unknown as T;
  }
  if (endpoint.includes('/policy/evaluate')) {
    return {
      project_id: 'f1bd54a7-538b-46c0-8955-32a8ca1f06ca',
      overall_status: 'FAILED',
      summary: 'Seeded Demo Gate FAILED: 1 critical finding exceeds threshold 0.',
      evaluated_at: new Date().toISOString(),
      engine_version: '1.0.0',
      total_active_findings: 2,
      blocking_findings_count: 1,
      rule_results: [
        {
          rule_id: 'RULE-01-MAX-CRITICAL',
          title: 'Maximum Permitted Critical Vulnerabilities',
          status: 'FAIL',
          severity: 'CRITICAL',
          threshold: 0,
          observed_value: 1,
          message: 'Observed 1 critical findings (threshold: <= 0)',
        },
      ],
      blocking_finding_ids: ['find-01'],
    } as unknown as T;
  }
  if (endpoint.includes('/audit')) {
    return [
      {
        id: 'log-01',
        action: 'DEMO_PREVIEW_VIEWED',
        resource_type: 'PROJECT',
        resource_id: 'f1bd54a7',
        client_ip: '127.0.0.1',
        created_at: new Date().toISOString(),
        details_json: {},
      },
    ] as unknown as T;
  }
  if (endpoint.includes('/sbom')) {
    return {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      components: [{ name: 'nexus-core-backend', version: '1.0.0', type: 'application', purl: 'pkg:pypi/fastapi@0.115.0' }],
    } as unknown as T;
  }
  if (endpoint.includes('/explain')) {
    return {
      finding_id: 'find-01',
      summary: 'Demo preview explanation.',
      technical_root_cause: 'Unsanitized SQL string interpolation.',
      exploitability_assessment: 'High if reachable from untrusted input.',
      remediation_guidance: 'Use parameterized queries.',
      illustrative_patch_diff: null,
      suggested_unit_tests: [],
      authoritative_references: ['https://cwe.mitre.org/data/definitions/89.html'],
      limitations_and_disclaimer: 'Demo preview advisory.',
      is_unverified_proposal: true,
    } as unknown as T;
  }
  if (endpoint.includes('/verify')) {
    return {
      finding_id: 'find-01',
      verification_record_id: 'ver-demo-01',
      outcome: 'INCONCLUSIVE',
      comparison_notes: 'Demo preview cannot execute real sandbox verification.',
      new_finding_status: 'OPEN',
      verified_at: new Date().toISOString(),
    } as unknown as T;
  }
  if (endpoint.includes('/scans')) {
    return {
      id: 'scan-demo-02',
      project_id: 'f1bd54a7-538b-46c0-8955-32a8ca1f06ca',
      asset_id: 'asset-01',
      scan_type: 'FULL',
      assessment_mode: 'WHITE_BOX',
      status: 'COMPLETED',
      started_at: new Date().toISOString(),
      completed_at: new Date().toISOString(),
      executions: [],
    } as unknown as T;
  }
  return undefined;
}
