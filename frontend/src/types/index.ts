// ---------- Auth ----------
export interface User {
  id: string;
  email: string;
  role: string;
  is_active: boolean;
  created_at: string;
}
export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
}
export interface LoginInput { email: string; password: string }
export interface RegisterInput { email: string; password: string } // password min 12 chars

// ---------- Projects ----------
export type ProjectStatus = "active" | "inactive" | "archived";
export interface Project {
  id: string;
  name: string;
  description: string | null;
  status: string;
  created_at: string;
  updated_at: string;
}
export interface ProjectCreate { name: string; description?: string | null }
export interface ProjectUpdate { name?: string; description?: string | null; status?: ProjectStatus }

// ---------- Targets ----------
export type TargetType = "domain" | "ip" | "url";
export type AuthorizationStatus = "pending" | "approved" | "rejected" | "revoked" | "expired";
export interface Target {
  id: string;
  project_id: string;
  value: string;
  target_type: string;
  authorization_status: AuthorizationStatus;
  notes: string | null;
  has_auth_headers?: boolean;
  created_at: string;
}
export interface TargetCreate {
  value: string;
  target_type: TargetType;
  notes?: string | null;
  auth_headers?: Record<string, string> | null;
}
export interface TargetUpdate {
  value?: string;
  notes?: string | null;
  auth_headers?: Record<string, string> | null;
}

// ---------- Authorization requests ----------
export interface AuthorizationRequest {
  id: string;
  target_id: string;
  target_value?: string | null;
  target_type?: string | null;
  status: AuthorizationStatus;
  evidence_reference: string;
  requested_scope: string;
  requested_by: string;
  reviewed_by: string | null;
  review_reason: string | null;
  reviewed_at: string | null;
  created_at: string;
  expires_at?: string | null;
  revoked_by?: string | null;
  revoked_at?: string | null;
}
export interface AuthorizationRequestCreate {
  target_id: string;
  evidence_reference: string;
  requested_scope: string;
  requested_by: string;
}
export interface AuthorizationReview {
  status: "approved" | "rejected";
  review_reason: string;
  validity_days?: number;
}

// ---------- Scans ----------
export type ScanStatus = "queued" | "running" | "completed" | "failed" | "cancelled";

export interface Scan {
  id: string;
  target_id: string;
  requested_by: string;
  status: ScanStatus | string;
  scan_type: string;
  error_message: string | null;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
}

export interface ScanCreate {
  target_id: string;
  authorization_request_id: string;
  scan_type?: "web" | "full";
  auth_headers?: Record<string, string>;
  secondary_auth_headers?: Record<string, string>;
}

export interface AgentExecution {
  id: string;
  scan_id: string;
  agent_id: string;
  agent_name: string;
  attempt_number: number;
  status: string;
  started_at: string | null;
  completed_at: string | null;
  duration_ms: number | null;
  findings_count: number;
  assets_discovered: number;
  error_message?: string | null;
}

export interface ScanCompareFindingItem {
  change: "new" | "fixed" | "still_open";
  title: string;
  severity: string;
  scanner_name: string;
  in_baseline: boolean;
  in_current: boolean;
}

export interface ScanCompareResponse {
  baseline_scan_id: string;
  current_scan_id: string;
  new_count: number;
  fixed_count: number;
  still_open_count: number;
  severity_before: Record<string, number>;
  severity_now: Record<string, number>;
  items: ScanCompareFindingItem[];
}

export interface CoverageHostCell {
  agent_id: string;
  agent_name: string;
  host: string;
  status: "tested" | "findings" | "failed" | "skipped";
  findings_count: number;
  error_message?: string | null;
}

export interface ScanCoverageResponse {
  scan_id: string;
  target: string;
  hosts: string[];
  agents: string[];
  completed_pct: number;
  failed_count: number;
  skipped_count: number;
  cells: CoverageHostCell[];
  not_covered: string[];
}

// ---------- Findings & Reports ----------
export type FindingTriageStatus =
  | "new"
  | "triaged"
  | "retest"
  | "accepted"
  | "false_positive";

export interface Finding {
  id: string;
  scan_id: string;
  scanner_name: string;
  title: string;
  severity: string;
  status?: FindingTriageStatus | string;
  in_report?: boolean;
  description: string;
  evidence: Record<string, unknown>;
  remediation: string;
  cvss_score?: number | null;
  cvss_vector?: string | null;
  created_at: string;
}

export interface FindingUpdate {
  status?: FindingTriageStatus;
  in_report?: boolean;
}

export interface FindingAnalysis {
  finding_id: string;
  title: string;
  severity: string;
  cvss_score: number | null;
  priority: string;
  risk_summary: string;
  remediation_steps: string[];
  verification_guidance: string;
}

export interface FindingRetestResult {
  finding: Finding;
  retest_scan_id: string | null;
  message: string;
}

export interface Report {
  id: string;
  scan_id: string;
  name: string;
  project: string;
  target: string;
  scan_status: string;
  findings_count: number;
  severity_counts: Record<string, number>;
  generated: string;
}

export interface ReportDownloadOptions {
  audience?: string;
  include_summary?: boolean;
  include_scope?: boolean;
  include_evidence?: boolean;
  only_in_report?: boolean;
}

// ---------- Settings ----------
export interface UserSettings {
  appearance: "dark" | "light";
  requests_per_second: number;
  http_timeout_seconds: number;
  retries: number;
}

// ---------- API errors ----------
export interface ApiValidationError { loc: (string | number)[]; msg: string; type: string }

// ---------- Mock-only fallbacks ----------
export type Severity = "Critical" | "High" | "Medium" | "Low" | "Informational";
export type FindingStatus = "Open" | "In Review" | "Resolved";

export interface MockFinding { id: string; title: string; severity: Severity; target: string; status: FindingStatus }
export interface MockReport { id: string; name: string; project: string; generated: string }

export interface MockScan {
  id: string;
  target: string;
  status: string;
  findings: number;
  started: string;
  ended?: string;
}
