export type ProjectSourceType = 'github' | 'zip_upload' | 'local';
export type ProjectStatus = 'active' | 'pending_scan' | 'archived';
export type ScanStatus =
  | 'queued'
  | 'running'
  | 'partially_completed'
  | 'completed'
  | 'failed'
  | 'cancelled';

export type SeverityLevel =
  | 'Critical'
  | 'High'
  | 'Medium'
  | 'Low'
  | 'Informational';

export interface ScannerInfo {
  name: string;
  category: string;
  available: boolean;
  version?: string | null;
  execution_mode: string;
}

export interface RiskSummary {
  total_findings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  informational: number;
  by_scanner: Record<string, number>;
  by_category: Record<string, number>;
  dependency_vulnerabilities: number;
  secret_exposures: number;
  configuration_weaknesses: number;
  methodology_note: string;
}

export interface Finding {
  finding_id: string;
  scan_id: string;
  project_id: string;
  title: string;
  description: string;
  severity: SeverityLevel;
  scanner: string;
  category: string;
  rule_id?: string | null;
  cwe_ids: string[];
  cve_ids: string[];
  file_path?: string | null;
  start_line?: number | null;
  end_line?: number | null;
  dependency_name?: string | null;
  installed_version?: string | null;
  fixed_version?: string | null;
  evidence?: string | null;
  remediation?: string | null;
  references: string[];
  confidence?: string | null;
  validation_status: string;
  first_detected_at: string;
}

export interface ExternalIntelligence {
  intelligence_id: string;
  finding_id: string;
  source: string;
  vulnerability_id: string;
  aliases: string[];
  description: string;
  severity?: string | null;
  cvss_score?: number | null;
  cvss_version?: string | null;
  cwe_ids: string[];
  affected_versions: string[];
  fixed_versions: string[];
  published_at?: string | null;
  modified_at?: string | null;
  references: string[];
  confidence: string;
  source_url?: string | null;
  enriched_at: string;
}

export interface EnrichScanResult {
  scan_id: string;
  enriched_findings: number;
  records_created: number;
  provider_errors: Record<string, string>;
  status: string;
}

export interface PaginatedFindings {
  scan_id: string;
  total: number;
  limit: number;
  offset: number;
  items: Finding[];
}

export interface HealthStatus {
  status: string;
  service: string;
  environment: string;
  timestamp: string;
}

export interface ApiRouteInfo {
  method: string;
  path: string;
  file: string;
}

export interface ProjectComponents {
  frontend_dirs: string[];
  backend_dirs: string[];
  api_route_files: string[];
  database_files: string[];
  auth_files: string[];
  env_files: string[];
  deployment_files: string[];
}

export interface IntelligenceProfile {
  languages: Record<string, number>;
  frameworks: string[];
  manifests: string[];
  components: ProjectComponents;
  api_routes: ApiRouteInfo[];
  config_files: string[];
}

export interface TreeNode {
  name: string;
  path: string;
  type: 'directory' | 'file';
  size_bytes?: number;
  redacted?: boolean;
  children?: TreeNode[];
}

export interface Project {
  id: string;
  name: string;
  source_type: ProjectSourceType | string;
  repository_url?: string | null;
  archive_hash?: string | null;
  analysis_status?: string;
  status?: ProjectStatus;
  file_count?: number;
  directory_count?: number;
  languages?: Record<string, number>;
  frameworks?: string[];
  last_scan_at?: string | null;
  created_at: string;
}

export interface ProjectDetail extends Project {
  intelligence_profile: IntelligenceProfile;
}

export interface ProjectStructure {
  project_id: string;
  structure_tree: TreeNode;
}

export interface VulnerabilitySummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface SecurityScan {
  id: string;
  project_id: string;
  project_name: string;
  status: ScanStatus;
  scanners_requested?: string[];
  scanner_statuses?: Record<string, string>;
  risk_summary?: RiskSummary;
  summary?: VulnerabilitySummary;
  started_at: string;
  completed_at?: string | null;
  is_sample_data?: boolean;
}

export interface SecurityScanDetail extends SecurityScan {
  scanner_versions: Record<string, string | null>;
  execution_errors: Record<string, string>;
}

export interface ActivityItem {
  id: string;
  timestamp: string;
  event: string;
  target: string;
  severity: 'info' | 'warning' | 'critical';
}
