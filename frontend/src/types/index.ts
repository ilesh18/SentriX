export type ProjectSourceType = 'github' | 'zip_upload' | 'local';
export type ProjectStatus = 'active' | 'pending_scan' | 'archived';
export type ScanStatus = 'queued' | 'running' | 'completed' | 'failed';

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
  summary: VulnerabilitySummary;
  started_at: string;
  completed_at?: string | null;
  is_sample_data: boolean;
}

export interface ActivityItem {
  id: string;
  timestamp: string;
  event: string;
  target: string;
  severity: 'info' | 'warning' | 'critical';
}
