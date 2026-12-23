export type ProjectSourceType = 'github' | 'zip_upload' | 'local';
export type ProjectStatus = 'active' | 'pending_scan' | 'archived';
export type ScanStatus = 'queued' | 'running' | 'completed' | 'failed';

export interface HealthStatus {
  status: string;
  service: string;
  environment: string;
  timestamp: string;
}

export interface Project {
  id: string;
  name: string;
  source_type: ProjectSourceType;
  repository_url?: string | null;
  status: ProjectStatus;
  last_scan_at?: string | null;
  created_at: string;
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
