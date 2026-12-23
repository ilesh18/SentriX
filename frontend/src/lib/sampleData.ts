import { ActivityItem, Project, SecurityScan } from '../types';

export const SAMPLE_PROJECTS: Project[] = [
  {
    id: 'proj-sample-001',
    name: 'lovable-saas-starter',
    source_type: 'github',
    repository_url: 'https://github.com/example/lovable-saas-starter',
    status: 'active',
    last_scan_at: '2026-12-22T14:30:00Z',
    created_at: '2026-12-20T09:00:00Z',
  },
  {
    id: 'proj-sample-002',
    name: 'cursor-fintech-api',
    source_type: 'zip_upload',
    repository_url: null,
    status: 'pending_scan',
    last_scan_at: null,
    created_at: '2026-12-21T16:45:00Z',
  },
  {
    id: 'proj-sample-003',
    name: 'bolt-ecommerce-store',
    source_type: 'github',
    repository_url: 'https://github.com/example/bolt-ecommerce-store',
    status: 'active',
    last_scan_at: '2026-12-19T11:15:00Z',
    created_at: '2026-12-18T08:20:00Z',
  },
];

export const SAMPLE_SCANS: SecurityScan[] = [
  {
    id: 'scan-sample-001',
    project_id: 'proj-sample-001',
    project_name: 'lovable-saas-starter',
    status: 'completed',
    summary: { critical: 2, high: 4, medium: 7, low: 11 },
    started_at: '2026-12-22T14:25:00Z',
    completed_at: '2026-12-22T14:30:00Z',
    is_sample_data: true,
  },
  {
    id: 'scan-sample-002',
    project_id: 'proj-sample-003',
    project_name: 'bolt-ecommerce-store',
    status: 'completed',
    summary: { critical: 0, high: 2, medium: 5, low: 9 },
    started_at: '2026-12-19T11:10:00Z',
    completed_at: '2026-12-19T11:15:00Z',
    is_sample_data: true,
  },
];

export const SAMPLE_ACTIVITY: ActivityItem[] = [
  {
    id: 'act-1',
    timestamp: '2026-12-22 14:30 UTC',
    event: 'Sample scan completed with 2 critical findings',
    target: 'lovable-saas-starter',
    severity: 'critical',
  },
  {
    id: 'act-2',
    timestamp: '2026-12-21 16:45 UTC',
    event: 'Project archive staged for inspection',
    target: 'cursor-fintech-api',
    severity: 'info',
  },
  {
    id: 'act-3',
    timestamp: '2026-12-19 11:15 UTC',
    event: 'Sample scan completed with 2 high-risk findings',
    target: 'bolt-ecommerce-store',
    severity: 'warning',
  },
];
