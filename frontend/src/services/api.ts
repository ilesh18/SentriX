import {
  EnrichScanResult,
  ExternalIntelligence,
  HealthStatus,
  PaginatedFindings,
  Project,
  ProjectDetail,
  ProjectStructure,
  ScannerInfo,
  SecurityScan,
  SecurityScanDetail,
} from '../types';

const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL ?? 'http://127.0.0.1:8001/api/v1';

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    headers: {
      'Content-Type': 'application/json',
      ...(options?.headers ?? {}),
    },
    ...options,
  });

  if (!response.ok) {
    let message = `API request failed with status ${response.status}`;
    try {
      const body = (await response.json()) as { detail?: string };
      if (body.detail) message = body.detail;
    } catch {
      // ignore non-JSON error body
    }
    throw new Error(message);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  return response.json() as Promise<T>;
}

export const apiService = {
  getHealth: (): Promise<HealthStatus> => request<HealthStatus>('/health'),
  getProjects: (): Promise<Project[]> => request<Project[]>('/projects'),
  getProject: (projectId: string): Promise<ProjectDetail> =>
    request<ProjectDetail>(`/projects/${projectId}`),
  getProjectStructure: (projectId: string): Promise<ProjectStructure> =>
    request<ProjectStructure>(`/projects/${projectId}/structure`),
  deleteProject: (projectId: string): Promise<void> =>
    request<void>(`/projects/${projectId}`, { method: 'DELETE' }),
  uploadProjectZip: (
    file: File,
    projectName: string | undefined,
    onProgress: (percent: number) => void
  ): Promise<ProjectDetail> =>
    new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('POST', `${API_BASE_URL}/projects/upload`);

      xhr.upload.onprogress = (event) => {
        if (event.lengthComputable) {
          onProgress(Math.round((event.loaded / event.total) * 100));
        }
      };

      xhr.onload = () => {
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(JSON.parse(xhr.responseText) as ProjectDetail);
        } else {
          try {
            const err = JSON.parse(xhr.responseText) as { detail?: string };
            reject(new Error(err.detail ?? `Upload failed (${xhr.status})`));
          } catch {
            reject(new Error(`Upload failed (${xhr.status})`));
          }
        }
      };

      xhr.onerror = () => reject(new Error('Network error during upload.'));

      const formData = new FormData();
      formData.append('file', file);
      if (projectName?.trim()) {
        formData.append('project_name', projectName.trim());
      }
      xhr.send(formData);
    }),
  getScans: (): Promise<SecurityScan[]> => request<SecurityScan[]>('/scans'),
  getScanners: (): Promise<ScannerInfo[]> => request<ScannerInfo[]>('/scanners'),
  startScan: (projectId: string, scanners: string[]): Promise<SecurityScan> =>
    request<SecurityScan>('/scans', {
      method: 'POST',
      body: JSON.stringify({ project_id: projectId, scanners }),
    }),
  getScanDetail: (scanId: string): Promise<SecurityScanDetail> =>
    request<SecurityScanDetail>(`/scans/${scanId}`),
  getScanFindings: (
    scanId: string,
    params?: { severity?: string; scanner?: string; search?: string }
  ): Promise<PaginatedFindings> => {
    const qs = new URLSearchParams();
    if (params?.severity) qs.set('severity', params.severity);
    if (params?.scanner) qs.set('scanner', params.scanner);
    if (params?.search) qs.set('search', params.search);
    const query = qs.toString();
    return request<PaginatedFindings>(
      `/scans/${scanId}/findings${query ? `?${query}` : ''}`
    );
  },
  getScanReportUrl: (scanId: string): string =>
    `${API_BASE_URL}/scans/${scanId}/report`,
  enrichScan: (scanId: string): Promise<EnrichScanResult> =>
    request<EnrichScanResult>(`/intelligence/enrich/${scanId}`, {
      method: 'POST',
    }),
  getFindingIntelligence: (
    findingId: string
  ): Promise<ExternalIntelligence[]> =>
    request<ExternalIntelligence[]>(`/intelligence/findings/${findingId}`),
  getIntegrationsHealth: (): Promise<Record<string, { connected: boolean; detail?: string }>> =>
    request(`/integrations/health`),
  getCommandCentreStatus: (): Promise<{
    system_metrics: {
      available: boolean;
      cpu_percent?: number;
      memory_percent?: number;
      memory_used_mb?: number;
      memory_total_mb?: number;
    };
    telemetry: Array<{
      timestamp: string;
      method: string;
      path: string;
      status_code: number;
      suspicious: boolean;
    }>;
    latest_simulation: {
      simulation_id: string;
      agent_statuses: Record<string, string>;
      timeline: Array<{ ts: string; agent: string; event: string }>;
      defender_outcome?: {
        status?: string;
        actions?: Array<{
          action_id: string;
          target_endpoint: string;
          action_type: string;
          reason: string;
          verification_status: string;
          error?: string;
        }>;
      };
      recon_report?: {
        target_available?: boolean;
        endpoints?: Array<{ path: string; method: string; status_code: number }>;
        technologies?: Array<{ name: string; category: string; confidence: string }>;
        errors?: string[];
      };
      attack_results?: Array<{
        finding_id: string;
        title: string;
        severity: string;
        endpoint: string;
        validation_status: string;
        evidence: string;
      }>;
      sentinel_alerts?: Array<{
        alert_id: string;
        title: string;
        severity: string;
        confidence: number;
        detection_rule: string;
        endpoint: string;
        timestamp: string;
      }>;
      investigation_report?: {
        total_incidents?: number;
        highest_severity?: string;
        incidents?: Array<{
          incident_id: string;
          title: string;
          category: string;
          severity: string;
          confidence: number;
          affected_endpoints: string[];
          correlated_alert_count: number;
          root_cause: string;
          status: string;
        }>;
      };
      forensics_report?: {
        evidence_count?: number;
        integrity_verified?: boolean;
        missing_evidence?: string[];
        report_status?: string;
      };
    } | null;
  }> => request(`/command-centre/status`),
  runSimulation: (payload: {
    target_url: string;
    authorized: boolean;
    defender_approved: boolean;
  }) =>
    request(`/command-centre/simulate`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  approveDefender: (simId: string, approve: boolean) =>
    request(`/command-centre/simulations/${simId}/defender/approve?approve=${approve}`, {
      method: 'POST',
    }),
  getForensicReportUrl: (simId: string, format: 'json' | 'markdown'): string =>
    `${API_BASE_URL}/command-centre/simulations/${simId}/forensics/report?format=${format}`,
  runSastScan: (targetScope: 'lab_target' | 'lab_proxy') =>
    request<{
      scan_id: string;
      target_scope: string;
      status: string;
      files_analyzed: number;
      languages_detected: string[];
      total_findings: number;
      severity_breakdown: Record<string, number>;
      findings: Array<{
        finding_id: string;
        rule_id: string;
        category: string;
        title: string;
        file_path: string;
        start_line: number;
        redacted_snippet: string;
        severity: string;
        confidence: string;
        remediation: string;
        cwe_id?: string | null;
        validation_status: string;
      }>;
    }>('/security-analysis/sast/scan', {
      method: 'POST',
      body: JSON.stringify({ target_scope: targetScope }),
    }),
  runScaScan: (targetScope: 'lab_target' | 'lab_proxy' | 'frontend') =>
    request<{
      scan_id: string;
      ecosystems_detected: string[];
      total_dependencies: number;
      vulnerable_dependencies: number;
      total_findings: number;
      findings: Array<{
        finding_id: string;
        category: string;
        package_or_secret_type: string;
        ecosystem?: string | null;
        installed_version?: string | null;
        fixed_version?: string | null;
        cve_id?: string | null;
        severity: string;
        evidence: string;
        validation_status: string;
      }>;
    }>('/security-analysis/sca/scan', {
      method: 'POST',
      body: JSON.stringify({ target_scope: targetScope, query_external_intel: true }),
    }),
  runApiSecurityScan: (targetUrl: string, authorized: boolean) =>
    request<{
      scan_id: string;
      target_url: string;
      status: string;
      openapi_version?: string | null;
      total_endpoints: number;
      unauthenticated_endpoints: number;
      total_findings: number;
      owasp_distribution: Record<string, number>;
      findings: Array<{
        finding_id: string;
        title: string;
        category: string;
        severity: string;
        endpoint: string;
        method: string;
        owasp_api_category?: string | null;
        evidence: string;
        validation_status: string;
      }>;
    }>('/security-analysis/api/scan', {
      method: 'POST',
      body: JSON.stringify({ target_url: targetUrl, authorized }),
    }),
  runAiSecurityScan: (targetScope: 'backend' | 'lab_target' | 'lab_proxy') =>
    request<{
      scan_id: string;
      target_scope: string;
      status: string;
      components: Array<{ name: string; category: string; file_path: string }>;
      total_findings: number;
      owasp_llm_distribution: Record<string, number>;
      findings: Array<{
        finding_id: string;
        title: string;
        category: string;
        severity: string;
        file_path: string;
        owasp_llm_category?: string | null;
        evidence: string;
        validation_status: string;
      }>;
    }>('/security-analysis/ai/scan', {
      method: 'POST',
      body: JSON.stringify({ target_scope: targetScope }),
    }),
  generateRemediation: (scanId: string, findingId: string) =>
    request<{
      patch_id: string;
      finding_id: string;
      approach: string;
      target_file: string;
      unified_diff: string;
      patch_hash: string;
      explanation: string;
      state: string;
      verification_outcome?: string | null;
    }>('/remediation/generate', {
      method: 'POST',
      body: JSON.stringify({ scan_id: scanId, finding_id: findingId, source_engine: 'sast' }),
    }),
  approveRemediation: (patchId: string, patchHash: string) =>
    request(`/remediation/${patchId}/approve?patch_hash=${encodeURIComponent(patchHash)}`, {
      method: 'POST',
    }),
  applyRemediation: (patchId: string) =>
    request(`/remediation/${patchId}/apply`, { method: 'POST' }),
  verifyRemediation: (patchId: string) =>
    request(`/remediation/${patchId}/verify`, { method: 'POST' }),
  rollbackRemediation: (patchId: string) =>
    request(`/remediation/${patchId}/rollback`, { method: 'POST' }),
  listMonitoredApps: () =>
    request<Array<{ app_id: string; name: string; target_scope: string; monitoring_status: string }>>(
      '/continuous-security/applications'
    ),
  getAppPosture: (appId: string) =>
    request<{
      app_id: string;
      score?: number | null;
      coverage_status: string;
      total_open: number;
      regression_count: number;
      trend: string;
    }>(`/continuous-security/applications/${appId}/posture`),
};
