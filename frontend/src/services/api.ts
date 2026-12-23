import { HealthStatus, Project, SecurityScan } from '../types';

const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL ?? 'http://127.0.0.1:8000/api/v1';

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    headers: {
      'Content-Type': 'application/json',
      ...(options?.headers ?? {}),
    },
    ...options,
  });

  if (!response.ok) {
    throw new Error(`API request failed with status ${response.status}`);
  }

  return response.json() as Promise<T>;
}

export const apiService = {
  getHealth: (): Promise<HealthStatus> => request<HealthStatus>('/health'),
  getProjects: (): Promise<Project[]> => request<Project[]>('/projects'),
  createProject: (payload: {
    name: string;
    source_type: 'github' | 'zip_upload' | 'local';
    repository_url?: string;
  }): Promise<Project> =>
    request<Project>('/projects', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getScans: (): Promise<SecurityScan[]> => request<SecurityScan[]>('/scans'),
};
