import {
  HealthStatus,
  Project,
  ProjectDetail,
  ProjectStructure,
  SecurityScan,
} from '../types';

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
};
