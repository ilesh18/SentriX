import {
  ChangeEvent,
  DragEvent,
  useCallback,
  useEffect,
  useRef,
  useState,
} from 'react';
import { Link } from 'react-router-dom';
import {
  AlertCircle,
  CheckCircle2,
  ExternalLink,
  Loader2,
  Trash2,
  Upload,
} from 'lucide-react';
import { Header } from '../components/layout/Header';
import { Card } from '../components/common/Card';
import { Badge } from '../components/common/Badge';
import { Project } from '../types';
import { apiService } from '../services/api';

type UploadState = 'idle' | 'uploading' | 'processing' | 'completed' | 'error';

export function ProjectsPage() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [isDragging, setIsDragging] = useState(false);
  const [projectName, setProjectName] = useState('');
  const [uploadState, setUploadState] = useState<UploadState>('idle');
  const [uploadProgress, setUploadProgress] = useState(0);
  const [uploadMessage, setUploadMessage] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const fetchProjects = useCallback(async () => {
    setIsLoading(true);
    setLoadError(null);
    try {
      const data = await apiService.getProjects();
      setProjects(data);
    } catch (err) {
      setLoadError(
        err instanceof Error ? err.message : 'Failed to load projects.'
      );
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchProjects();
  }, [fetchProjects]);

  async function processFile(file: File) {
    if (!file.name.toLowerCase().endsWith('.zip')) {
      setUploadState('error');
      setUploadMessage('Invalid file type. Only .zip archives are supported.');
      return;
    }

    setUploadState('uploading');
    setUploadProgress(0);
    setUploadMessage(`Uploading ${file.name}...`);

    try {
      const detail = await apiService.uploadProjectZip(
        file,
        projectName || undefined,
        (percent) => {
          setUploadProgress(percent);
          if (percent === 100) {
            setUploadState('processing');
            setUploadMessage('Extracting safely and analyzing repository...');
          }
        }
      );
      setUploadState('completed');
      setUploadMessage(
        `Ingested "${detail.name}" (${detail.file_count ?? 0} files analyzed).`
      );
      setProjectName('');
      setProjects((prev) => [detail, ...prev]);
    } catch (err) {
      setUploadState('error');
      setUploadMessage(
        err instanceof Error ? err.message : 'Archive ingestion failed.'
      );
    }
  }

  function handleFileInput(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (file) {
      void processFile(file);
    }
    e.target.value = '';
  }

  function handleDrop(e: DragEvent<HTMLDivElement>) {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      void processFile(file);
    }
  }

  async function handleDelete(projectId: string) {
    try {
      await apiService.deleteProject(projectId);
      setProjects((prev) => prev.filter((p) => p.id !== projectId));
    } catch (err) {
      setLoadError(
        err instanceof Error ? err.message : 'Failed to delete project.'
      );
    }
  }

  return (
    <>
      <Header
        title="Projects"
        subtitle="Upload repositories for safe ingestion and deterministic intelligence"
      />
      <main className="flex-1 space-y-6 p-6">
        <Card>
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-zinc-100">
                  Import Repository (ZIP)
                </h2>
                <p className="text-xs text-zinc-400">
                  Archives are extracted in an isolated workspace. Code is never
                  executed.
                </p>
              </div>
              <input
                type="text"
                value={projectName}
                onChange={(e) => setProjectName(e.target.value)}
                placeholder="Optional project name"
                className="w-56 rounded-md border border-border bg-obsidian px-3 py-1.5 text-xs text-zinc-100 placeholder-zinc-600 focus:border-accent focus:outline-none"
              />
            </div>

            <div
              onDragOver={(e) => {
                e.preventDefault();
                setIsDragging(true);
              }}
              onDragLeave={() => setIsDragging(false)}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current?.click()}
              className={`flex cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed px-6 py-8 text-center transition-colors ${
                isDragging
                  ? 'border-accent bg-accent-subtle/30'
                  : 'border-border bg-obsidian/60 hover:border-zinc-600'
              }`}
            >
              <input
                ref={fileInputRef}
                type="file"
                accept=".zip"
                onChange={handleFileInput}
                className="hidden"
              />
              <Upload className="h-6 w-6 text-zinc-400" />
              <p className="mt-2 text-sm font-medium text-zinc-200">
                Drag and drop a .zip archive here, or click to browse
              </p>
              <p className="mt-1 text-xs text-zinc-500">
                ZIP Slip, symlink, and ZIP bomb protections enforced
              </p>
            </div>

            {uploadState !== 'idle' && (
              <div className="space-y-2 rounded-md border border-border bg-surface p-3 text-xs">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    {(uploadState === 'uploading' ||
                      uploadState === 'processing') && (
                      <Loader2 className="h-4 w-4 animate-spin text-accent" />
                    )}
                    {uploadState === 'completed' && (
                      <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                    )}
                    {uploadState === 'error' && (
                      <AlertCircle className="h-4 w-4 text-red-400" />
                    )}
                    <span
                      className={
                        uploadState === 'error'
                          ? 'text-red-300'
                          : 'text-zinc-200'
                      }
                    >
                      {uploadMessage}
                    </span>
                  </div>
                  {uploadState === 'uploading' && (
                    <span className="font-mono text-zinc-400">
                      {uploadProgress}%
                    </span>
                  )}
                </div>
                {(uploadState === 'uploading' ||
                  uploadState === 'processing') && (
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-obsidian">
                    <div
                      className="h-full bg-accent transition-all"
                      style={{ width: `${uploadProgress}%` }}
                    />
                  </div>
                )}
              </div>
            )}
          </div>
        </Card>

        {loadError && (
          <div className="rounded-md border border-red-800/70 bg-red-950/40 px-4 py-2.5 text-xs text-red-300">
            {loadError}
          </div>
        )}

        <Card>
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-zinc-100">
              Imported Projects ({projects.length})
            </h2>
          </div>

          {isLoading ? (
            <p className="mt-4 text-xs text-zinc-400">Loading projects...</p>
          ) : projects.length === 0 ? (
            <p className="mt-4 text-xs text-zinc-500">
              No projects imported yet. Upload a ZIP archive above to begin.
            </p>
          ) : (
            <div className="mt-4 overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-border text-xs uppercase tracking-wider text-zinc-500">
                    <th className="pb-3 font-medium">Project</th>
                    <th className="pb-3 font-medium">Languages</th>
                    <th className="pb-3 font-medium">Frameworks</th>
                    <th className="pb-3 font-medium">Files</th>
                    <th className="pb-3 font-medium">Status</th>
                    <th className="pb-3 font-medium">Imported</th>
                    <th className="pb-3 text-right font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {projects.map((project) => {
                    const langs = Object.keys(project.languages ?? {}).slice(
                      0,
                      3
                    );
                    const frameworks = (project.frameworks ?? []).slice(0, 3);
                    return (
                      <tr key={project.id}>
                        <td className="py-3.5">
                          <Link
                            to={`/projects/${project.id}`}
                            className="inline-flex items-center gap-1.5 font-mono text-xs font-medium text-zinc-100 hover:text-emerald-400"
                          >
                            {project.name}
                            <ExternalLink className="h-3 w-3" />
                          </Link>
                        </td>
                        <td className="py-3.5 text-xs text-zinc-300">
                          {langs.length > 0 ? langs.join(', ') : '—'}
                        </td>
                        <td className="py-3.5 text-xs text-zinc-300">
                          {frameworks.length > 0 ? frameworks.join(', ') : '—'}
                        </td>
                        <td className="py-3.5 font-mono text-xs text-zinc-400">
                          {project.file_count ?? 0}
                        </td>
                        <td className="py-3.5">
                          <Badge
                            variant={
                              project.analysis_status === 'completed'
                                ? 'accent'
                                : 'neutral'
                            }
                          >
                            {project.analysis_status ?? 'pending'}
                          </Badge>
                        </td>
                        <td className="py-3.5 font-mono text-xs text-zinc-500">
                          {new Date(project.created_at).toLocaleString()}
                        </td>
                        <td className="py-3.5 text-right">
                          <button
                            type="button"
                            onClick={() => void handleDelete(project.id)}
                            title="Delete project"
                            className="rounded p-1.5 text-zinc-500 hover:bg-surface hover:text-red-400"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </main>
    </>
  );
}
