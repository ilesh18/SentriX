import { ChangeEvent, FormEvent, useRef, useState } from 'react';
import { FolderPlus, Upload } from 'lucide-react';
import { Header } from '../components/layout/Header';
import { Card } from '../components/common/Card';
import { Badge } from '../components/common/Badge';
import { SampleDataBanner } from '../components/common/SampleDataBanner';
import { SAMPLE_PROJECTS } from '../lib/sampleData';
import { Project } from '../types';
import { apiService } from '../services/api';

export function ProjectsPage() {
  const [projects, setProjects] = useState<Project[]>(SAMPLE_PROJECTS);
  const [showAddForm, setShowAddForm] = useState(false);
  const [name, setName] = useState('');
  const [repoUrl, setRepoUrl] = useState('');
  const [uploadNotice, setUploadNotice] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  async function handleAddProject(e: FormEvent) {
    e.preventDefault();
    if (!name.trim()) return;

    try {
      const created = await apiService.createProject({
        name: name.trim(),
        source_type: 'github',
        repository_url: repoUrl.trim() || undefined,
      });
      setProjects((prev) => [created, ...prev]);
    } catch {
      const localFallback: Project = {
        id: `proj-local-${Date.now()}`,
        name: name.trim(),
        source_type: 'github',
        repository_url: repoUrl.trim() || null,
        status: 'pending_scan',
        last_scan_at: null,
        created_at: new Date().toISOString(),
      };
      setProjects((prev) => [localFallback, ...prev]);
    }

    setName('');
    setRepoUrl('');
    setShowAddForm(false);
  }

  function handleZipSelect(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;

    if (!file.name.toLowerCase().endsWith('.zip')) {
      setUploadNotice('Only .zip archives are accepted.');
      return;
    }

    const sizeMb = (file.size / (1024 * 1024)).toFixed(2);
    const stagedProject: Project = {
      id: `proj-zip-${Date.now()}`,
      name: file.name.replace(/\.zip$/i, ''),
      source_type: 'zip_upload',
      repository_url: null,
      status: 'pending_scan',
      last_scan_at: null,
      created_at: new Date().toISOString(),
    };
    setProjects((prev) => [stagedProject, ...prev]);
    setUploadNotice(
      `Selected "${file.name}" (${sizeMb} MB) in UI preview mode. Backend archive ingestion will be enabled in Milestone 2.`
    );
    e.target.value = '';
  }

  return (
    <>
      <Header
        title="Projects"
        subtitle="Manage connected repositories and uploaded application archives"
      />
      <main className="flex-1 space-y-6 p-6">
        <SampleDataBanner />

        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="text-sm text-zinc-400">
            {projects.length} project(s) registered
          </p>
          <div className="flex items-center gap-3">
            <input
              ref={fileInputRef}
              type="file"
              accept=".zip"
              onChange={handleZipSelect}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-2 rounded-md border border-border bg-surface px-3.5 py-2 text-xs font-medium text-zinc-200 transition-colors hover:border-zinc-600 hover:bg-charcoal"
            >
              <Upload className="h-3.5 w-3.5" />
              Upload Project ZIP
            </button>
            <button
              type="button"
              onClick={() => setShowAddForm((prev) => !prev)}
              className="inline-flex items-center gap-2 rounded-md border border-accent-muted bg-accent-subtle px-3.5 py-2 text-xs font-medium text-emerald-200 transition-colors hover:bg-accent-muted/60"
            >
              <FolderPlus className="h-3.5 w-3.5" />
              Add Project
            </button>
          </div>
        </div>

        {uploadNotice && (
          <div className="rounded-md border border-accent-muted/60 bg-accent-subtle/40 px-4 py-2.5 text-xs text-emerald-200">
            {uploadNotice}
          </div>
        )}

        {showAddForm && (
          <Card>
            <form onSubmit={handleAddProject} className="space-y-4">
              <h2 className="text-sm font-semibold text-zinc-100">
                Register New Project
              </h2>
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <label className="block text-xs font-medium text-zinc-400">
                    Project Name
                  </label>
                  <input
                    type="text"
                    required
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="e.g. my-vibe-app"
                    className="mt-1.5 w-full rounded-md border border-border bg-obsidian px-3 py-2 text-sm text-zinc-100 placeholder-zinc-600 focus:border-accent focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-zinc-400">
                    Repository URL (optional)
                  </label>
                  <input
                    type="url"
                    value={repoUrl}
                    onChange={(e) => setRepoUrl(e.target.value)}
                    placeholder="https://github.com/org/repo"
                    className="mt-1.5 w-full rounded-md border border-border bg-obsidian px-3 py-2 text-sm text-zinc-100 placeholder-zinc-600 focus:border-accent focus:outline-none"
                  />
                </div>
              </div>
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setShowAddForm(false)}
                  className="rounded-md border border-border px-3 py-1.5 text-xs text-zinc-400 hover:text-zinc-200"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="rounded-md bg-accent px-3.5 py-1.5 text-xs font-medium text-zinc-950 hover:bg-emerald-500"
                >
                  Save Project
                </button>
              </div>
            </form>
          </Card>
        )}

        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-border text-xs uppercase tracking-wider text-zinc-500">
                  <th className="pb-3 font-medium">Project Name</th>
                  <th className="pb-3 font-medium">Source</th>
                  <th className="pb-3 font-medium">Status</th>
                  <th className="pb-3 font-medium">Last Scan</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {projects.map((project) => (
                  <tr key={project.id}>
                    <td className="py-3.5">
                      <p className="font-mono text-xs font-medium text-zinc-100">
                        {project.name}
                      </p>
                      {project.repository_url && (
                        <p className="mt-0.5 text-xs text-zinc-500">
                          {project.repository_url}
                        </p>
                      )}
                    </td>
                    <td className="py-3.5 text-xs text-zinc-400">
                      {project.source_type}
                    </td>
                    <td className="py-3.5">
                      <Badge
                        variant={
                          project.status === 'active' ? 'accent' : 'neutral'
                        }
                      >
                        {project.status}
                      </Badge>
                    </td>
                    <td className="py-3.5 font-mono text-xs text-zinc-400">
                      {project.last_scan_at
                        ? new Date(project.last_scan_at).toLocaleString()
                        : 'Pending initial scan'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      </main>
    </>
  );
}
