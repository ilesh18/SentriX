import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  ArrowLeft,
  ChevronDown,
  ChevronRight,
  FileCode2,
  Folder,
  Lock,
} from 'lucide-react';
import { Header } from '../components/layout/Header';
import { Card } from '../components/common/Card';
import { Badge } from '../components/common/Badge';
import { apiService } from '../services/api';
import { ProjectDetail, TreeNode } from '../types';

function FileTreeNode({ node, depth = 0 }: { node: TreeNode; depth?: number }) {
  const [expanded, setExpanded] = useState(depth < 1);
  const isDir = node.type === 'directory';

  return (
    <div>
      <div
        onClick={() => isDir && setExpanded((prev) => !prev)}
        style={{ paddingLeft: `${depth * 14}px` }}
        className={`flex items-center gap-1.5 rounded py-1 text-xs ${
          isDir
            ? 'cursor-pointer text-zinc-200 hover:bg-surface'
            : 'text-zinc-400'
        }`}
      >
        {isDir ? (
          <>
            {expanded ? (
              <ChevronDown className="h-3.5 w-3.5 shrink-0 text-zinc-500" />
            ) : (
              <ChevronRight className="h-3.5 w-3.5 shrink-0 text-zinc-500" />
            )}
            <Folder className="h-3.5 w-3.5 shrink-0 text-accent" />
          </>
        ) : (
          <>
            <span className="w-3.5 shrink-0" />
            {node.redacted ? (
              <Lock className="h-3.5 w-3.5 shrink-0 text-amber-400" />
            ) : (
              <FileCode2 className="h-3.5 w-3.5 shrink-0 text-zinc-500" />
            )}
          </>
        )}
        <span className="font-mono">{node.name}</span>
        {node.redacted && (
          <span className="ml-1.5 text-[10px] text-amber-400">
            [contents redacted]
          </span>
        )}
      </div>

      {isDir &&
        expanded &&
        node.children?.map((child) => (
          <FileTreeNode key={child.path} node={child} depth={depth + 1} />
        ))}
    </div>
  );
}

export function ProjectDetailsPage() {
  const { projectId } = useParams<{ projectId: string }>();
  const [project, setProject] = useState<ProjectDetail | null>(null);
  const [tree, setTree] = useState<TreeNode | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (!projectId) return;
    let mounted = true;

    async function load() {
      setLoading(true);
      try {
        const [detail, structure] = await Promise.all([
          apiService.getProject(projectId!),
          apiService.getProjectStructure(projectId!),
        ]);
        if (mounted) {
          setProject(detail);
          setTree(structure.structure_tree);
        }
      } catch (err) {
        if (mounted) {
          setError(
            err instanceof Error ? err.message : 'Failed to load project.'
          );
        }
      } finally {
        if (mounted) setLoading(false);
      }
    }

    void load();
    return () => {
      mounted = false;
    };
  }, [projectId]);

  if (loading) {
    return (
      <>
        <Header title="Project Intelligence" />
        <main className="p-6 text-xs text-zinc-400">
          Loading intelligence profile...
        </main>
      </>
    );
  }

  if (error || !project) {
    return (
      <>
        <Header title="Project Intelligence" />
        <main className="space-y-4 p-6">
          <Link
            to="/projects"
            className="inline-flex items-center gap-1.5 text-xs text-accent hover:underline"
          >
            <ArrowLeft className="h-3.5 w-3.5" /> Back to Projects
          </Link>
          <Card>
            <p className="text-sm text-red-300">
              {error ?? 'Project not found.'}
            </p>
          </Card>
        </main>
      </>
    );
  }

  const profile = project.intelligence_profile;
  const totalLangFiles = Object.values(profile.languages).reduce(
    (sum, n) => sum + n,
    0
  );

  return (
    <>
      <Header
        title={project.name}
        subtitle={`Repository Intelligence Profile · ${project.id}`}
      />
      <main className="flex-1 space-y-6 p-6">
        <div className="flex items-center justify-between">
          <Link
            to="/projects"
            className="inline-flex items-center gap-1.5 text-xs text-accent hover:underline"
          >
            <ArrowLeft className="h-3.5 w-3.5" /> Back to Projects
          </Link>
          <Badge variant="accent">
            {project.analysis_status ?? 'completed'}
          </Badge>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-4">
          <Card>
            <p className="text-xs uppercase text-zinc-500">Files</p>
            <p className="mt-1 font-mono text-2xl font-semibold text-zinc-100">
              {project.file_count ?? 0}
            </p>
          </Card>
          <Card>
            <p className="text-xs uppercase text-zinc-500">Directories</p>
            <p className="mt-1 font-mono text-2xl font-semibold text-zinc-100">
              {project.directory_count ?? 0}
            </p>
          </Card>
          <Card>
            <p className="text-xs uppercase text-zinc-500">Frameworks</p>
            <p className="mt-1 font-mono text-2xl font-semibold text-zinc-100">
              {profile.frameworks.length}
            </p>
          </Card>
          <Card>
            <p className="text-xs uppercase text-zinc-500">API Routes</p>
            <p className="mt-1 font-mono text-2xl font-semibold text-zinc-100">
              {profile.api_routes.length}
            </p>
          </Card>
        </div>

        <Card>
          <h2 className="text-sm font-semibold text-zinc-100">
            Archive Metadata
          </h2>
          <div className="mt-3 grid grid-cols-1 gap-2 text-xs sm:grid-cols-2">
            <div>
              <span className="text-zinc-500">SHA-256: </span>
              <span className="font-mono text-zinc-300">
                {project.archive_hash ?? 'N/A'}
              </span>
            </div>
            <div>
              <span className="text-zinc-500">Imported: </span>
              <span className="font-mono text-zinc-300">
                {new Date(project.created_at).toLocaleString()}
              </span>
            </div>
          </div>
        </Card>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <Card>
            <h2 className="text-sm font-semibold text-zinc-100">
              Language Distribution
            </h2>
            <div className="mt-4 space-y-3">
              {Object.entries(profile.languages).length === 0 ? (
                <p className="text-xs text-zinc-500">No languages detected.</p>
              ) : (
                Object.entries(profile.languages).map(([lang, count]) => {
                  const pct =
                    totalLangFiles > 0
                      ? Math.round((count / totalLangFiles) * 100)
                      : 0;
                  return (
                    <div key={lang}>
                      <div className="flex justify-between text-xs">
                        <span className="text-zinc-200">{lang}</span>
                        <span className="font-mono text-zinc-400">
                          {count} files ({pct}%)
                        </span>
                      </div>
                      <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-surface">
                        <div
                          className="h-full bg-accent"
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </Card>

          <Card>
            <h2 className="text-sm font-semibold text-zinc-100">
              Frameworks & Manifests
            </h2>
            <div className="mt-3 space-y-4">
              <div>
                <p className="text-xs text-zinc-500">Detected Frameworks</p>
                <div className="mt-2 flex flex-wrap gap-2">
                  {profile.frameworks.length > 0 ? (
                    profile.frameworks.map((fw) => (
                      <Badge key={fw} variant="accent">
                        {fw}
                      </Badge>
                    ))
                  ) : (
                    <span className="text-xs text-zinc-500">None detected</span>
                  )}
                </div>
              </div>
              <div>
                <p className="text-xs text-zinc-500">Dependency Manifests</p>
                <ul className="mt-1.5 space-y-1 font-mono text-xs text-zinc-300">
                  {profile.manifests.length > 0 ? (
                    profile.manifests.map((m) => <li key={m}>{m}</li>)
                  ) : (
                    <li className="text-zinc-500">None detected</li>
                  )}
                </ul>
              </div>
            </div>
          </Card>
        </div>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <Card>
            <h2 className="text-sm font-semibold text-zinc-100">
              Detected API Routes
            </h2>
            {profile.api_routes.length === 0 ? (
              <p className="mt-3 text-xs text-zinc-500">
                No routes extracted.
              </p>
            ) : (
              <div className="mt-3 max-h-64 overflow-y-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-border text-zinc-500">
                      <th className="pb-2">Method</th>
                      <th className="pb-2">Path</th>
                      <th className="pb-2">File</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border font-mono">
                    {profile.api_routes.map((r, idx) => (
                      <tr key={`${r.method}-${r.path}-${idx}`}>
                        <td className="py-2 text-emerald-400">{r.method}</td>
                        <td className="py-2 text-zinc-200">{r.path}</td>
                        <td className="py-2 text-zinc-500">{r.file}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>

          <Card>
            <h2 className="text-sm font-semibold text-zinc-100">
              Configuration Inventory
            </h2>
            <ul className="mt-3 max-h-64 space-y-1.5 overflow-y-auto font-mono text-xs text-zinc-300">
              {profile.config_files.length > 0 ? (
                profile.config_files.map((cfg) => <li key={cfg}>{cfg}</li>)
              ) : (
                <li className="text-zinc-500">
                  No configuration files detected.
                </li>
              )}
            </ul>
          </Card>
        </div>

        <Card>
          <h2 className="text-sm font-semibold text-zinc-100">
            Repository Structure
          </h2>
          <div className="mt-3 max-h-96 overflow-y-auto rounded border border-border bg-obsidian p-3">
            {tree ? (
              <FileTreeNode node={tree} />
            ) : (
              <p className="text-xs text-zinc-500">No structure available.</p>
            )}
          </div>
        </Card>
      </main>
    </>
  );
}
