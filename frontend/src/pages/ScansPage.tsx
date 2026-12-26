import { FormEvent, useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ExternalLink, Play, RefreshCw } from 'lucide-react';
import { Header } from '../components/layout/Header';
import { Card } from '../components/common/Card';
import { Badge } from '../components/common/Badge';
import { apiService } from '../services/api';
import { Project, ScannerInfo, SecurityScan } from '../types';

export function ScansPage() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [scanners, setScanners] = useState<ScannerInfo[]>([]);
  const [scans, setScans] = useState<SecurityScan[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState('');
  const [selectedScanners, setSelectedScanners] = useState<string[]>([
    'semgrep',
    'gitleaks',
    'trivy',
  ]);
  const [isStarting, setIsStarting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    try {
      const [projData, scannerData, scanData] = await Promise.all([
        apiService.getProjects(),
        apiService.getScanners(),
        apiService.getScans(),
      ]);
      setProjects(projData);
      setScanners(scannerData);
      setScans(scanData);
      if (projData.length > 0 && !selectedProjectId) {
        setSelectedProjectId(projData[0].id);
      }
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Failed to load scan data.'
      );
    }
  }, [selectedProjectId]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  function toggleScanner(name: string) {
    setSelectedScanners((prev) =>
      prev.includes(name) ? prev.filter((s) => s !== name) : [...prev, name]
    );
  }

  async function handleStartScan(e: FormEvent) {
    e.preventDefault();
    if (!selectedProjectId || selectedScanners.length === 0) return;
    setIsStarting(true);
    setError(null);
    try {
      const created = await apiService.startScan(
        selectedProjectId,
        selectedScanners
      );
      setScans((prev) => [created, ...prev]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start scan.');
    } finally {
      setIsStarting(false);
    }
  }

  return (
    <>
      <Header
        title="Security Scans"
        subtitle="Multi-engine SAST, secret detection, and dependency scanning"
      />
      <main className="flex-1 space-y-6 p-6">
        {error && (
          <div className="rounded-md border border-red-800/70 bg-red-950/40 px-4 py-2.5 text-xs text-red-300">
            {error}
          </div>
        )}

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          <Card className="lg:col-span-2">
            <h2 className="text-sm font-semibold text-zinc-100">
              Start Security Scan
            </h2>
            <form onSubmit={handleStartScan} className="mt-4 space-y-4">
              <div>
                <label className="block text-xs font-medium text-zinc-400">
                  Target Project
                </label>
                <select
                  value={selectedProjectId}
                  onChange={(e) => setSelectedProjectId(e.target.value)}
                  className="mt-1.5 w-full rounded-md border border-border bg-obsidian px-3 py-2 text-xs text-zinc-100 focus:border-accent focus:outline-none"
                >
                  {projects.length === 0 ? (
                    <option value="">No imported projects available</option>
                  ) : (
                    projects.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name} ({p.id})
                      </option>
                    ))
                  )}
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-zinc-400">
                  Scanners
                </label>
                <div className="mt-2 flex flex-wrap gap-3">
                  {scanners
                    .filter((s) => s.name !== 'zap')
                    .map((s) => (
                      <label
                        key={s.name}
                        className="flex cursor-pointer items-center gap-2 rounded border border-border bg-obsidian px-3 py-1.5 text-xs text-zinc-200"
                      >
                        <input
                          type="checkbox"
                          checked={selectedScanners.includes(s.name)}
                          onChange={() => toggleScanner(s.name)}
                          className="accent-emerald-600"
                        />
                        <span className="font-mono">{s.name}</span>
                      </label>
                    ))}
                </div>
              </div>

              <button
                type="submit"
                disabled={
                  isStarting ||
                  !selectedProjectId ||
                  selectedScanners.length === 0
                }
                className="inline-flex items-center gap-2 rounded-md border border-accent-muted bg-accent-subtle px-4 py-2 text-xs font-medium text-emerald-200 hover:bg-accent-muted/60 disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5" />
                {isStarting ? 'Starting...' : 'Start Scan'}
              </button>
            </form>
          </Card>

          <Card>
            <h2 className="text-sm font-semibold text-zinc-100">
              Scanner Availability
            </h2>
            <div className="mt-4 space-y-2.5">
              {scanners.map((s) => (
                <div
                  key={s.name}
                  className="flex items-center justify-between text-xs"
                >
                  <div>
                    <span className="font-mono text-zinc-200">{s.name}</span>
                    <span className="ml-2 text-zinc-500">({s.category})</span>
                  </div>
                  <Badge variant={s.available ? 'accent' : 'neutral'}>
                    {s.available ? 'available' : 'not installed'}
                  </Badge>
                </div>
              ))}
            </div>
          </Card>
        </div>

        <Card>
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-zinc-100">
              Scan History
            </h2>
            <button
              type="button"
              onClick={() => void loadData()}
              className="inline-flex items-center gap-1.5 text-xs text-zinc-400 hover:text-zinc-200"
            >
              <RefreshCw className="h-3.5 w-3.5" /> Refresh
            </button>
          </div>
          <div className="mt-4 overflow-x-auto">
            {scans.length === 0 ? (
              <p className="text-xs text-zinc-500">
                No scans executed yet. Select a project above to start.
              </p>
            ) : (
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-border text-xs uppercase tracking-wider text-zinc-500">
                    <th className="pb-3 font-medium">Scan ID</th>
                    <th className="pb-3 font-medium">Project</th>
                    <th className="pb-3 font-medium">Status</th>
                    <th className="pb-3 font-medium">
                      Findings (C / H / M / L)
                    </th>
                    <th className="pb-3 font-medium">Started</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {scans.map((scan) => {
                    const r = scan.risk_summary;
                    return (
                      <tr key={scan.id}>
                        <td className="py-3.5">
                          <Link
                            to={`/scans/${scan.id}`}
                            className="inline-flex items-center gap-1 font-mono text-xs text-emerald-400 hover:underline"
                          >
                            {scan.id}
                            <ExternalLink className="h-3 w-3" />
                          </Link>
                        </td>
                        <td className="py-3.5 font-mono text-xs text-zinc-100">
                          {scan.project_name}
                        </td>
                        <td className="py-3.5">
                          <Badge
                            variant={
                              scan.status === 'completed'
                                ? 'accent'
                                : scan.status === 'failed'
                                ? 'danger'
                                : 'neutral'
                            }
                          >
                            {scan.status}
                          </Badge>
                        </td>
                        <td className="py-3.5 font-mono text-xs text-zinc-300">
                          <span className="text-red-400">
                            {r?.critical ?? 0}
                          </span>{' '}
                          /{' '}
                          <span className="text-amber-400">
                            {r?.high ?? 0}
                          </span>{' '}
                          / <span>{r?.medium ?? 0}</span> /{' '}
                          <span className="text-zinc-500">{r?.low ?? 0}</span>
                        </td>
                        <td className="py-3.5 font-mono text-xs text-zinc-400">
                          {new Date(scan.started_at).toLocaleString()}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        </Card>
      </main>
    </>
  );
}
