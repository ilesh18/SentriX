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
  const [sastResult, setSastResult] = useState<Awaited<
    ReturnType<typeof apiService.runSastScan>
  > | null>(null);
  const [isRunningSast, setIsRunningSast] = useState(false);
  const [scaResult, setScaResult] = useState<Awaited<
    ReturnType<typeof apiService.runScaScan>
  > | null>(null);
  const [isRunningSca, setIsRunningSca] = useState(false);
  const [apiSecResult, setApiSecResult] = useState<Awaited<
    ReturnType<typeof apiService.runApiSecurityScan>
  > | null>(null);
  const [isRunningApiSec, setIsRunningApiSec] = useState(false);
  const [aiSecResult, setAiSecResult] = useState<Awaited<
    ReturnType<typeof apiService.runAiSecurityScan>
  > | null>(null);
  const [isRunningAiSec, setIsRunningAiSec] = useState(false);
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

  async function handleRunSast() {
    setIsRunningSast(true);
    setError(null);
    try {
      const res = await apiService.runSastScan('lab_target');
      setSastResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'SAST scan failed.');
    } finally {
      setIsRunningSast(false);
    }
  }

  async function handleRunSca() {
    setIsRunningSca(true);
    setError(null);
    try {
      const res = await apiService.runScaScan('lab_target');
      setScaResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'SCA scan failed.');
    } finally {
      setIsRunningSca(false);
    }
  }

  async function handleRunApiSec() {
    setIsRunningApiSec(true);
    setError(null);
    try {
      const res = await apiService.runApiSecurityScan('http://127.0.0.1:8081', true);
      setApiSecResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'API Security scan failed.');
    } finally {
      setIsRunningApiSec(false);
    }
  }

  async function handleRunAiSec() {
    setIsRunningAiSec(true);
    setError(null);
    try {
      const res = await apiService.runAiSecurityScan('backend');
      setAiSecResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'AI Security scan failed.');
    } finally {
      setIsRunningAiSec(false);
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
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">
                Static Application Security Testing (SAST)
              </h2>
              <p className="text-xs text-zinc-400">
                AST & taint analysis for Python, JavaScript, and TypeScript
              </p>
            </div>
            <button
              type="button"
              onClick={() => void handleRunSast()}
              disabled={isRunningSast}
              className="inline-flex items-center gap-2 rounded-md border border-accent-muted bg-accent-subtle px-3.5 py-1.5 text-xs font-medium text-emerald-200 hover:bg-accent-muted/60 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              {isRunningSast ? 'Analyzing...' : 'Run SAST on Lab Target'}
            </button>
          </div>
          {sastResult && (
            <div className="mt-4 space-y-3 text-xs">
              <div className="flex flex-wrap gap-4 text-zinc-300">
                <span>
                  Files Analyzed:{' '}
                  <strong className="font-mono text-zinc-100">
                    {sastResult.files_analyzed}
                  </strong>
                </span>
                <span>
                  Languages:{' '}
                  <strong className="text-zinc-100">
                    {sastResult.languages_detected.join(', ') || 'None'}
                  </strong>
                </span>
                <span>
                  Findings:{' '}
                  <strong className="font-mono text-zinc-100">
                    {sastResult.total_findings}
                  </strong>
                </span>
              </div>
              {sastResult.findings.length > 0 ? (
                <div className="space-y-2">
                  {sastResult.findings.map((f) => (
                    <div
                      key={f.finding_id}
                      className="rounded border border-border bg-obsidian p-2.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-zinc-100">
                          {f.title} ({f.cwe_id ?? f.rule_id})
                        </span>
                        <Badge variant="neutral">{f.validation_status}</Badge>
                      </div>
                      <p className="mt-0.5 font-mono text-[11px] text-zinc-400">
                        {f.file_path}:{f.start_line} — {f.redacted_snippet}
                      </p>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-zinc-500">No SAST findings detected.</p>
              )}
            </div>
          )}
        </Card>

        <Card>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">
                Software Composition Analysis (SCA) & Secrets
              </h2>
              <p className="text-xs text-zinc-400">
                Dependency inventory, CVE matching, license checks, and secret redaction
              </p>
            </div>
            <button
              type="button"
              onClick={() => void handleRunSca()}
              disabled={isRunningSca}
              className="inline-flex items-center gap-2 rounded-md border border-accent-muted bg-accent-subtle px-3.5 py-1.5 text-xs font-medium text-emerald-200 hover:bg-accent-muted/60 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              {isRunningSca ? 'Scanning...' : 'Run SCA on Lab Target'}
            </button>
          </div>
          {scaResult && (
            <div className="mt-4 space-y-3 text-xs">
              <div className="flex flex-wrap gap-4 text-zinc-300">
                <span>
                  Ecosystems:{' '}
                  <strong className="text-zinc-100">
                    {scaResult.ecosystems_detected.join(', ') || 'None'}
                  </strong>
                </span>
                <span>
                  Dependencies:{' '}
                  <strong className="font-mono text-zinc-100">
                    {scaResult.total_dependencies}
                  </strong>
                </span>
                <span>
                  Findings:{' '}
                  <strong className="font-mono text-zinc-100">
                    {scaResult.total_findings}
                  </strong>
                </span>
              </div>
              {scaResult.findings.length > 0 ? (
                <div className="space-y-2">
                  {scaResult.findings.map((f) => (
                    <div
                      key={f.finding_id}
                      className="rounded border border-border bg-obsidian p-2.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-zinc-100">
                          {f.package_or_secret_type}{' '}
                          {f.cve_id ? `(${f.cve_id})` : ''}
                        </span>
                        <Badge variant="neutral">{f.validation_status}</Badge>
                      </div>
                      <p className="mt-0.5 font-mono text-[11px] text-zinc-400">
                        {f.evidence}
                      </p>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-zinc-500">No SCA findings detected.</p>
              )}
            </div>
          )}
        </Card>

        <Card>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">
                API Security Analysis (OWASP API Top 10)
              </h2>
              <p className="text-xs text-zinc-400">
                OpenAPI/Swagger discovery, authentication coverage, and CORS/header checks
              </p>
            </div>
            <button
              type="button"
              onClick={() => void handleRunApiSec()}
              disabled={isRunningApiSec}
              className="inline-flex items-center gap-2 rounded-md border border-accent-muted bg-accent-subtle px-3.5 py-1.5 text-xs font-medium text-emerald-200 hover:bg-accent-muted/60 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              {isRunningApiSec ? 'Analyzing...' : 'Run API Scan on Lab Proxy'}
            </button>
          </div>
          {apiSecResult && (
            <div className="mt-4 space-y-3 text-xs">
              <div className="flex flex-wrap gap-4 text-zinc-300">
                <span>
                  Endpoints:{' '}
                  <strong className="font-mono text-zinc-100">
                    {apiSecResult.total_endpoints}
                  </strong>
                </span>
                <span>
                  Unauthenticated:{' '}
                  <strong className="font-mono text-zinc-100">
                    {apiSecResult.unauthenticated_endpoints}
                  </strong>
                </span>
                <span>
                  Findings:{' '}
                  <strong className="font-mono text-zinc-100">
                    {apiSecResult.total_findings}
                  </strong>
                </span>
              </div>
              {apiSecResult.findings.length > 0 ? (
                <div className="space-y-2">
                  {apiSecResult.findings.map((f) => (
                    <div
                      key={f.finding_id}
                      className="rounded border border-border bg-obsidian p-2.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-zinc-100">
                          {f.title} ({f.owasp_api_category ?? f.category})
                        </span>
                        <Badge variant="neutral">{f.validation_status}</Badge>
                      </div>
                      <p className="mt-0.5 font-mono text-[11px] text-zinc-400">
                        {f.method} {f.endpoint} — {f.evidence}
                      </p>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-zinc-500">No API security findings detected.</p>
              )}
            </div>
          )}
        </Card>

        <Card>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">
                AI / LLM Application Security (OWASP LLM Top 10)
              </h2>
              <p className="text-xs text-zinc-400">
                AI framework/provider discovery, prompt injection, agency, RAG, and output checks
              </p>
            </div>
            <button
              type="button"
              onClick={() => void handleRunAiSec()}
              disabled={isRunningAiSec}
              className="inline-flex items-center gap-2 rounded-md border border-accent-muted bg-accent-subtle px-3.5 py-1.5 text-xs font-medium text-emerald-200 hover:bg-accent-muted/60 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              {isRunningAiSec ? 'Analyzing...' : 'Run AI Security Scan'}
            </button>
          </div>
          {aiSecResult && (
            <div className="mt-4 space-y-3 text-xs">
              <div className="flex flex-wrap gap-4 text-zinc-300">
                <span>
                  AI Components:{' '}
                  <strong className="font-mono text-zinc-100">
                    {aiSecResult.components.length}
                  </strong>
                </span>
                <span>
                  Findings:{' '}
                  <strong className="font-mono text-zinc-100">
                    {aiSecResult.total_findings}
                  </strong>
                </span>
              </div>
              {aiSecResult.findings.length > 0 ? (
                <div className="space-y-2">
                  {aiSecResult.findings.map((f) => (
                    <div
                      key={f.finding_id}
                      className="rounded border border-border bg-obsidian p-2.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-zinc-100">
                          {f.title} ({f.owasp_llm_category ?? f.category})
                        </span>
                        <Badge variant="neutral">{f.validation_status}</Badge>
                      </div>
                      <p className="mt-0.5 font-mono text-[11px] text-zinc-400">
                        {f.file_path} — {f.evidence}
                      </p>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-zinc-500">No AI security findings detected.</p>
              )}
            </div>
          )}
        </Card>

        <Card>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">
                Automated Remediation & Patch Review
              </h2>
              <p className="text-xs text-zinc-400">
                Human-approved source patches with unified diff, SAST verification, and rollback
              </p>
            </div>
          </div>
          <p className="mt-3 text-xs text-zinc-500">
            Run a SAST scan above to generate and review remediation patches for detected findings.
          </p>
        </Card>

        <Card>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">
                Continuous Security Verification & Posture
              </h2>
              <p className="text-xs text-zinc-400">
                Recurring scans, finding transitions (NEW / PERSISTING / FIXED / REINTRODUCED), and regression tracking
              </p>
            </div>
          </div>
          <p className="mt-3 text-xs text-zinc-500">
            Configure monitored applications and recurring schedules via /api/v1/continuous-security.
          </p>
        </Card>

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
