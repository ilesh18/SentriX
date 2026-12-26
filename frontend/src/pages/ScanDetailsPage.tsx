import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, Database, Download, Loader2, Search } from 'lucide-react';
import { Header } from '../components/layout/Header';
import { Card } from '../components/common/Card';
import { Badge } from '../components/common/Badge';
import { apiService } from '../services/api';
import {
  EnrichScanResult,
  ExternalIntelligence,
  Finding,
  SecurityScanDetail,
} from '../types';

export function ScanDetailsPage() {
  const { scanId } = useParams<{ scanId: string }>();
  const [scan, setScan] = useState<SecurityScanDetail | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [intel, setIntel] = useState<ExternalIntelligence[]>([]);
  const [isEnriching, setIsEnriching] = useState(false);
  const [enrichResult, setEnrichResult] = useState<EnrichScanResult | null>(null);
  const [severityFilter, setSeverityFilter] = useState('');
  const [scannerFilter, setScannerFilter] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [error, setError] = useState<string | null>(null);

  const loadScan = useCallback(async () => {
    if (!scanId) return;
    try {
      const [detail, findingsPage] = await Promise.all([
        apiService.getScanDetail(scanId),
        apiService.getScanFindings(scanId, {
          severity: severityFilter || undefined,
          scanner: scannerFilter || undefined,
          search: searchQuery || undefined,
        }),
      ]);
      setScan(detail);
      setFindings(findingsPage.items);
      if (findingsPage.items.length > 0 && !selectedFinding) {
        setSelectedFinding(findingsPage.items[0]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load scan.');
    }
  }, [scanId, severityFilter, scannerFilter, searchQuery, selectedFinding]);

  useEffect(() => {
    void loadScan();
  }, [loadScan]);

  useEffect(() => {
    if (!selectedFinding) {
      setIntel([]);
      return;
    }
    apiService
      .getFindingIntelligence(selectedFinding.finding_id)
      .then(setIntel)
      .catch(() => setIntel([]));
  }, [selectedFinding]);

  async function handleEnrich() {
    if (!scanId) return;
    setIsEnriching(true);
    try {
      const res = await apiService.enrichScan(scanId);
      setEnrichResult(res);
      if (selectedFinding) {
        const updated = await apiService.getFindingIntelligence(
          selectedFinding.finding_id
        );
        setIntel(updated);
      }
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Failed to enrich findings.'
      );
    } finally {
      setIsEnriching(false);
    }
  }

  if (error || !scan) {
    return (
      <>
        <Header title="Scan Details" />
        <main className="space-y-4 p-6">
          <Link
            to="/scans"
            className="inline-flex items-center gap-1.5 text-xs text-accent hover:underline"
          >
            <ArrowLeft className="h-3.5 w-3.5" /> Back to Scans
          </Link>
          <Card>
            <p className="text-xs text-zinc-400">
              {error ?? 'Loading scan details...'}
            </p>
          </Card>
        </main>
      </>
    );
  }

  return (
    <>
      <Header
        title={`Scan ${scan.id}`}
        subtitle={`Project: ${scan.project_name} · Status: ${scan.status}`}
      />
      <main className="flex-1 space-y-6 p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <Link
            to="/scans"
            className="inline-flex items-center gap-1.5 text-xs text-accent hover:underline"
          >
            <ArrowLeft className="h-3.5 w-3.5" /> Back to Scans
          </Link>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void handleEnrich()}
              disabled={isEnriching}
              className="inline-flex items-center gap-2 rounded-md border border-accent-muted bg-accent-subtle px-3 py-1.5 text-xs font-medium text-emerald-200 hover:bg-accent-muted/60 disabled:opacity-50"
            >
              {isEnriching ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Database className="h-3.5 w-3.5" />
              )}
              {isEnriching ? 'Enriching...' : 'Enrich Findings'}
            </button>
            <a
              href={apiService.getScanReportUrl(scan.id)}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-2 rounded-md border border-border bg-surface px-3 py-1.5 text-xs font-medium text-zinc-200 hover:border-zinc-600"
            >
              <Download className="h-3.5 w-3.5" />
              Download JSON Report
            </a>
          </div>
        </div>

        {enrichResult && (
          <div className="rounded-md border border-border bg-surface px-4 py-2.5 text-xs text-zinc-300">
            Enrichment {enrichResult.status}: {enrichResult.records_created}{' '}
            new intelligence record(s) across {enrichResult.enriched_findings}{' '}
            finding(s).
            {Object.keys(enrichResult.provider_errors).length > 0 && (
              <span className="ml-2 text-amber-300">
                Provider notices:{' '}
                {Object.entries(enrichResult.provider_errors)
                  .map(([k, v]) => `${k}: ${v}`)
                  .join('; ')}
              </span>
            )}
          </div>
        )}

        {Object.keys(scan.execution_errors).length > 0 && (
          <Card>
            <h2 className="text-sm font-semibold text-amber-300">
              Scanner Execution Notices
            </h2>
            <ul className="mt-2 space-y-1 font-mono text-xs text-zinc-400">
              {Object.entries(scan.execution_errors).map(([sc, msg]) => (
                <li key={sc}>
                  <span className="text-zinc-200">{sc}:</span> {msg}
                </li>
              ))}
            </ul>
          </Card>
        )}

        <Card>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-sm font-semibold text-zinc-100">
              Findings Explorer ({findings.length})
            </h2>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="absolute left-2.5 top-2 h-3.5 w-3.5 text-zinc-500" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search title..."
                  className="rounded-md border border-border bg-obsidian py-1.5 pl-8 pr-3 text-xs text-zinc-100 placeholder-zinc-600 focus:border-accent focus:outline-none"
                />
              </div>
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="rounded-md border border-border bg-obsidian px-2.5 py-1.5 text-xs text-zinc-200"
              >
                <option value="">All Severities</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
                <option value="Informational">Informational</option>
              </select>
              <select
                value={scannerFilter}
                onChange={(e) => setScannerFilter(e.target.value)}
                className="rounded-md border border-border bg-obsidian px-2.5 py-1.5 text-xs text-zinc-200"
              >
                <option value="">All Scanners</option>
                <option value="semgrep">semgrep</option>
                <option value="gitleaks">gitleaks</option>
                <option value="trivy">trivy</option>
              </select>
            </div>
          </div>

          <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="max-h-96 divide-y divide-border overflow-y-auto rounded border border-border bg-obsidian">
              {findings.length === 0 ? (
                <p className="p-4 text-xs text-zinc-500">
                  No findings match the current filters.
                </p>
              ) : (
                findings.map((f) => (
                  <button
                    key={f.finding_id}
                    type="button"
                    onClick={() => setSelectedFinding(f)}
                    className={`flex w-full items-start justify-between gap-3 p-3 text-left transition-colors hover:bg-surface ${
                      selectedFinding?.finding_id === f.finding_id
                        ? 'bg-surface'
                        : ''
                    }`}
                  >
                    <div>
                      <p className="text-xs font-medium text-zinc-100">
                        {f.title}
                      </p>
                      <p className="mt-0.5 font-mono text-[11px] text-zinc-500">
                        {f.scanner} · {f.file_path ?? f.dependency_name ?? 'N/A'}
                      </p>
                    </div>
                    <Badge
                      variant={
                        f.severity === 'Critical' || f.severity === 'High'
                          ? 'danger'
                          : f.severity === 'Medium'
                          ? 'warning'
                          : 'neutral'
                      }
                    >
                      {f.severity}
                    </Badge>
                  </button>
                ))
              )}
            </div>

            <div className="rounded border border-border bg-obsidian p-4 text-xs">
              {selectedFinding ? (
                <div className="space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <h3 className="text-sm font-semibold text-zinc-100">
                      {selectedFinding.title}
                    </h3>
                    <Badge variant="neutral">
                      {selectedFinding.validation_status}
                    </Badge>
                  </div>
                  <p className="text-zinc-300">{selectedFinding.description}</p>
                  <div className="space-y-1 font-mono text-[11px] text-zinc-400">
                    <p>
                      Location: {selectedFinding.file_path ?? 'N/A'}
                      {selectedFinding.start_line
                        ? `:${selectedFinding.start_line}`
                        : ''}
                    </p>
                    {selectedFinding.cwe_ids.length > 0 && (
                      <p>CWE: {selectedFinding.cwe_ids.join(', ')}</p>
                    )}
                    {selectedFinding.cve_ids.length > 0 && (
                      <p>CVE: {selectedFinding.cve_ids.join(', ')}</p>
                    )}
                  </div>
                  {selectedFinding.evidence && (
                    <div>
                      <p className="font-medium text-zinc-400">Evidence</p>
                      <pre className="mt-1 overflow-x-auto rounded bg-charcoal p-2 font-mono text-[11px] text-zinc-300">
                        {selectedFinding.evidence}
                      </pre>
                    </div>
                  )}
                  {selectedFinding.remediation && (
                    <div>
                      <p className="font-medium text-zinc-400">Remediation</p>
                      <p className="mt-1 text-zinc-300">
                        {selectedFinding.remediation}
                      </p>
                    </div>
                  )}
                  <div className="border-t border-border pt-3">
                    <p className="font-medium text-zinc-300">
                      External Vulnerability Intelligence ({intel.length})
                    </p>
                    {intel.length === 0 ? (
                      <p className="mt-1 text-zinc-500">
                        No external intelligence attached yet. Click "Enrich
                        Findings" above to query OSV.dev and NVD.
                      </p>
                    ) : (
                      <div className="mt-2 space-y-2.5">
                        {intel.map((item) => (
                          <div
                            key={item.intelligence_id}
                            className="rounded border border-border bg-charcoal p-2.5"
                          >
                            <div className="flex items-center justify-between">
                              <span className="font-mono font-medium text-emerald-400">
                                {item.vulnerability_id} ({item.source.toUpperCase()})
                              </span>
                              {item.cvss_score !== null &&
                                item.cvss_score !== undefined && (
                                  <Badge variant="warning">
                                    CVSS {item.cvss_version ?? '3.1'}:{' '}
                                    {item.cvss_score}
                                  </Badge>
                                )}
                            </div>
                            {item.description && (
                              <p className="mt-1 text-zinc-300">
                                {item.description}
                              </p>
                            )}
                            {item.fixed_versions.length > 0 && (
                              <p className="mt-1 font-mono text-[11px] text-zinc-400">
                                Fixed in: {item.fixed_versions.join(', ')}
                              </p>
                            )}
                            {item.source_url && (
                              <a
                                href={item.source_url}
                                target="_blank"
                                rel="noreferrer"
                                className="mt-1 inline-block text-[11px] text-accent hover:underline"
                              >
                                View {item.source.toUpperCase()} Advisory
                              </a>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              ) : (
                <p className="text-zinc-500">
                  Select a finding to inspect details.
                </p>
              )}
            </div>
          </div>
        </Card>
      </main>
    </>
  );
}
