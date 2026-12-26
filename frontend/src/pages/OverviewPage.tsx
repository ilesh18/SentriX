import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Cpu,
  Play,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { Header } from '../components/layout/Header';
import { Card } from '../components/common/Card';
import { Badge } from '../components/common/Badge';
import { StatCard } from '../components/common/StatCard';
import { apiService } from '../services/api';

const AGENTS = [
  { key: 'recon', label: 'Recon Agent', team: 'Red Team' },
  { key: 'attack', label: 'Attack Agent', team: 'Red Team' },
  { key: 'sentinel', label: 'Sentinel Agent', team: 'Blue Team' },
  { key: 'investigator', label: 'Investigator Agent', team: 'Blue Team' },
  { key: 'defender', label: 'Defender Agent', team: 'Blue Team' },
  { key: 'forensics', label: 'Forensics Agent', team: 'Blue Team' },
];

export function OverviewPage() {
  const [integrations, setIntegrations] = useState<
    Record<string, { connected: boolean; detail?: string }>
  >({});
  const [statusData, setStatusData] = useState<Awaited<
    ReturnType<typeof apiService.getCommandCentreStatus>
  > | null>(null);
  const [targetUrl, setTargetUrl] = useState('http://127.0.0.1:3000');
  const [authorized, setAuthorized] = useState(false);
  const [isRunning, setIsRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    try {
      const [cc, ints] = await Promise.all([
        apiService.getCommandCentreStatus(),
        apiService.getIntegrationsHealth(),
      ]);
      setStatusData(cc);
      setIntegrations(ints);
    } catch {
      // Backend offline handled gracefully
    }
  }, []);

  useEffect(() => {
    void loadAll();
    const timer = setInterval(() => void loadAll(), 15000);
    return () => clearInterval(timer);
  }, [loadAll]);

  async function handleRunSimulation() {
    setIsRunning(true);
    setError(null);
    try {
      await apiService.runSimulation({
        target_url: targetUrl,
        authorized,
        defender_approved: false,
      });
      await loadAll();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Simulation failed to start.'
      );
    } finally {
      setIsRunning(false);
    }
  }

  async function handleDefender(approve: boolean) {
    const simId = statusData?.latest_simulation?.simulation_id;
    if (!simId) return;
    await apiService.approveDefender(simId, approve);
    await loadAll();
  }

  const metrics = statusData?.system_metrics;
  const sim = statusData?.latest_simulation;
  const telemetry = statusData?.telemetry ?? [];

  return (
    <>
      <Header
        title="SENTRIX Command Centre"
        subtitle="Autonomous 6-agent Red/Blue simulation and live target telemetry"
      />
      <main className="flex-1 space-y-6 p-6">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <StatCard
            label="Host CPU"
            value={
              metrics?.available ? `${metrics.cpu_percent ?? 0}%` : 'Unavailable'
            }
            icon={Cpu}
            accent
          />
          <StatCard
            label="Host Memory"
            value={
              metrics?.available
                ? `${metrics.memory_percent ?? 0}%`
                : 'Unavailable'
            }
            icon={Activity}
            hint={
              metrics?.available
                ? `${metrics.memory_used_mb} / ${metrics.memory_total_mb} MB`
                : undefined
            }
          />
          <StatCard
            label="Telemetry Events"
            value={telemetry.length}
            icon={ShieldAlert}
            hint="Observed HTTP requests"
          />
          <StatCard
            label="Active Simulation"
            value={sim ? sim.simulation_id : 'None'}
            icon={ShieldCheck}
          />
        </div>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          <Card className="lg:col-span-2">
            <h2 className="text-sm font-semibold text-zinc-100">
              6-Agent Execution Status
            </h2>
            <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {AGENTS.map((agent) => {
                const st = sim?.agent_statuses?.[agent.key] ?? 'idle';
                return (
                  <div
                    key={agent.key}
                    className="rounded border border-border bg-obsidian p-3"
                  >
                    <p className="text-[10px] uppercase tracking-wider text-zinc-500">
                      {agent.team}
                    </p>
                    <p className="mt-0.5 text-xs font-medium text-zinc-100">
                      {agent.label}
                    </p>
                    <div className="mt-2">
                      <Badge
                        variant={
                          st === 'completed'
                            ? 'accent'
                            : st === 'blocked'
                              ? 'danger'
                              : 'neutral'
                        }
                      >
                        {st}
                      </Badge>
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="mt-5 flex flex-wrap items-center gap-3 border-t border-border pt-4">
              <input
                type="url"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                className="w-60 rounded-md border border-border bg-obsidian px-3 py-1.5 font-mono text-xs text-zinc-100"
              />
              <label className="flex items-center gap-2 text-xs text-zinc-300">
                <input
                  type="checkbox"
                  checked={authorized}
                  onChange={(e) => setAuthorized(e.target.checked)}
                  className="accent-emerald-600"
                />
                Authorized local target
              </label>
              <button
                type="button"
                onClick={() => void handleRunSimulation()}
                disabled={isRunning || !authorized}
                className="inline-flex items-center gap-1.5 rounded-md border border-accent-muted bg-accent-subtle px-3.5 py-1.5 text-xs font-medium text-emerald-200 disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5" />
                {isRunning ? 'Running...' : 'Run Simulation'}
              </button>
              {sim?.agent_statuses?.defender === 'awaiting_approval' && (
                <>
                  <button
                    type="button"
                    onClick={() => void handleDefender(true)}
                    className="rounded-md bg-accent px-3 py-1.5 text-xs font-medium text-zinc-950"
                  >
                    Approve Defence
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleDefender(false)}
                    className="rounded-md border border-border px-3 py-1.5 text-xs text-zinc-300"
                  >
                    Rollback
                  </button>
                </>
              )}
            </div>
            {error && <p className="mt-2 text-xs text-red-400">{error}</p>}
          </Card>

          <Card>
            <h2 className="text-sm font-semibold text-zinc-100">
              API Integrations
            </h2>
            <div className="mt-4 space-y-2.5 text-xs">
              {['groq', 'zap', 'nvd', 'virustotal'].map((name) => {
                const info = integrations[name];
                return (
                  <div
                    key={name}
                    className="flex items-center justify-between"
                  >
                    <span className="font-mono uppercase text-zinc-200">
                      {name}
                    </span>
                    <Badge variant={info?.connected ? 'accent' : 'neutral'}>
                      {info?.connected ? 'connected' : 'unavailable'}
                    </Badge>
                  </div>
                );
              })}
            </div>
          </Card>
        </div>

        <Card>
          <h2 className="text-sm font-semibold text-zinc-100">
            Reconnaissance Attack Surface
          </h2>
          {sim?.recon_report ? (
            <div className="mt-3 space-y-2 text-xs">
              <div className="flex flex-wrap gap-4 text-zinc-300">
                <span>
                  Target Available:{' '}
                  <strong className="text-zinc-100">
                    {sim.recon_report.target_available ? 'Yes' : 'No'}
                  </strong>
                </span>
                <span>
                  Discovered Endpoints:{' '}
                  <strong className="font-mono text-zinc-100">
                    {sim.recon_report.endpoints?.length ?? 0}
                  </strong>
                </span>
                <span>
                  Technologies:{' '}
                  <strong className="text-zinc-100">
                    {sim.recon_report.technologies?.length
                      ? sim.recon_report.technologies.map((t) => t.name).join(', ')
                      : 'None detected'}
                  </strong>
                </span>
              </div>
              {sim.recon_report.errors && sim.recon_report.errors.length > 0 && (
                <p className="font-mono text-[11px] text-amber-300">
                  Notices: {sim.recon_report.errors[0]}
                </p>
              )}
            </div>
          ) : (
            <p className="mt-3 text-xs text-zinc-500">
              No reconnaissance data collected yet.
            </p>
          )}
        </Card>

        <Card>
          <h2 className="text-sm font-semibold text-zinc-100">
            Attack Agent Validation Findings ({sim?.attack_results?.length ?? 0})
          </h2>
          {sim?.attack_results && sim.attack_results.length > 0 ? (
            <div className="mt-3 space-y-2 text-xs">
              {sim.attack_results.map((f) => (
                <div
                  key={f.finding_id}
                  className="flex items-start justify-between gap-3 rounded border border-border bg-obsidian p-2.5"
                >
                  <div>
                    <p className="font-medium text-zinc-100">{f.title}</p>
                    <p className="mt-0.5 font-mono text-[11px] text-zinc-400">
                      {f.endpoint} · {f.evidence}
                    </p>
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    <Badge variant="neutral">{f.validation_status}</Badge>
                    <Badge
                      variant={
                        f.severity === 'High' || f.severity === 'Critical'
                          ? 'danger'
                          : f.severity === 'Medium'
                            ? 'warning'
                            : 'neutral'
                      }
                    >
                      {f.severity}
                    </Badge>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p className="mt-3 text-xs text-zinc-500">
              No validation findings recorded yet.
            </p>
          )}
        </Card>

        <Card>
          <h2 className="text-sm font-semibold text-zinc-100">
            Sentinel Monitoring & Alerts ({sim?.sentinel_alerts?.length ?? 0})
          </h2>
          {sim?.sentinel_alerts && sim.sentinel_alerts.length > 0 ? (
            <div className="mt-3 space-y-2 text-xs">
              {sim.sentinel_alerts.map((a) => (
                <div
                  key={a.alert_id}
                  className="flex items-start justify-between gap-3 rounded border border-border bg-obsidian p-2.5"
                >
                  <div>
                    <p className="font-medium text-zinc-100">{a.title}</p>
                    <p className="mt-0.5 font-mono text-[11px] text-zinc-400">
                      Rule: {a.detection_rule} · {a.endpoint} · Confidence:{' '}
                      {Math.round(a.confidence * 100)}%
                    </p>
                  </div>
                  <Badge
                    variant={
                      a.severity === 'High' || a.severity === 'Critical'
                        ? 'danger'
                        : a.severity === 'Medium'
                          ? 'warning'
                          : 'neutral'
                    }
                  >
                    {a.severity}
                  </Badge>
                </div>
              ))}
            </div>
          ) : (
            <p className="mt-3 text-xs text-zinc-500">
              No suspicious telemetry alerts detected yet.
            </p>
          )}
        </Card>

        <Card>
          <h2 className="text-sm font-semibold text-zinc-100">
            Incident Investigation ({sim?.investigation_report?.total_incidents ?? 0})
          </h2>
          {sim?.investigation_report?.incidents &&
            sim.investigation_report.incidents.length > 0 ? (
            <div className="mt-3 space-y-2 text-xs">
              {sim.investigation_report.incidents.map((inc) => (
                <div
                  key={inc.incident_id}
                  className="rounded border border-border bg-obsidian p-3"
                >
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <p className="font-medium text-zinc-100">{inc.title}</p>
                      <p className="mt-0.5 text-zinc-400">{inc.root_cause}</p>
                      <p className="mt-1 font-mono text-[11px] text-zinc-500">
                        Category: {inc.category} · Alerts:{' '}
                        {inc.correlated_alert_count} · Confidence:{' '}
                        {Math.round(inc.confidence * 100)}%
                      </p>
                    </div>
                    <Badge
                      variant={
                        inc.severity === 'High' || inc.severity === 'Critical'
                          ? 'danger'
                          : inc.severity === 'Medium'
                            ? 'warning'
                            : 'neutral'
                      }
                    >
                      {inc.severity}
                    </Badge>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p className="mt-3 text-xs text-zinc-500">
              No correlated incidents investigated yet.
            </p>
          )}
        </Card>

        <Card>
          <h2 className="text-sm font-semibold text-zinc-100">
            Defence Operations ({sim?.defender_outcome?.actions?.length ?? 0})
          </h2>
          {sim?.defender_outcome?.actions &&
            sim.defender_outcome.actions.length > 0 ? (
            <div className="mt-3 space-y-2 text-xs">
              {sim.defender_outcome.actions.map((act) => (
                <div
                  key={act.action_id}
                  className="flex items-start justify-between gap-3 rounded border border-border bg-obsidian p-2.5"
                >
                  <div>
                    <p className="font-mono font-medium text-zinc-100">
                      {act.action_type} → {act.target_endpoint}
                    </p>
                    <p className="mt-0.5 text-zinc-400">{act.reason}</p>
                    {act.error && (
                      <p className="mt-0.5 font-mono text-[11px] text-amber-300">
                        {act.error}
                      </p>
                    )}
                  </div>
                  <Badge
                    variant={
                      act.verification_status === 'APPLIED_AND_VERIFIED'
                        ? 'accent'
                        : act.verification_status === 'FAILED'
                          ? 'danger'
                          : 'neutral'
                    }
                  >
                    {act.verification_status}
                  </Badge>
                </div>
              ))}
            </div>
          ) : (
            <p className="mt-3 text-xs text-zinc-500">
              No defensive actions proposed yet.
            </p>
          )}
        </Card>

        <Card>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-sm font-semibold text-zinc-100">
              Digital Forensics & Reports
            </h2>
            {sim?.forensics_report && (
              <div className="flex items-center gap-2">
                <a
                  href={apiService.getForensicReportUrl(sim.simulation_id, 'json')}
                  target="_blank"
                  rel="noreferrer"
                  className="rounded border border-border bg-surface px-2.5 py-1 text-xs text-zinc-200 hover:border-zinc-600"
                >
                  JSON Report
                </a>
                <a
                  href={apiService.getForensicReportUrl(sim.simulation_id, 'markdown')}
                  target="_blank"
                  rel="noreferrer"
                  className="rounded border border-border bg-surface px-2.5 py-1 text-xs text-zinc-200 hover:border-zinc-600"
                >
                  Markdown Report
                </a>
              </div>
            )}
          </div>
          {sim?.forensics_report ? (
            <div className="mt-3 flex flex-wrap gap-4 text-xs text-zinc-300">
              <span>
                Evidence Records:{' '}
                <strong className="font-mono text-zinc-100">
                  {sim.forensics_report.evidence_count ?? 0}
                </strong>
              </span>
              <span>
                SHA-256 Integrity:{' '}
                <Badge
                  variant={
                    sim.forensics_report.integrity_verified ? 'accent' : 'danger'
                  }
                >
                  {sim.forensics_report.integrity_verified
                    ? 'Verified'
                    : 'Unverified'}
                </Badge>
              </span>
              <span>
                Status:{' '}
                <strong className="text-zinc-100">
                  {sim.forensics_report.report_status ?? 'completed'}
                </strong>
              </span>
            </div>
          ) : (
            <p className="mt-3 text-xs text-zinc-500">
              No forensic report generated yet.
            </p>
          )}
        </Card>

        <Card>
          <h2 className="text-sm font-semibold text-zinc-100">
            Incident Timeline
          </h2>
          {sim?.timeline && sim.timeline.length > 0 ? (
            <div className="mt-3 space-y-2 font-mono text-xs">
              {sim.timeline.map((item, idx) => (
                <div
                  key={`${item.ts}-${idx}`}
                  className="flex items-center gap-3 text-zinc-300"
                >
                  <span className="text-zinc-500">{item.ts}</span>
                  <Badge variant="neutral">{item.agent}</Badge>
                  <span>{item.event}</span>
                </div>
              ))}
            </div>
          ) : (
            <p className="mt-3 text-xs text-zinc-500">
              No simulation timeline recorded yet.
            </p>
          )}
        </Card>
      </main>
    </>
  );
}
