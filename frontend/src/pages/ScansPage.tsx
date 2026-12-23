import { Header } from '../components/layout/Header';
import { Card } from '../components/common/Card';
import { Badge } from '../components/common/Badge';
import { SampleDataBanner } from '../components/common/SampleDataBanner';
import { SAMPLE_SCANS } from '../lib/sampleData';

export function ScansPage() {
  return (
    <>
      <Header
        title="Security Scans"
        subtitle="Autonomous assessment history and vulnerability summaries"
      />
      <main className="flex-1 space-y-6 p-6">
        <SampleDataBanner />

        <Card>
          <h2 className="text-sm font-semibold text-zinc-100">Scan History</h2>
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-border text-xs uppercase tracking-wider text-zinc-500">
                  <th className="pb-3 font-medium">Scan ID</th>
                  <th className="pb-3 font-medium">Project</th>
                  <th className="pb-3 font-medium">Status</th>
                  <th className="pb-3 font-medium">Findings (C / H / M / L)</th>
                  <th className="pb-3 font-medium">Started</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {SAMPLE_SCANS.map((scan) => (
                  <tr key={scan.id}>
                    <td className="py-3.5 font-mono text-xs text-zinc-300">
                      {scan.id}
                    </td>
                    <td className="py-3.5 font-mono text-xs text-zinc-100">
                      {scan.project_name}
                    </td>
                    <td className="py-3.5">
                      <Badge variant="accent">{scan.status}</Badge>
                    </td>
                    <td className="py-3.5 font-mono text-xs text-zinc-300">
                      <span className="text-red-400">
                        {scan.summary.critical}
                      </span>{' '}
                      /{' '}
                      <span className="text-amber-400">
                        {scan.summary.high}
                      </span>{' '}
                      / <span>{scan.summary.medium}</span> /{' '}
                      <span className="text-zinc-500">{scan.summary.low}</span>
                    </td>
                    <td className="py-3.5 font-mono text-xs text-zinc-400">
                      {new Date(scan.started_at).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        <Card>
          <h2 className="text-sm font-semibold text-zinc-100">
            Scan Details & Agent Trace
          </h2>
          <p className="mt-2 text-xs leading-relaxed text-zinc-400">
            Detailed multi-agent reasoning traces, validated exploit proofs, and
            generated security patches will appear here once the LangGraph
            orchestration engine is connected.
          </p>
        </Card>
      </main>
    </>
  );
}
