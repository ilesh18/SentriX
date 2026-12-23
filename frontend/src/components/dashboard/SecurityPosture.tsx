import { Card } from '../common/Card';

const POSTURE_METRICS = [
  { label: 'Authentication & Access Control', score: 68 },
  { label: 'Secrets & Configuration Hygiene', score: 54 },
  { label: 'Input Validation & Injection', score: 79 },
  { label: 'Dependency & Supply Chain', score: 82 },
];

export function SecurityPosture() {
  return (
    <Card>
      <div className="flex items-center justify-between">
        <h2 className="text-sm font-semibold text-zinc-100">
          Security Posture Overview
        </h2>
        <span className="font-mono text-xs text-zinc-400">Sample Index</span>
      </div>

      <div className="mt-4 space-y-4">
        {POSTURE_METRICS.map((metric) => (
          <div key={metric.label}>
            <div className="flex items-center justify-between text-xs">
              <span className="text-zinc-300">{metric.label}</span>
              <span className="font-mono text-zinc-400">{metric.score}%</span>
            </div>
            <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-surface">
              <div
                className="h-full rounded-full bg-accent"
                style={{ width: `${metric.score}%` }}
              />
            </div>
          </div>
        ))}
      </div>
    </Card>
  );
}
