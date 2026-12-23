import { Info } from 'lucide-react';

export function SampleDataBanner() {
  return (
    <div className="flex items-center gap-2.5 rounded-md border border-border bg-surface px-3.5 py-2 text-xs text-zinc-400">
      <Info className="h-4 w-4 shrink-0 text-accent" />
      <span>
        <strong className="font-medium text-zinc-200">Sample Data Mode:</strong>{' '}
        Metrics and records shown below are clearly labelled sample data for
        initial UI development, not live security scan results.
      </span>
    </div>
  );
}
