import { LucideIcon } from 'lucide-react';
import { Card } from './Card';

interface StatCardProps {
  label: string;
  value: string | number;
  icon: LucideIcon;
  hint?: string;
  accent?: boolean;
}

export function StatCard({
  label,
  value,
  icon: Icon,
  hint,
  accent = false,
}: StatCardProps) {
  return (
    <Card>
      <div className="flex items-start justify-between">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-zinc-400">
            {label}
          </p>
          <p className="mt-2 font-mono text-2xl font-semibold text-zinc-100">
            {value}
          </p>
          {hint && <p className="mt-1 text-xs text-zinc-500">{hint}</p>}
        </div>
        <div
          className={`rounded-md border p-2 ${
            accent
              ? 'border-accent-muted bg-accent-subtle text-emerald-400'
              : 'border-border bg-surface text-zinc-400'
          }`}
        >
          <Icon className="h-4 w-4" />
        </div>
      </div>
    </Card>
  );
}
