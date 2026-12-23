import { Card } from '../common/Card';
import { Badge } from '../common/Badge';
import { ActivityItem } from '../../types';

interface RecentActivityProps {
  items: ActivityItem[];
}

export function RecentActivity({ items }: RecentActivityProps) {
  return (
    <Card>
      <h2 className="text-sm font-semibold text-zinc-100">
        Recent Security Activity
      </h2>

      <div className="mt-4 divide-y divide-border">
        {items.map((item) => (
          <div
            key={item.id}
            className="flex items-start justify-between gap-4 py-3 first:pt-0 last:pb-0"
          >
            <div>
              <p className="text-sm text-zinc-200">{item.event}</p>
              <p className="mt-0.5 font-mono text-xs text-zinc-500">
                {item.target} · {item.timestamp}
              </p>
            </div>
            <Badge
              variant={
                item.severity === 'critical'
                  ? 'danger'
                  : item.severity === 'warning'
                  ? 'warning'
                  : 'neutral'
              }
            >
              {item.severity}
            </Badge>
          </div>
        ))}
      </div>
    </Card>
  );
}
