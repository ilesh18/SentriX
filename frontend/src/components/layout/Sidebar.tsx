import { NavLink } from 'react-router-dom';
import {
  FolderGit2,
  LayoutDashboard,
  ScanSearch,
  Settings,
  Shield,
} from 'lucide-react';

const NAV_ITEMS = [
  { to: '/', label: 'Overview', icon: LayoutDashboard },
  { to: '/projects', label: 'Projects', icon: FolderGit2 },
  { to: '/scans', label: 'Security Scans', icon: ScanSearch },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export function Sidebar() {
  return (
    <aside className="flex w-60 shrink-0 flex-col border-r border-border bg-charcoal">
      <div className="flex h-14 items-center gap-2.5 border-b border-border px-5">
        <div className="flex h-7 w-7 items-center justify-center rounded border border-accent-muted bg-accent-subtle text-emerald-400">
          <Shield className="h-4 w-4" />
        </div>
        <div>
          <span className="font-mono text-sm font-semibold tracking-wider text-zinc-100">
            SENTRIX
          </span>
          <span className="ml-1.5 text-[10px] font-medium uppercase tracking-widest text-zinc-500">
            v0.1
          </span>
        </div>
      </div>

      <nav className="flex-1 space-y-1 p-3">
        {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
          <NavLink
            key={to}
            to={to}
            end={to === '/'}
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors ${
                isActive
                  ? 'border border-accent-muted/60 bg-accent-subtle/60 text-zinc-100'
                  : 'border border-transparent text-zinc-400 hover:bg-surface hover:text-zinc-200'
              }`
            }
          >
            <Icon className="h-4 w-4 shrink-0" />
            <span>{label}</span>
          </NavLink>
        ))}
      </nav>

      <div className="border-t border-border p-4">
        <p className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
          Autonomous Security
        </p>
        <p className="mt-0.5 text-xs text-zinc-400">
          Foundation Build
        </p>
      </div>
    </aside>
  );
}
