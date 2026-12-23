import { useBackendHealth } from '../../hooks/useBackendHealth';

interface HeaderProps {
  title: string;
  subtitle?: string;
}

export function Header({ title, subtitle }: HeaderProps) {
  const { isOnline, isChecking, health } = useBackendHealth();

  return (
    <header className="flex h-14 items-center justify-between border-b border-border bg-charcoal px-6">
      <div>
        <h1 className="text-sm font-semibold text-zinc-100">{title}</h1>
        {subtitle && <p className="text-xs text-zinc-400">{subtitle}</p>}
      </div>

      <div className="flex items-center gap-2 rounded-full border border-border bg-surface px-3 py-1 text-xs">
        <span
          className={`h-2 w-2 rounded-full ${
            isChecking
              ? 'bg-zinc-500'
              : isOnline
              ? 'bg-emerald-500'
              : 'bg-red-500'
          }`}
        />
        <span className="text-zinc-300">
          {isChecking
            ? 'Checking API...'
            : isOnline
            ? `API Online (${health?.environment ?? 'dev'})`
            : 'API Offline'}
        </span>
      </div>
    </header>
  );
}
