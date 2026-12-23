import { ReactNode } from 'react';

type BadgeVariant = 'neutral' | 'accent' | 'warning' | 'danger';

interface BadgeProps {
  children: ReactNode;
  variant?: BadgeVariant;
}

const VARIANT_CLASSES: Record<BadgeVariant, string> = {
  neutral: 'border-zinc-700 bg-zinc-800/70 text-zinc-300',
  accent: 'border-accent-muted bg-accent-subtle text-emerald-300',
  warning: 'border-amber-800/70 bg-amber-950/50 text-amber-300',
  danger: 'border-red-800/70 bg-red-950/50 text-red-300',
};

export function Badge({ children, variant = 'neutral' }: BadgeProps) {
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-medium ${VARIANT_CLASSES[variant]}`}
    >
      {children}
    </span>
  );
}
