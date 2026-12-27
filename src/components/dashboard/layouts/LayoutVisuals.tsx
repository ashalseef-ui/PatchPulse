import {
  AlignLeft,
  Columns2,
  Grid2x2,
  LayoutDashboard,
} from 'lucide-react';
import type { WorkspaceViewMode } from './layoutMetrics.ts';

const WORKSPACE_VIEW_OPTIONS: Array<{
  id: WorkspaceViewMode;
  label: string;
  Icon: typeof LayoutDashboard;
}> = [
  { id: 'classic', label: 'Classic', Icon: LayoutDashboard },
  { id: 'split-inspector', label: 'Split', Icon: Columns2 },
  { id: 'fleet-map', label: 'Map', Icon: Grid2x2 },
  { id: 'swiss-editorial', label: 'Swiss', Icon: AlignLeft },
];

export function WorkspaceModeBar({
  mode,
  onChange,
}: {
  mode: WorkspaceViewMode;
  onChange: (next: WorkspaceViewMode) => void;
}) {
  return (
    <div
      role="tablist"
      aria-label="Overview layout style"
      className="inline-flex items-center gap-0.5 p-1 rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface-muted)] overflow-x-auto max-w-full"
    >
      {WORKSPACE_VIEW_OPTIONS.map(({ id, label, Icon }) => {
        const active = mode === id;
        return (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onChange(id)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[11px] font-semibold whitespace-nowrap shrink-0 transition-all ${
              active
                ? 'bg-[var(--pp-surface-elevated)] text-[var(--pp-text)] shadow-sm border border-[var(--pp-border)]'
                : 'text-[var(--pp-text-muted)] hover:text-[var(--pp-text)] border border-transparent'
            }`}
          >
            <Icon className="w-3 h-3 shrink-0" style={active ? { color: 'var(--nw-accent-text)' } : undefined} />
            <span>{label}</span>
          </button>
        );
      })}
    </div>
  );
}

export function LiveComplianceRing({
  value,
  size = 112,
  stroke = 10,
  label,
}: {
  value: number;
  size?: number;
  stroke?: number;
  label?: string;
}) {
  const clamped = Math.max(0, Math.min(100, Math.round(value)));
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const offset = c * (1 - clamped / 100);
  const gradId = `pp-live-ring-${size}`;

  return (
    <div className="relative inline-flex items-center justify-center shrink-0" style={{ width: size, height: size }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="-rotate-90">
        <defs>
          <linearGradient id={gradId} x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="var(--nw-accent)" />
            <stop offset="100%" stopColor="var(--pp-chart-secondary)" />
          </linearGradient>
        </defs>
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke="var(--pp-chart-track)"
          strokeWidth={stroke}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={`url(#${gradId})`}
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={c}
          strokeDashoffset={offset}
          style={{ transition: 'stroke-dashoffset 520ms cubic-bezier(0.16, 1, 0.3, 1)' }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
        <span
          className="font-display font-bold tabular-nums leading-none text-[var(--pp-text)]"
          style={{ fontSize: Math.round(size * 0.24) }}
        >
          {clamped}%
        </span>
        {label && (
          <span className="mt-1 text-[10px] font-medium text-[var(--pp-text-muted)]">
            {label}
          </span>
        )}
      </div>
    </div>
  );
}

export function LiveBarSparkline({
  points,
}: {
  points: Array<{ label: string; value: number }>;
}) {
  const recent = points.slice(-14);
  if (recent.length === 0) return null;
  const max = Math.max(100, ...recent.map((p) => p.value));

  return (
    <div className="space-y-1.5">
      <div className="h-14 flex items-end gap-1.5">
        {recent.map((p, idx) => {
          const isLast = idx === recent.length - 1;
          const hPct = Math.max(12, Math.round((p.value / max) * 100));
          return (
            <div
              key={`${p.label}-${idx}`}
              title={`${p.label}: ${Math.round(p.value)}%`}
              className="flex-1 rounded-[2px] transition-all"
              style={{
                height: `${hPct}%`,
                backgroundColor: isLast ? 'var(--nw-accent)' : 'var(--pp-text)',
                opacity: isLast ? 1 : 0.78,
              }}
            />
          );
        })}
      </div>
      <div className="flex items-center justify-between text-[10px] text-[var(--pp-text-muted)]">
        <span>Last {recent.length} days</span>
        <span className="h-2 w-2 rounded-full" style={{ backgroundColor: 'var(--nw-accent)' }} />
      </div>
    </div>
  );
}
