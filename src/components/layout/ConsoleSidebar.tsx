import {
  GitBranch,
  HardDrive,
  KeyRound,
  PackageCheck,
  ScrollText,
  Settings,
  X,
} from 'lucide-react';
import type React from 'react';
import { APP_VERSION } from '../../../shared/buildInfo.ts';
import { useSwipeToClose } from '../../hooks/useTabSwipe.ts';
import type { NavView } from '../../types/nav.ts';
import { BrandLogo } from '../ui/BrandLogo.tsx';

export type PrimaryView =
  | 'assets'
  | 'updates'
  | 'deployments'
  | 'logs-audit'
  | 'settings';

export const PRIMARY_NAV: Array<{
  id: PrimaryView;
  label: string;
  Icon: React.ComponentType<{ className?: string }>;
  group: 'core' | 'system';
}> = [
  { id: 'assets', label: 'Endpoints', Icon: HardDrive, group: 'core' },
  { id: 'updates', label: 'Patches', Icon: PackageCheck, group: 'core' },
  { id: 'deployments', label: 'Deployments', Icon: GitBranch, group: 'core' },
  { id: 'logs-audit', label: 'Logs & Audit', Icon: ScrollText, group: 'system' },
  { id: 'settings', label: 'Settings', Icon: Settings, group: 'system' },
];

export function ConsoleSidebar({
  activeView,
  failedDeploymentsCount,
  workspaceName,
  credentialsPending = false,
  mobileNavOpen,
  onCloseMobileNav,
  onNavigate,
  onOpenCredentials,
}: {
  activeView: PrimaryView;
  failedDeploymentsCount: number;
  workspaceName: string;
  credentialsPending?: boolean;
  mobileNavOpen: boolean;
  onCloseMobileNav: () => void;
  onNavigate: (view: NavView) => void;
  onOpenCredentials?: () => void;
}) {
  const coreNav = PRIMARY_NAV.filter((n) => n.group === 'core');
  const systemNav = PRIMARY_NAV.filter((n) => n.group === 'system');
  const sidebarSwipeRef = useSwipeToClose({
    enabled: mobileNavOpen,
    direction: 'left',
    onClose: onCloseMobileNav,
  });

  const renderNavItem = (item: (typeof PRIMARY_NAV)[number]) => {
    const isActive = activeView === item.id;
    const badgeCount = item.id === 'deployments' ? failedDeploymentsCount : 0;
    return (
      <button
        key={item.id}
        type="button"
        onClick={() => onNavigate(item.id)}
        aria-current={isActive ? 'page' : undefined}
        aria-label={item.label}
        style={{
          paddingTop: 'var(--pp-nav-py)',
          paddingBottom: 'var(--pp-nav-py)',
          ...(isActive
            ? {
                backgroundColor: 'var(--pp-accent-soft)',
                color: 'var(--pp-text)',
                borderColor: 'var(--pp-accent-border)',
              }
            : undefined),
        }}
        className={`relative w-full flex items-center justify-between px-3 rounded-md border border-transparent text-sm font-medium transition-colors whitespace-nowrap ${
          isActive
            ? ''
            : 'text-[var(--pp-text-secondary)] hover:bg-[var(--pp-surface-hover)] hover:text-[var(--pp-text)]'
        }`}
      >
        <span className="flex items-center gap-2.5">
          <span
            aria-hidden="true"
            className="inline-flex shrink-0"
            style={{ color: isActive ? 'var(--pp-accent-text)' : 'var(--pp-text-muted)' }}
          >
            <item.Icon className="w-4 h-4 shrink-0" />
          </span>
          <span>{item.label}</span>
        </span>
        {badgeCount > 0 && (
          <span className="font-mono text-[11px] tabular-nums text-red-500 font-semibold">
            {badgeCount}
          </span>
        )}
      </button>
    );
  };

  return (
    <>
      {mobileNavOpen && (
        <div
          aria-hidden="true"
          onClick={onCloseMobileNav}
          className="fixed inset-0 z-40 lg:hidden"
          style={{ backgroundColor: 'var(--pp-backdrop)' }}
        />
      )}

      <aside
        ref={sidebarSwipeRef}
        className={`fixed inset-y-0 left-0 z-50 w-56 lg:sticky lg:top-16 lg:h-[calc(100vh-4rem)] lg:inset-y-auto lg:z-20 lg:translate-x-0 border-r border-[var(--pp-border)] bg-[var(--pp-surface)] flex flex-col transition-transform duration-200 shrink-0 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="lg:hidden h-16 px-4 border-b border-[var(--pp-border-subtle)] flex items-center justify-between shrink-0">
          <button
            type="button"
            onClick={() => onNavigate('assets')}
            aria-label="PatchPulse home"
            className="flex items-center text-left whitespace-nowrap shrink-0"
          >
            <BrandLogo size="sm" />
          </button>
          <button
            type="button"
            onClick={onCloseMobileNav}
            aria-label="Close navigation"
            className="p-1.5 rounded text-[var(--pp-text-muted)] hover:bg-[var(--pp-surface-hover)]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav aria-label="Main navigation" className="flex-1 overflow-y-auto py-3 px-3 space-y-3">
          <div className="space-y-0.5">{coreNav.map(renderNavItem)}</div>
          <div className="space-y-0.5 pt-3 border-t border-[var(--pp-border-subtle)]">
            {systemNav.map(renderNavItem)}
          </div>
        </nav>

        {credentialsPending && onOpenCredentials && (
          <div className="px-3 pb-2">
            <button
              type="button"
              onClick={onOpenCredentials}
              aria-label="Credentials pending — add credential"
              title="Credentials pending: scans stay blocked until a credential is saved. Click to add."
              className="w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-md border border-amber-500/30 bg-amber-500/10 text-amber-600 hover:bg-amber-500/15 text-[11px] font-medium transition-colors"
            >
              <span className="flex items-center gap-1.5 min-w-0">
                <KeyRound className="w-3.5 h-3.5 shrink-0" />
                <span className="truncate">Creds pending</span>
              </span>
              <span className="text-[10px] font-semibold shrink-0">Add</span>
            </button>
          </div>
        )}

        <div className="px-3.5 py-2.5 border-t border-[var(--pp-border-subtle)] text-xs text-[var(--pp-text-muted)]">
          <div className="font-medium text-[var(--pp-text)] truncate">{workspaceName}</div>
          <div className="font-mono text-[10px] text-[var(--pp-text-muted)] mt-0.5">
            PatchPulse {APP_VERSION}
          </div>
        </div>
      </aside>
    </>
  );
}
