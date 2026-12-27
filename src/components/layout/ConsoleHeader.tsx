import { BookOpen, KeyRound, Menu, SlidersHorizontal } from 'lucide-react';
import type { WorkspacePayload } from '../../api.ts';
import type { NavView } from '../../types/nav.ts';
import { BrandLogo } from '../ui/BrandLogo.tsx';
import { getSetupSteps, type WizardStepId } from '../wizard/wizardStepsMeta.ts';

export function ConsoleHeader({
  title,
  workspace,
  policyConfirmed,
  credentialsPending = false,
  mobileNavOpen = false,
  onNavigate,
  onOpenMobileNav,
  onOpenSetupWizard,
  onOpenTutorial,
  onOpenCredentials,
}: {
  title: string;
  workspace: WorkspacePayload;
  policyConfirmed: boolean;
  credentialsPending?: boolean;
  mobileNavOpen?: boolean;
  onNavigate: (view: NavView) => void;
  onOpenMobileNav: () => void;
  onOpenSetupWizard: (step: WizardStepId) => void;
  onOpenTutorial: () => void;
  onOpenCredentials?: () => void;
}) {
  const steps = getSetupSteps(workspace, policyConfirmed);
  const done = steps.filter((s) => s.complete).length;
  const incomplete = steps.some((s) => !s.optional && !s.complete);

  return (
    <header className="sticky top-0 z-30 h-16 border-b pp-header px-3 lg:px-5 flex items-center justify-between gap-3 shrink-0">
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileNav}
          aria-label="Open navigation menu"
          aria-expanded={mobileNavOpen}
          className="lg:hidden p-2 -ml-2 rounded-md text-[var(--pp-text-secondary)] hover:bg-[var(--pp-surface-hover)]"
        >
          <Menu className="w-5 h-5" />
        </button>

        <button
          type="button"
          onClick={() => onNavigate('assets')}
          aria-label="PatchPulse home"
          className="inline-flex items-center whitespace-nowrap shrink-0 pr-3 sm:border-r sm:border-[var(--pp-border)]"
        >
          <BrandLogo size="md" showSubtitle />
        </button>

        <h1 className="hidden sm:block font-display text-sm font-semibold text-[var(--pp-text-secondary)] truncate whitespace-nowrap">
          {title}
        </h1>
      </div>

      <div className="flex items-center gap-1 sm:gap-1.5 shrink-0">
        {credentialsPending && onOpenCredentials && (
          <button
            type="button"
            onClick={onOpenCredentials}
            aria-label="Credentials pending — add credential"
            title="Credentials pending: scans stay blocked until a credential is saved. Click to add."
            className="inline-flex lg:hidden items-center gap-1 px-2 py-1.5 text-[11px] font-medium rounded-md text-amber-600 hover:bg-[var(--pp-surface-hover)] whitespace-nowrap shrink-0 transition-colors"
          >
            <KeyRound className="w-3.5 h-3.5 shrink-0" />
            <span className="hidden md:inline">Creds pending</span>
          </button>
        )}

        <button
          type="button"
          onClick={() => {
            const next = steps.find((s) => !s.complete)?.id || 'policy';
            onOpenSetupWizard(next);
          }}
          aria-label="Open startup setup wizard"
          className="inline-flex items-center gap-1.5 px-2 py-1.5 text-xs font-medium rounded-md text-[var(--pp-text-muted)] hover:text-[var(--pp-text)] hover:bg-[var(--pp-surface-hover)] whitespace-nowrap shrink-0 transition-colors"
        >
          <SlidersHorizontal className="w-3.5 h-3.5 shrink-0" style={{ color: 'var(--pp-accent-text)' }} />
          <span className="hidden sm:inline">Setup</span>
          {incomplete && (
            <span className="font-mono text-[11px] font-semibold tabular-nums" style={{ color: 'var(--pp-accent-text)' }}>
              {done}/{steps.length}
            </span>
          )}
        </button>

        <button
          type="button"
          onClick={onOpenTutorial}
          aria-label="Open workflow guide"
          title="Workflow Guide"
          className="inline-flex items-center gap-1.5 px-2 py-1.5 text-xs font-medium rounded-md text-[var(--pp-text-muted)] hover:text-[var(--pp-text)] hover:bg-[var(--pp-surface-hover)] whitespace-nowrap shrink-0 transition-colors"
        >
          <BookOpen className="w-3.5 h-3.5 shrink-0" />
          <span className="hidden xl:inline">Guide</span>
        </button>
      </div>
    </header>
  );
}
