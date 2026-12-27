import { useCallback, useEffect, useRef, useState } from 'react';
import { api, type WorkspacePayload } from './api.ts';
import type { ActionCredentialChoice, ActionCredentialPromptRequest } from './components/credentials/ActionCredentialModal.tsx';
import type { NavView } from './types/nav.ts';
import { LiveActivityStrip } from './components/dashboard/LiveActivityStrip.tsx';
import { AppDrawersAndModals } from './components/layout/AppDrawersAndModals.tsx';
import { AppMainContent } from './components/layout/AppMainContent.tsx';
import { ConsoleHeader } from './components/layout/ConsoleHeader.tsx';
import { ConsoleSidebar, PRIMARY_NAV, type PrimaryView } from './components/layout/ConsoleSidebar.tsx';
import type { DownloadConfirmRequest } from './components/modals/ConfirmDownloadModal.tsx';
import type { LogsAuditTab } from './components/logs-audit/index.ts';
import type { SettingsTab } from './components/settings/SettingsView.tsx';
import type { WizardStepId } from './components/wizard/wizardStepsMeta.ts';
import { buildAppHandlers } from './utils/appActions.ts';

export type { PrimaryView };

export default function App() {
  const [workspace, setWorkspace] = useState<WorkspacePayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [activeView, setActiveView] = useState<PrimaryView>('assets');
  const [assetsTab, setAssetsTab] = useState<'inventory' | 'software' | 'domain' | 'cidr'>('inventory');
  const [updatesInitialTab, setUpdatesInitialTab] = useState<'risk' | 'sequence' | 'catalog' | 'installed' | 'repo' | 'compliance'>('risk');
  const [settingsTab, setSettingsTab] = useState<SettingsTab>('general');
  const [logsAuditTab, setLogsAuditTab] = useState<LogsAuditTab>('audit');
  const [tutorialModalOpen, setTutorialModalOpen] = useState(false);
  const [setupWizardOpen, setSetupWizardOpen] = useState(false);
  const [setupWizardStep, setSetupWizardStep] = useState<WizardStepId>('policy');
  const [wizardRunOnStartup, setWizardRunOnStartup] = useState(true);
  const [policyConfirmed, setPolicyConfirmed] = useState(false);
  const [wizardAutoCheckedTenantId, setWizardAutoCheckedTenantId] = useState<string | null>(null);
  const [viewFilterHint, setViewFilterHint] = useState<Record<string, string> | undefined>(undefined);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);
  const [selectedUpdateId, setSelectedUpdateId] = useState<string | null>(null);
  const [selectedDeploymentId, setSelectedDeploymentId] = useState<string | null>(null);
  const [schedulePreselectedUpdateId, setSchedulePreselectedUpdateId] = useState<string | null>(null);
  const [excludeTarget, setExcludeTarget] = useState<{ assetId: string; updateId: string } | null>(null);

  const [credPrompt, setCredPrompt] = useState<{
    request: ActionCredentialPromptRequest;
    resolve: (choice: ActionCredentialChoice | null) => void;
  } | null>(null);
  const [downloadConfirm, setDownloadConfirm] = useState<{
    request: DownloadConfirmRequest;
    resolve: (outcome: 'confirm' | 'cancel' | 'change-location') => void;
  } | null>(null);
  const [toast, setToast] = useState<{ message: string; isError: boolean } | null>(null);
  const credentialsReadyRef = useRef(false);
  const credReturnTargetRef = useRef<{
    view: PrimaryView;
    assetsTab: 'inventory' | 'software' | 'domain' | 'cidr';
    updatesTab: 'risk' | 'sequence' | 'catalog' | 'installed' | 'repo' | 'compliance';
  } | null>(null);

  useEffect(() => {
    const ready = Boolean(workspace?.credentialRefs.some((c) => c.secretPresent !== false));
    const wasReady = credentialsReadyRef.current;
    credentialsReadyRef.current = ready;
    if (ready && !wasReady && credReturnTargetRef.current) {
      const target = credReturnTargetRef.current;
      credReturnTargetRef.current = null;
      setActiveView(target.view);
      setAssetsTab(target.assetsTab);
      setUpdatesInitialTab(target.updatesTab);
      setToast({
        message: 'Credential saved — Credentials Pending cleared. Returned to your previous screen so you can run your scan.',
        isError: false,
      });
    }
  }, [workspace?.credentialRefs]);

  const promptForActionCredentials = useCallback(
    (request: ActionCredentialPromptRequest): Promise<ActionCredentialChoice | null> =>
      new Promise((resolve) => setCredPrompt({ request, resolve })),
    []
  );

  const resolveCredPrompt = useCallback((choice: ActionCredentialChoice | null) => {
    setCredPrompt((prev) => {
      if (prev) prev.resolve(choice);
      return null;
    });
  }, []);

  const promptForDownloadConfirm = useCallback(
    (request: DownloadConfirmRequest): Promise<'confirm' | 'cancel' | 'change-location'> =>
      new Promise((resolve) => setDownloadConfirm({ request, resolve })),
    []
  );

  const resolveDownloadConfirm = useCallback(
    (outcome: 'confirm' | 'cancel' | 'change-location') => {
      setDownloadConfirm((prev) => {
        if (prev) prev.resolve(outcome);
        return null;
      });
    },
    []
  );

  const notify = useCallback((message: string, isError = false) => {
    setToast({ message, isError });
    setTimeout(() => setToast((prev) => (prev?.message === message ? null : prev)), 5000);
  }, []);

  const refreshSeqRef = useRef(0);
  const lastRefreshAtRef = useRef(0);
  const isMountedRef = useRef(true);
  const [workspaceVersion, setWorkspaceVersion] = useState(0);

  useEffect(() => {
    isMountedRef.current = true;
    return () => {
      isMountedRef.current = false;
    };
  }, []);

  const refreshWorkspace = useCallback(async () => {
    const seq = ++refreshSeqRef.current;
    const next = await api.getWorkspace();
    if (!isMountedRef.current || seq !== refreshSeqRef.current) return;
    lastRefreshAtRef.current = Date.now();
    setWorkspace(next);
    setWorkspaceVersion((v) => v + 1);
  }, []);

  const hasWorkspace = Boolean(workspace);
  const refreshWorkspaceIfStale = useCallback(
    async (minIntervalMs = 1500) => {
      if (!hasWorkspace) return;
      if (Date.now() - lastRefreshAtRef.current < minIntervalMs) return;
      try {
        await refreshWorkspace();
      } catch {
        // Silent background refresh — keep current data visible if transient error occurs
      }
    },
    [hasWorkspace, refreshWorkspace]
  );

  useEffect(() => {
    if (!hasWorkspace) return;
    const handleVisibility = () => {
      if (document.visibilityState === 'visible') {
        void refreshWorkspaceIfStale(1500);
      }
    };
    const handleFocus = () => {
      void refreshWorkspaceIfStale(1500);
    };
    document.addEventListener('visibilitychange', handleVisibility);
    window.addEventListener('focus', handleFocus);
    return () => {
      document.removeEventListener('visibilitychange', handleVisibility);
      window.removeEventListener('focus', handleFocus);
    };
  }, [hasWorkspace, refreshWorkspaceIfStale]);

  const didMountNavRef = useRef(false);
  useEffect(() => {
    if (!hasWorkspace) return;
    if (!didMountNavRef.current) {
      didMountNavRef.current = true;
      return;
    }
    void refreshWorkspaceIfStale(800);
  }, [hasWorkspace, activeView, assetsTab, updatesInitialTab, logsAuditTab, settingsTab, refreshWorkspaceIfStale]);

  useEffect(() => {
    let mounted = true;
    (async () => {
      try {
        const ws = await api.getWorkspace();
        if (!mounted) return;
        lastRefreshAtRef.current = Date.now();
        setWorkspace(ws);
        setActiveView('assets');
      } catch (err) {
        if (mounted) setError(err instanceof Error ? err.message : 'Failed to initialize PatchPulse');
      } finally {
        if (mounted) setLoading(false);
      }
    })();
    return () => { mounted = false; };
  }, []);

  useEffect(() => {
    if (!workspace || wizardAutoCheckedTenantId === workspace.tenant.id) return;
    const tid = workspace.tenant.id;
    setWizardAutoCheckedTenantId(tid);
    let startupEnabled = true;
    let confirmed = false;
    try {
      startupEnabled = localStorage.getItem(`patchpulse_setup_startup_${tid}`) !== '0';
      confirmed = localStorage.getItem(`patchpulse_setup_policy_${tid}`) === '1';
      setWizardRunOnStartup(startupEnabled);
      setPolicyConfirmed(confirmed);
    } catch {
      startupEnabled = true;
    }
    if (startupEnabled && !workspace.wizardProgress?.completedAt) {
      const savedStep = workspace.wizardProgress?.lastStepId as string | undefined;
      const validSteps: WizardStepId[] = ['policy', 'credentials', 'discover'];
      setSetupWizardStep(
        savedStep && validSteps.includes(savedStep as WizardStepId)
          ? (savedStep as WizardStepId)
          : savedStep === 'launch'
            ? 'discover'
            : 'policy'
      );
      setSetupWizardOpen(true);
    }
  }, [workspace, wizardAutoCheckedTenantId]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (downloadConfirm) resolveDownloadConfirm('cancel');
      else if (credPrompt || setupWizardOpen) return;
      else if (tutorialModalOpen) setTutorialModalOpen(false);
      else if (excludeTarget) setExcludeTarget(null);
      else if (selectedDeploymentId) setSelectedDeploymentId(null);
      else if (selectedUpdateId) setSelectedUpdateId(null);
      else if (selectedAssetId) setSelectedAssetId(null);
      else if (mobileNavOpen) setMobileNavOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [downloadConfirm, resolveDownloadConfirm, credPrompt, setupWizardOpen, tutorialModalOpen, excludeTarget, selectedDeploymentId, selectedUpdateId, selectedAssetId, mobileNavOpen]);

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center p-4">
        <div className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-4 sm:p-5 w-full max-w-md space-y-2.5">
          <div className="text-sm font-semibold text-[var(--pp-text)]">Loading PatchPulse Console</div>
          <div className="h-2.5 bg-[var(--pp-surface-subtle)] rounded w-3/4" />
          <div className="h-2.5 bg-[var(--pp-surface-subtle)] rounded w-1/2" />
        </div>
      </div>
    );
  }

  if (error || !workspace) {
    return (
      <div className="min-h-screen flex items-center justify-center p-4">
        <div className="rounded-lg border border-red-300 bg-[var(--pp-surface)] p-4 sm:p-5 max-w-md space-y-2 text-sm">
          <div className="font-semibold text-red-500">Unable to load PatchPulse</div>
          <p className="text-[var(--pp-text-muted)]">{error || 'Workspace unavailable.'}</p>
        </div>
      </div>
    );
  }

  const isAdmin = true;
  const canOperate = true;
  const canApprove = true;
  const canManageExclusions = true;

  const selectedAsset = selectedAssetId ? workspace.assets.find((a) => a.id === selectedAssetId) ?? null : null;
  const selectedUpdate = selectedUpdateId ? workspace.updates.find((u) => u.id === selectedUpdateId) ?? null : null;
  const selectedDeployment = selectedDeploymentId ? workspace.deployments.find((d) => d.id === selectedDeploymentId) ?? null : null;

  const navigateTo = (view: NavView, filterHint?: Record<string, string>) => {
    setViewFilterHint(filterHint);
    if (view === 'domain-scan') {
      setActiveView('assets');
      setAssetsTab(filterHint?.tab === 'cidr' ? 'cidr' : 'domain');
    } else if (view === 'compliance') {
      setActiveView('updates');
      setUpdatesInitialTab('compliance');
    } else if (view === 'logs-audit' || view === 'reports') {
      setActiveView('logs-audit');
      const requestedTab = filterHint?.tab as LogsAuditTab | undefined;
      if (requestedTab && ['audit', 'activity', 'remote-pc'].includes(requestedTab)) {
        setLogsAuditTab(requestedTab);
      } else {
        setLogsAuditTab('audit');
      }
    } else if (view === 'credentials') {
      setActiveView('settings');
      setSettingsTab('credentials');
    } else if (view === 'tutorial') {
      setTutorialModalOpen(true);
    } else {
      if (view === 'assets') setAssetsTab('inventory');
      if (view === 'updates') setUpdatesInitialTab('risk');
      if (view === 'settings') setSettingsTab('general');
      setActiveView(view as PrimaryView);
    }
    setMobileNavOpen(false);
  };

  const h = buildAppHandlers({
    workspace,
    selectedAssetId,
    setSelectedAssetId,
    setSelectedUpdateId,
    setSelectedDeploymentId,
    setSchedulePreselectedUpdateId,
    setExcludeTarget,
    setPolicyConfirmed,
    navigateToUpdatesView: () => setActiveView('updates'),
    refreshWorkspace,
    notify,
    promptForActionCredentials,
    credentialsReadyRef,
  });

  const hasUsableCredentials = workspace.credentialRefs.some((c) => c.secretPresent !== false);

  const handleCollectRequiredPatchesWithConfirm = async (
    updateIds?: string[],
    categoryLabel?: string
  ) => {
    const title =
      categoryLabel?.trim() ||
      (updateIds?.length
        ? `${updateIds.length} Selected Patch${updateIds.length === 1 ? '' : 'es'}`
        : 'Required Windows Patches');
    if (!(await h.ensureCredentialsConfigured('Download Required Patches', title))) return;
    const decision = await promptForDownloadConfirm({
      title,
      categoryLabel,
      updateIds,
    });
    if (decision !== 'confirm') return;
    await h.runAndRefresh(async () => {
      window.setTimeout(() => {
        void import('./utils/activityStore.ts').then((m) => m.refreshActivitySnapshot());
      }, 120);
      const res = await api.collectRequiredPatches(updateIds, categoryLabel);
      void import('./utils/activityStore.ts').then((m) => m.refreshActivitySnapshot());
      const qCount = res.quarantinedIds?.length ?? 0;
      const failCount = res.downloadFailedIds?.length ?? 0;
      return {
        msg: `Windows patches: ${res.alreadyStagedCount} already in storage, ${res.downloadedCount} downloaded${res.createdFoldersCount > 0 ? `, ${res.createdFoldersCount} update folder(s) ready` : ''}${res.skippedLinuxCount ? `, ${res.skippedLinuxCount} Linux skipped` : ''}${qCount ? `, ${qCount} quarantined (hash mismatch)` : ''}${failCount ? `, ${failCount} failed after retry limit` : ''}, ${res.awaitingManualIds.length} awaiting file.`,
        err: failCount > 0 || qCount > 0,
      };
    }, 'Patch collection failed');
  };

  const handleCollectPatchFromUrlWithConfirm = async (payload: {
    url: string;
    updateId?: string | null;
    filename?: string;
    expectedSha256?: string;
  }): Promise<boolean> => {
    if (!(await h.ensureCredentialsConfigured('Download Patch from URL', payload.filename || payload.url))) return false;
    const matched = payload.updateId
      ? workspace.updates.find((u) => u.id === payload.updateId)
      : undefined;
    const decision = await promptForDownloadConfirm({
      title: payload.filename?.trim() || matched?.externalId || payload.url,
      url: payload.url,
      updateId: payload.updateId,
      filename: payload.filename,
    });
    if (decision === 'change-location') return true;
    if (decision !== 'confirm') return false;
    window.setTimeout(() => {
      void import('./utils/activityStore.ts').then((m) => m.refreshActivitySnapshot());
    }, 120);
    try {
      const res = await api.collectPatchFromUrl(payload);
      notify(`Downloaded & verified ${res.staged.filename} (SHA-256 ${res.staged.sha256.slice(0, 12)}…).`);
      return true;
    } finally {
      void import('./utils/activityStore.ts').then((m) => m.refreshActivitySnapshot());
      await refreshWorkspace();
    }
  };

  const activeNavTitle = PRIMARY_NAV.find((n) => n.id === activeView)?.label || 'Endpoints';

  const showCredentialsPending =
    (Boolean(workspace.wizardProgress?.credentialsPending) || !hasUsableCredentials) &&
    !(activeView === 'settings' && settingsTab === 'credentials');

  const openCredentialsFromReminder = () => {
    credReturnTargetRef.current = {
      view: activeView,
      assetsTab,
      updatesTab: updatesInitialTab,
    };
    navigateTo('credentials');
  };

  return (
    <div className="min-h-screen flex flex-col text-[var(--pp-text)]">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-[80] focus:rounded-md pp-accent-fill focus:px-3 focus:py-2 focus:text-xs focus:font-semibold focus:shadow-lg"
      >
        Skip to main content
      </a>

      <ConsoleHeader
        title={activeNavTitle}
        workspace={workspace}
        policyConfirmed={policyConfirmed}
        credentialsPending={showCredentialsPending}
        mobileNavOpen={mobileNavOpen}
        onNavigate={navigateTo}
        onOpenMobileNav={() => setMobileNavOpen(true)}
        onOpenSetupWizard={(step) => { setSetupWizardStep(step); setSetupWizardOpen(true); }}
        onOpenTutorial={() => setTutorialModalOpen(true)}
        onOpenCredentials={openCredentialsFromReminder}
      />

      <div className="flex-1 min-h-0 flex">
        <ConsoleSidebar
          activeView={activeView}
          failedDeploymentsCount={workspace.summary.failedDeployments.length}
          workspaceName={workspace.tenant.name}
          credentialsPending={showCredentialsPending}
          mobileNavOpen={mobileNavOpen}
          onCloseMobileNav={() => setMobileNavOpen(false)}
          onNavigate={navigateTo}
          onOpenCredentials={openCredentialsFromReminder}
        />

        <div className="flex-1 min-w-0 flex flex-col">
          <LiveActivityStrip
            enabled={Boolean(workspace)}
            onOpenLogs={() => navigateTo('logs-audit', { tab: 'activity' })}
            onNavigate={navigateTo}
            onActivityFinished={() => void refreshWorkspace()}
          />

          {toast && (
            <div className="fixed top-[4.5rem] right-4 z-[70] w-full max-w-lg px-4 pointer-events-none no-print">
              <div
                role={toast.isError ? 'alert' : 'status'}
                aria-live={toast.isError ? 'assertive' : 'polite'}
                className={`pointer-events-auto rounded-lg border px-4 py-3 text-xs shadow-lg flex items-start justify-between gap-3 ${toast.isError ? 'border-red-300 bg-red-50 text-red-950' : 'border-emerald-300 bg-emerald-50 text-emerald-950'}`}
              >
                <span className="leading-relaxed break-words">{toast.message}</span>
                <button type="button" onClick={() => setToast(null)} className="font-semibold shrink-0 hover:underline">Dismiss</button>
              </div>
            </div>
          )}

          <AppMainContent
            workspace={workspace}
            activeView={activeView}
            assetsTab={assetsTab}
            updatesInitialTab={updatesInitialTab}
            settingsTab={settingsTab}
            logsAuditTab={logsAuditTab}
            workspaceVersion={workspaceVersion}
            viewFilterHint={viewFilterHint}
            schedulePreselectedUpdateId={schedulePreselectedUpdateId}
            isAdmin={isAdmin}
            canOperate={canOperate}
            canApprove={canApprove}
            canManageExclusions={canManageExclusions}
            h={h}
            notify={notify}
            refreshWorkspace={refreshWorkspace}
            setActiveView={setActiveView}
            setAssetsTab={setAssetsTab}
            setViewFilterHint={setViewFilterHint}
            setSelectedAssetId={setSelectedAssetId}
            setSelectedUpdateId={setSelectedUpdateId}
            setSelectedDeploymentId={setSelectedDeploymentId}
            setSchedulePreselectedUpdateId={setSchedulePreselectedUpdateId}
            setExcludeTarget={setExcludeTarget}
            handleCollectRequiredPatchesWithConfirm={handleCollectRequiredPatchesWithConfirm}
            handleCollectPatchFromUrlWithConfirm={handleCollectPatchFromUrlWithConfirm}
          />
        </div>
      </div>

      <AppDrawersAndModals
        workspace={workspace}
        isAdmin={isAdmin}
        canOperate={canOperate}
        selectedAsset={selectedAsset}
        selectedUpdate={selectedUpdate}
        selectedDeployment={selectedDeployment}
        excludeTarget={excludeTarget}
        tutorialModalOpen={tutorialModalOpen}
        setupWizardOpen={setupWizardOpen}
        setupWizardStep={setupWizardStep}
        policyConfirmed={policyConfirmed}
        wizardRunOnStartup={wizardRunOnStartup}
        credPrompt={credPrompt}
        downloadConfirm={downloadConfirm}
        h={h}
        notify={notify}
        refreshWorkspace={refreshWorkspace}
        navigateTo={navigateTo}
        onCloseAssetDrawer={() => setSelectedAssetId(null)}
        onSelectUpdate={setSelectedUpdateId}
        onCloseDeploymentDrawer={() => setSelectedDeploymentId(null)}
        onSetExcludeTarget={setExcludeTarget}
        onScheduleDeployment={(updateId) => {
          setSchedulePreselectedUpdateId(updateId);
          setActiveView('deployments');
        }}
        onCollectRequiredPatches={handleCollectRequiredPatchesWithConfirm}
        onCloseTutorialModal={() => setTutorialModalOpen(false)}
        onToggleWizardStartup={(enabled) => {
          setWizardRunOnStartup(enabled);
          try {
            localStorage.setItem(`patchpulse_setup_startup_${workspace.tenant.id}`, enabled ? '1' : '0');
          } catch { /* ignore */ }
        }}
        onPolicyConfirmed={() => {
          setPolicyConfirmed(true);
          try { localStorage.setItem(`patchpulse_setup_policy_${workspace.tenant.id}`, '1'); } catch { /* ignore */ }
        }}
        onCloseSetupWizard={() => setSetupWizardOpen(false)}
        onFinishSetupWizard={() => {
          setSetupWizardOpen(false);
          setPolicyConfirmed(true);
          try { localStorage.setItem(`patchpulse_setup_policy_${workspace.tenant.id}`, '1'); } catch { /* ignore */ }
          navigateTo('assets');
          notify('Startup setup complete. Your workspace is ready for patch operations.');
        }}
        onResolveCredPrompt={resolveCredPrompt}
        onResolveDownloadConfirm={resolveDownloadConfirm}
        onOpenPatchRepoTab={() => {
          setSelectedAssetId(null);
          setActiveView('updates');
          setUpdatesInitialTab('repo');
          notify('Click "Change Folder" under Patch Storage to choose a different download directory.');
        }}
      />
    </div>
  );
}
