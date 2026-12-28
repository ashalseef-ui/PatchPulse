import { lazy, Suspense } from 'react';
import { api, type WorkspacePayload } from '../../api.ts';
import type { buildAppHandlers } from '../../utils/appActions.ts';
import type { PrimaryView } from './ConsoleSidebar.tsx';
import type { LogsAuditTab } from '../logs-audit/index.ts';
import type { SettingsTab } from '../settings/SettingsView.tsx';
import { ErrorBoundary } from '../ui/ErrorBoundary.tsx';
import { SectionTabs } from '../ui/SectionTabs.tsx';
import { SwipeTabPanel } from '../ui/SwipeTabPanel.tsx';

const ASSETS_TAB_ORDER = ['inventory', 'domain', 'cidr', 'software'] as const;

const AssetsView = lazy(() =>
  import('../assets/AssetsView.tsx').then((m) => ({ default: m.AssetsView }))
);
const SoftwareCatalogTab = lazy(() =>
  import('../assets/SoftwareCatalogTab.tsx').then((m) => ({ default: m.SoftwareCatalogTab }))
);
const DomainScanView = lazy(() =>
  import('../discovery/DomainScanView.tsx').then((m) => ({ default: m.DomainScanView }))
);
const UpdatesView = lazy(() =>
  import('../updates/UpdatesView.tsx').then((m) => ({ default: m.UpdatesView }))
);
const DeploymentsView = lazy(() =>
  import('../deployments/DeploymentsView.tsx').then((m) => ({ default: m.DeploymentsView }))
);
const LogsAuditView = lazy(() =>
  import('../logs-audit/LogsAuditView.tsx').then((m) => ({ default: m.LogsAuditView }))
);
const SettingsView = lazy(() =>
  import('../settings/SettingsView.tsx').then((m) => ({ default: m.SettingsView }))
);

function ViewLoadingFallback() {
  return (
    <div className="rounded-lg border border-slate-200 bg-white p-6 space-y-2.5 animate-pulse">
      <div className="h-3.5 bg-slate-100 rounded w-1/4" />
      <div className="h-2.5 bg-slate-100 rounded w-2/3" />
      <div className="h-2.5 bg-slate-100 rounded w-1/2" />
    </div>
  );
}

interface AppMainContentProps {
  workspace: WorkspacePayload;
  activeView: PrimaryView;
  assetsTab: 'inventory' | 'software' | 'domain' | 'cidr';
  updatesInitialTab: 'risk' | 'sequence' | 'catalog' | 'installed' | 'repo' | 'compliance';
  settingsTab: SettingsTab;
  logsAuditTab: LogsAuditTab;
  workspaceVersion: number;
  viewFilterHint: Record<string, string> | undefined;
  schedulePreselectedUpdateId: string | null;
  isAdmin: boolean;
  canOperate: boolean;
  canApprove: boolean;
  canManageExclusions: boolean;
  h: ReturnType<typeof buildAppHandlers>;
  notify: (message: string, isError?: boolean) => void;
  refreshWorkspace: () => Promise<void>;
  setActiveView: (v: PrimaryView) => void;
  setAssetsTab: (tab: 'inventory' | 'software' | 'domain' | 'cidr') => void;
  setViewFilterHint: (hint: Record<string, string> | undefined) => void;
  setSelectedAssetId: (id: string | null) => void;
  setSelectedUpdateId: (id: string | null) => void;
  setSelectedDeploymentId: (id: string | null) => void;
  setSchedulePreselectedUpdateId: (id: string | null) => void;
  setExcludeTarget: (target: { assetId: string; updateId: string } | null) => void;
  handleCollectRequiredPatchesWithConfirm: (updateIds?: string[], categoryLabel?: string) => Promise<void>;
  handleCollectPatchFromUrlWithConfirm: (payload: {
    url: string;
    updateId?: string | null;
    filename?: string;
    expectedSha256?: string;
  }) => Promise<boolean>;
}

export function AppMainContent(p: AppMainContentProps) {
  const { workspace, h, notify, refreshWorkspace } = p;

  return (
    <main
      id="main-content"
      tabIndex={-1}
      className="flex-1 max-w-[1600px] mx-auto w-full focus:outline-none pp-main-pad"
    >
      <ErrorBoundary scope={`${p.activeView.replace('-', ' ')} view`} resetKey={p.activeView}>
        <Suspense fallback={<ViewLoadingFallback />}>
          {p.activeView === 'assets' && (
            <div className="space-y-3">
              <SectionTabs
                ariaLabel="Assets sections"
                active={p.assetsTab}
                onChange={p.setAssetsTab}
                tabs={[
                  { id: 'inventory', label: 'Inventory', count: workspace.assets.length },
                  { id: 'domain', label: 'Domain Scan' },
                  { id: 'cidr', label: 'CIDR Scan' },
                  { id: 'software', label: 'Software Catalog', count: workspace.installedSoftware.length },
                ]}
              />
              <SwipeTabPanel
                items={ASSETS_TAB_ORDER}
                active={p.assetsTab}
                onChange={p.setAssetsTab}
              >
                {p.assetsTab === 'software' ? (
                  <SoftwareCatalogTab workspace={workspace} onSelectAsset={(a) => p.setSelectedAssetId(a.id)} />
                ) : p.assetsTab === 'inventory' ? (
                  <AssetsView
                    workspace={workspace}
                    canOperate={p.canOperate}
                    initialFilters={p.viewFilterHint}
                    onClearInitialFilters={() => p.setViewFilterHint(undefined)}
                    onSelectAsset={(a) => p.setSelectedAssetId(a.id)}
                    onDiscoverLocal={async () => { await h.handleDiscoverLocal('Scan complete'); }}
                    onDiscover={h.handleDiscover}
                    onCreateAsset={(payload) => h.runAndRefresh(async () => { await api.createAsset(payload); return { msg: 'Asset registered as Stale/Unscanned until manually scanned.' }; }, 'Create failed')}
                    onImportCsv={(rows) => h.runAndRefresh(async () => ({ msg: `Imported ${(await api.importAssetsCsv(rows)).importedCount} asset(s) via CSV.` }), 'CSV import failed')}
                    onDiscoverAssets={() => p.setAssetsTab('cidr')}
                    onNotify={notify}
                  />
                ) : (
                  <DomainScanView
                    key={p.assetsTab}
                    kind={p.assetsTab === 'cidr' ? 'subnet' : 'ad'}
                    canOperate={p.canOperate}
                    initialProfiles={workspace.discoveryProfiles || []}
                    credentialRefs={workspace.credentialRefs || []}
                    settings={workspace.settings}
                    refreshKey={p.workspaceVersion}
                    onImported={refreshWorkspace}
                    onRefreshWorkspace={refreshWorkspace}
                    onNotify={notify}
                    onOpenAssets={() => p.setAssetsTab('inventory')}
                    onSwitchToCidr={() => p.setAssetsTab('cidr')}
                    onPromptAddCredentials={(title, target) => h.ensureCredentialsConfigured(title, target)}
                  />
                )}
              </SwipeTabPanel>
            </div>
          )}

          {p.activeView === 'updates' && (
            <UpdatesView
              workspace={workspace}
              canOperate={p.canOperate}
              isAdmin={p.isAdmin}
              initialTab={p.updatesInitialTab}
              canManageExclusions={p.canManageExclusions}
              canRevokeExclusions={p.canApprove}
              onSelectAsset={(a) => p.setSelectedAssetId(a.id)}
              onOpenExclude={(assetId, updateId) => p.setExcludeTarget({ assetId, updateId })}
              onRevokeExclusion={(excId) => h.runAndRefresh(async () => { await api.revokeExclusion(excId); return { msg: 'Exclusion revoked and returned to Pending.' }; }, 'Revoke failed')}
              onApproveExclusion={(excId) => h.runAndRefresh(async () => { await api.approveExclusion(excId); return { msg: 'Exclusion approved and now active.' }; }, 'Approve failed')}
              onRejectExclusion={(excId) => h.runAndRefresh(async () => { await api.rejectExclusion(excId); return { msg: 'Exclusion rejected.' }; }, 'Reject failed')}
              onSelectUpdate={(u) => p.setSelectedUpdateId(u.id)}
              onScheduleDeployment={(updateId) => { p.setSchedulePreselectedUpdateId(updateId); p.setActiveView('deployments'); }}
              onSyncFeeds={h.handleSyncFeeds}
              onImportUpdate={(payload) => h.runAndRefresh(async () => { await api.importUpdateMetadata(payload); return { msg: 'Imported advisory into live update catalog.' }; }, 'Import failed')}
              onSavePatchRepoConfig={async (payload) => {
                const res = await api.updatePatchRepoConfig(payload);
                await refreshWorkspace();
                notify(`${res.settings.patchRepoMode === 'shared' ? 'Shared folder' : 'Central repository'} saved & verified at ${res.resolvedPatchRepoPath} (${res.scannedCount} file(s), ${res.matchedCount} linked).`);
              }}
              onScanPatchRepo={async () => {
                if (!(await h.ensureCredentialsConfigured('Scan Patch Repository', 'Local Patch Storage'))) return;
                await h.runAndRefresh(async () => {
                  const res = await api.scanPatchRepo();
                  return { msg: `Scanned ${res.repoPath}: ${res.scannedCount} staged file(s), ${res.matchedCount} matched to updates.` };
                }, 'Repository scan failed');
              }}
              onCollectRequiredPatches={p.handleCollectRequiredPatchesWithConfirm}
              onStagePatchFile={async (payload) => {
                if (!(await h.ensureCredentialsConfigured('Stage Patch File', payload.filename))) return;
                const res = await api.stagePatchFile(payload);
                await refreshWorkspace();
                notify(`Staged ${res.staged.filename} (SHA-256 ${res.staged.sha256.slice(0, 12)}…).`);
              }}
              onCollectPatchFromUrl={p.handleCollectPatchFromUrlWithConfirm}
              onDeleteStagedPatch={(id) => h.runAndRefresh(async () => { await api.deleteStagedPatch(id); return { msg: 'Removed staged patch file from local repository.' }; }, 'Delete failed')}
              onRollbackDeployment={(id) => h.handleRollbackDeployment(id)}
              onRefreshWorkspace={refreshWorkspace}
              onNotify={notify}
            />
          )}

          {p.activeView === 'deployments' && (
            <div className="space-y-3">
              <DeploymentsView
                workspace={workspace}
                canOperate={p.canOperate}
                preselectedUpdateId={p.schedulePreselectedUpdateId}
                onSelectDeployment={(d) => p.setSelectedDeploymentId(d.id)}
                onRetryFailedDeployment={(d) => void h.handleExecuteDeployment(d.id)}
                onCollectRequiredPatches={p.handleCollectRequiredPatchesWithConfirm}
                onRefresh={refreshWorkspace}
                onNotify={notify}
                onCreateDeployment={(payload) =>
                  h.runAndRefresh(async () => {
                    const res = await api.createDeployment(payload);
                    p.setSchedulePreselectedUpdateId(null);
                    return { msg: `Deployment "${res.deployment.name}" queued and ready to execute.` };
                  }, 'Schedule failed')
                }
              />
            </div>
          )}

          {p.activeView === 'logs-audit' && (
            <LogsAuditView
              workspace={workspace}
              isAdmin={p.isAdmin}
              initialTab={p.logsAuditTab}
              refreshKey={p.workspaceVersion}
              onRefreshWorkspace={refreshWorkspace}
              onNotify={notify}
            />
          )}

          {p.activeView === 'settings' && (
            <SettingsView
              workspace={workspace}
              isAdmin={p.isAdmin}
              canOperate={p.canOperate}
              initialTab={p.settingsTab}
              refreshKey={p.workspaceVersion}
              onNotify={notify}
              onRefreshWorkspace={refreshWorkspace}
              onGoToPatchStorage={() => p.setActiveView('updates')}
              onUpdateSettings={(patch) => h.runAndRefresh(async () => { await api.updateSettings(patch); return { msg: 'Policy & safety settings updated.' }; }, 'Update failed')}
              onClearAll={h.handleClearAll}
            />
          )}
        </Suspense>
      </ErrorBoundary>
    </main>
  );
}
