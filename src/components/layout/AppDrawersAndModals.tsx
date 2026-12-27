import { lazy, Suspense } from 'react';
import type { Asset, Deployment, UpdateItem } from '../../../shared/types/index.ts';
import { api, type WorkspacePayload } from '../../api.ts';
import type { ActionCredentialChoice, ActionCredentialPromptRequest } from '../credentials/ActionCredentialModal.tsx';
import type { DownloadConfirmRequest } from '../modals/ConfirmDownloadModal.tsx';
import type { WizardStepId } from '../wizard/wizardStepsMeta.ts';
import type { NavView } from '../../types/nav.ts';
import type { buildAppHandlers } from '../../utils/appActions.ts';

const AssetDetailDrawer = lazy(() =>
  import('../drawers/AssetDetailDrawer.tsx').then((m) => ({ default: m.AssetDetailDrawer }))
);
const UpdateDetailDrawer = lazy(() =>
  import('../drawers/UpdateDetailDrawer.tsx').then((m) => ({ default: m.UpdateDetailDrawer }))
);
const DeploymentDetailDrawer = lazy(() =>
  import('../drawers/DeploymentDetailDrawer.tsx').then((m) => ({ default: m.DeploymentDetailDrawer }))
);
const ExcludeAssetModal = lazy(() =>
  import('../modals/ExcludeAssetModal.tsx').then((m) => ({ default: m.ExcludeAssetModal }))
);
const ActionCredentialModal = lazy(() =>
  import('../credentials/ActionCredentialModal.tsx').then((m) => ({ default: m.ActionCredentialModal }))
);
const ConfirmDownloadModal = lazy(() =>
  import('../modals/ConfirmDownloadModal.tsx').then((m) => ({ default: m.ConfirmDownloadModal }))
);
const TutorialView = lazy(() =>
  import('../guide/TutorialView.tsx').then((m) => ({ default: m.TutorialView }))
);
const SetupWizardModal = lazy(() =>
  import('../wizard/SetupWizardModal.tsx').then((m) => ({ default: m.SetupWizardModal }))
);

interface AppDrawersAndModalsProps {
  workspace: WorkspacePayload;
  isAdmin: boolean;
  canOperate: boolean;
  selectedAsset: Asset | null;
  selectedUpdate: UpdateItem | null;
  selectedDeployment: Deployment | null;
  excludeTarget: { assetId: string; updateId: string } | null;
  tutorialModalOpen: boolean;
  setupWizardOpen: boolean;
  setupWizardStep: WizardStepId;
  policyConfirmed: boolean;
  wizardRunOnStartup: boolean;
  credPrompt: {
    request: ActionCredentialPromptRequest;
    resolve: (choice: ActionCredentialChoice | null) => void;
  } | null;
  downloadConfirm: {
    request: DownloadConfirmRequest;
    resolve: (outcome: 'confirm' | 'cancel' | 'change-location') => void;
  } | null;
  h: ReturnType<typeof buildAppHandlers>;
  notify: (message: string, isError?: boolean) => void;
  refreshWorkspace: () => Promise<void>;
  navigateTo: (view: NavView, filterHint?: Record<string, string>) => void;
  onCloseAssetDrawer: () => void;
  onSelectUpdate: (updateId: string | null) => void;
  onCloseDeploymentDrawer: () => void;
  onSetExcludeTarget: (target: { assetId: string; updateId: string } | null) => void;
  onScheduleDeployment: (updateId: string) => void;
  onCollectRequiredPatches: (updateIds?: string[], categoryLabel?: string) => Promise<void>;
  onCloseTutorialModal: () => void;
  onToggleWizardStartup: (enabled: boolean) => void;
  onPolicyConfirmed: () => void;
  onCloseSetupWizard: () => void;
  onFinishSetupWizard: () => void;
  onResolveCredPrompt: (choice: ActionCredentialChoice | null) => void;
  onResolveDownloadConfirm: (outcome: 'confirm' | 'cancel' | 'change-location') => void;
  onOpenPatchRepoTab: () => void;
}

export function AppDrawersAndModals(p: AppDrawersAndModalsProps) {
  const { workspace, h } = p;

  return (
    <>
      {p.selectedAsset && (
        <Suspense fallback={null}>
          <AssetDetailDrawer
            asset={p.selectedAsset}
            workspace={workspace}
            canOperate={p.canOperate}
            onClose={p.onCloseAssetDrawer}
            onDiscoverOne={h.handleDiscoverOne}
            onCaptureBackup={async (assetId) => {
              if (!(await h.ensureCredentialsConfigured('Capture Configuration Backup', assetId))) return;
              await h.runAndRefresh(async () => {
                const res = await api.captureBackups([assetId]);
                return {
                  msg:
                    res.created.length > 0
                      ? 'Configuration backup captured and SHA-256 verified.'
                      : res.errors[0] || 'Backup failed',
                  err: res.created.length === 0,
                };
              }, 'Backup capture failed');
            }}
            onUpdateAsset={(assetId, patch) =>
              h.runAndRefresh(async () => {
                await api.updateAssetMetadata(assetId, patch);
                return { msg: 'Asset grouping & metadata updated.' };
              }, 'Asset update failed')
            }
            onOpenExclude={(assetId, updateId) => p.onSetExcludeTarget({ assetId, updateId })}
            onSelectUpdate={(u) => {
              p.onCloseAssetDrawer();
              p.onSelectUpdate(u.id);
            }}
            onPreCheckExistingFiles={async () => {
              if (!(await h.ensureCredentialsConfigured('Check Existing Patch Files', 'Local Patch Storage'))) {
                return workspace.stagedPatches ?? [];
              }
              const res = await api.scanPatchRepo();
              await p.refreshWorkspace();
              return res.stagedPatches;
            }}
            onCollectRequiredPatches={p.onCollectRequiredPatches}
            onScheduleDeployment={(updateId) => {
              p.onCloseAssetDrawer();
              p.onScheduleDeployment(updateId);
            }}
            onRunRestorePoint={(assetId, suspendBitlocker) =>
              h.handleCreateRestorePoint(assetId, suspendBitlocker)
            }
            onRollbackDeployment={(id) => h.handleRollbackDeployment(id)}
            onNotify={p.notify}
          />
        </Suspense>
      )}

      {p.selectedUpdate && (
        <Suspense fallback={null}>
          <UpdateDetailDrawer
            update={p.selectedUpdate}
            workspace={workspace}
            canOperate={p.canOperate}
            onClose={() => p.onSelectUpdate(null)}
            onScheduleDeployment={(updateId) => {
              p.onSelectUpdate(null);
              p.onScheduleDeployment(updateId);
            }}
          />
        </Suspense>
      )}

      {p.selectedDeployment && (
        <Suspense fallback={null}>
          <DeploymentDetailDrawer
            deployment={p.selectedDeployment}
            workspace={workspace}
            canOperate={p.canOperate}
            onClose={p.onCloseDeploymentDrawer}
            onExecute={(depId, options) => h.handleExecuteDeployment(depId, options)}
            onRebootVerify={async (depId) => {
              if (!(await h.ensureCredentialsConfigured('Verify Rebooted Deployment', depId))) return;
              await h.runAndRefresh(
                async () => ({
                  msg: `Post-reboot verification finished (${(await api.verifyRebootedDeployment(depId)).verifiedCount} target(s) verified).`,
                }),
                'Reboot verification failed'
              );
            }}
            onRebootOrchestrate={(depId, options) => h.handleRebootOrchestrate(depId, options)}
            onRollback={(depId, reason, options) => h.handleRollbackDeployment(depId, reason, options)}
            onCancel={(depId) =>
              h.runAndRefresh(async () => {
                await api.cancelDeployment(depId);
                return { msg: 'Pending deployment cancelled without marking targets compliant.' };
              }, 'Cancel failed')
            }
            onRefresh={p.refreshWorkspace}
            onNotify={p.notify}
          />
        </Suspense>
      )}

      {p.excludeTarget && (
        <Suspense fallback={null}>
          <ExcludeAssetModal
            target={p.excludeTarget}
            onClose={() => p.onSetExcludeTarget(null)}
            onSubmit={(payload) =>
              h.runAndRefresh(async () => {
                const res = await api.createExclusion(payload);
                p.onSetExcludeTarget(null);
                return {
                  msg: res.autoApproved
                    ? 'Exclusion approved and audit logged.'
                    : 'Exclusion submitted and audit logged.',
                };
              }, 'Exclusion failed')
            }
          />
        </Suspense>
      )}

      {p.tutorialModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Patch Management Workflow Guide"
          onClick={(e) => {
            if (e.target === e.currentTarget) p.onCloseTutorialModal();
          }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 backdrop-blur-sm p-2 sm:p-4"
        >
          <div className="w-full max-w-5xl max-h-[95vh] max-h-[95dvh] sm:max-h-[90dvh] bg-white rounded-lg sm:rounded-xl shadow-2xl border border-slate-200 overflow-hidden flex flex-col">
            <div className="min-h-0 overflow-y-auto overscroll-contain flex-1 p-3 sm:p-4">
              <Suspense
                fallback={
                  <div className="rounded-lg border border-slate-200 bg-white p-6 space-y-2.5 animate-pulse">
                    <div className="h-3.5 bg-slate-100 rounded w-1/4" />
                    <div className="h-2.5 bg-slate-100 rounded w-2/3" />
                  </div>
                }
              >
                <TutorialView
                  workspace={workspace}
                  onNavigate={(v, hint) => {
                    p.onCloseTutorialModal();
                    p.navigateTo(v, hint);
                  }}
                  onClose={p.onCloseTutorialModal}
                />
              </Suspense>
            </div>
          </div>
        </div>
      )}

      {p.setupWizardOpen && (
        <Suspense fallback={null}>
          <SetupWizardModal
            workspace={workspace}
            isAdmin={p.isAdmin}
            canOperate={p.canOperate}
            initialStep={p.setupWizardStep}
            policyConfirmed={p.policyConfirmed}
            runOnStartup={p.wizardRunOnStartup}
            onToggleRunOnStartup={p.onToggleWizardStartup}
            onPolicyConfirmed={p.onPolicyConfirmed}
            onClose={p.onCloseSetupWizard}
            onFinish={p.onFinishSetupWizard}
            onRefreshWorkspace={p.refreshWorkspace}
            onNavigate={p.navigateTo}
            onNotify={p.notify}
            onPromptAddCredentials={(title, target) => h.ensureCredentialsConfigured(title, target)}
          />
        </Suspense>
      )}

      {p.credPrompt && (
        <Suspense fallback={null}>
          <ActionCredentialModal
            request={p.credPrompt.request}
            credentialRefs={workspace.credentialRefs}
            isAdmin={p.isAdmin}
            onResolve={p.onResolveCredPrompt}
          />
        </Suspense>
      )}

      {p.downloadConfirm && (
        <Suspense fallback={null}>
          <ConfirmDownloadModal
            request={p.downloadConfirm.request}
            onResolve={p.onResolveDownloadConfirm}
            onChangeLocation={p.onOpenPatchRepoTab}
          />
        </Suspense>
      )}
    </>
  );
}
