import { Play, RefreshCw, RotateCcw, X, XCircle } from 'lucide-react';
import { useEffect, useState } from 'react';
import { analyzeRolloutFailures } from '../../../shared/errorHints.ts';
import type { Deployment } from '../../../shared/types/index.ts';
import { api, type WorkspacePayload } from '../../api.ts';
import { useDialogA11y } from '../../hooks/useDialogA11y.ts';
import { formatShortDate, StatusBadge } from '../ui/StatusBadge.tsx';
import { DeploymentRebootPanel } from './deployment/DeploymentRebootPanel.tsx';
import { InstallVerificationReport, RollbackVerificationReport } from './deployment/DeploymentReports.tsx';
import { DeploymentTargetsSection } from './deployment/DeploymentTargetsSection.tsx';

export function DeploymentDetailDrawer({
  deployment,
  workspace,
  canOperate,
  onClose,
  onExecute,
  onRebootVerify,
  onRebootOrchestrate,
  onRollback,
  onCancel,
  onRefresh,
  onNotify,
}: {
  deployment: Deployment | null;
  workspace: WorkspacePayload;
  canOperate: boolean;
  onClose: () => void;
  onExecute: (deploymentId: string, options?: { targetAssetIds?: string[] }) => Promise<void>;
  onRebootVerify: (deploymentId: string) => Promise<void>;
  onRebootOrchestrate?: (
    deploymentId: string,
    options: {
      strategy: 'Staggered' | 'Immediate' | 'VerifyOnly';
      delaySeconds?: number;
      batchSize?: number;
      overrideSuppress?: boolean;
    }
  ) => Promise<void>;
  onRollback: (
    deploymentId: string,
    reason?: string,
    options?: { targetAssetIds?: string[]; recordOnly?: boolean }
  ) => Promise<void>;
  onCancel: (deploymentId: string) => Promise<void>;
  onRefresh?: () => Promise<void>;
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [rollbackReason, setRollbackReason] = useState<string>('');
  const [recordOnly, setRecordOnly] = useState<boolean>(false);
  const [showMoreRollback, setShowMoreRollback] = useState<boolean>(false);
  const [showJobLog, setShowJobLog] = useState<boolean>(false);
  const [rebootStrategy, setRebootStrategy] = useState<'Staggered' | 'Immediate' | 'VerifyOnly'>(
    workspace.settings.postPatchRebootMode === 'Auto Staggered' ? 'Staggered' : 'Staggered'
  );
  const [rebootDelaySec, setRebootDelaySec] = useState<number>(15);
  const [rebootBatchSize, setRebootBatchSize] = useState<number>(2);
  const [overrideSuppress, setOverrideSuppress] = useState<boolean>(false);
  const [busy, setBusy] = useState(false);
  const [preflight, setPreflight] = useState<{
    requiresCredentialReentry: boolean;
    targets: Array<{
      assetId: string;
      hostname: string;
      state: 'online' | 'offline' | 'unsupported';
      reason: string | null;
      macAddress: string | null;
      canWol: boolean;
    }>;
  } | null>(null);

  useEffect(() => {
    setRollbackReason('');
    setRecordOnly(false);
    setShowMoreRollback(false);
    setShowJobLog(false);
    setBusy(false);
    setPreflight(null);
    if (!deployment?.id) return;
    let active = true;
    api
      .preflightDeploymentTargets(deployment.id)
      .then((res) => {
        if (active) setPreflight(res);
      })
      .catch(() => {
        if (active) setPreflight(null);
      });
    return () => {
      active = false;
    };
  }, [deployment?.id]);

  useDialogA11y(Boolean(deployment), onClose);

  if (!deployment) return null;
  const update = workspace.updates.find((u) => u.id === deployment.updateId);
  const targets = workspace.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  const events = workspace.jobEvents.filter((e) => e.deploymentId === deployment.id);
  const failureAnalysis = analyzeRolloutFailures(targets);
  const execSummary = deployment.executionSummary;
  const rootCauseText = execSummary?.rootCauseSummary ?? failureAnalysis?.summary ?? null;

  const rebootPendingTargets = targets.filter((t) => t.status === 'Reboot Required');
  const isExecFailedTarget = (t: (typeof targets)[number]) =>
    t.status === 'Failed' && (!t.failureType || t.failureType === 'Exec Failed');
  const execFailedRetryableTargets = targets.filter(
    (t) => isExecFailedTarget(t) && t.attempts < 3
  );
  const authOrSafetyFailedCount = targets.filter(
    (t) => t.failureType === 'Auth Failed' || t.failureType === 'Safety Failed'
  ).length;
  const canRetryFailed =
    canOperate &&
    execFailedRetryableTargets.length > 0 &&
    (deployment.status === 'Failed' || deployment.status === 'Partially Completed' || deployment.status === 'Paused');
  const canRollback =
    canOperate &&
    targets.some(
      (t) =>
        t.status === 'Succeeded' ||
        isExecFailedTarget(t) ||
        t.status === 'Reboot Required' ||
        t.status === 'Paused' ||
        t.status === 'Rolled Back'
    ) &&
    deployment.status !== 'Cancelled' &&
    deployment.status !== 'Running';

  const canRun = canOperate && (deployment.status === 'Queued' || deployment.status === 'Paused');

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/35 backdrop-blur-[1px]"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="deployment-drawer-title"
        className="w-full sm:max-w-2xl bg-white h-full border-l border-slate-200 flex flex-col shadow-xl"
      >
        <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-slate-200">
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <h2 id="deployment-drawer-title" className="text-base font-semibold text-slate-900 truncate">{deployment.name}</h2>
              <StatusBadge label={deployment.status} />
            </div>
            <p className="text-xs text-slate-500 mt-1">
              {update?.externalId} · Requested by {deployment.requestedByName} ·{' '}
              {formatShortDate(deployment.createdAt)}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close deployment details"
            className="p-2 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="flex-1 min-h-0 overflow-y-auto overscroll-contain p-3.5 space-y-3">
          {deployment.status === 'Unsaved' && (
            <div role="alert" className="rounded-lg border border-red-300 bg-red-50 p-3.5 text-xs text-red-950 flex flex-wrap items-center justify-between gap-2.5">
              <div className="space-y-0.5 min-w-0">
                <div className="font-semibold">Result held as Unsaved</div>
                <p className="text-[11px] text-red-900">
                  {deployment.unsavedError || 'Device changes finished, but saving the job record failed.'} Retrying the save will never re-run device changes.
                </p>
              </div>
              {canOperate && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await api.retrySaveDeployment(deployment.id);
                      await onRefresh?.();
                      onNotify?.(`Saved deployment result for "${deployment.name}".`);
                    } catch (err) {
                      onNotify?.(err instanceof Error ? err.message : 'Retry save failed.', true);
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="px-3 py-1.5 rounded bg-red-700 text-white font-medium hover:bg-red-800 disabled:opacity-50 whitespace-nowrap"
                >
                  Retry Save
                </button>
              )}
            </div>
          )}

          {(deployment.requiresCredentialReentry || preflight?.requiresCredentialReentry) && (
            <div className="rounded-lg border border-amber-300 bg-amber-50 p-3.5 text-xs text-amber-950">
              <div className="font-semibold">One-time login required after restart</div>
              <p className="mt-1 text-[11px]">
                This deployment previously used a one-time login that is not stored across server restarts. Enter credentials again before retrying.
              </p>
            </div>
          )}

          {preflight && preflight.targets.some((pt) => pt.state !== 'online') && (
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3.5 text-xs space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-slate-900">Pre-check: transport &amp; reachability</span>
                {canOperate && preflight.targets.some((pt) => pt.state === 'offline' && pt.canWol) && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        const wolIds = preflight.targets
                          .filter((pt) => pt.state === 'offline' && pt.canWol)
                          .map((pt) => pt.assetId);
                        const res = await api.wakeDeploymentTargets(deployment.id, wolIds);
                        await onRefresh?.();
                        const okCount = res.results.filter((r) => r.success).length;
                        onNotify?.(`Sent Wake-on-LAN to ${okCount}/${res.results.length} offline device(s) (waiting up to 3 min).`);
                      } catch (err) {
                        onNotify?.(err instanceof Error ? err.message : 'Wake-on-LAN failed.', true);
                      } finally {
                        setBusy(false);
                      }
                    }}
                    className="px-2.5 py-1 rounded bg-blue-700 text-white text-[11px] font-medium hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
                  >
                    Wake-on-LAN (3 min wait)
                  </button>
                )}
              </div>
              <div className="space-y-1 text-[11px] text-slate-700">
                {preflight.targets
                  .filter((pt) => pt.state !== 'online')
                  .map((pt) => (
                    <div key={pt.assetId} className="flex items-center justify-between gap-2">
                      <span className="font-mono font-medium">{pt.hostname}</span>
                      <span className={pt.state === 'unsupported' ? 'text-red-700' : 'text-amber-800'}>
                        {pt.state === 'unsupported' ? 'Not supported' : 'Offline'} — {pt.reason}
                      </span>
                    </div>
                  ))}
              </div>
            </div>
          )}

          {deployment.pausedReason && (
            <div className="rounded-lg border border-amber-200 bg-amber-50 p-3.5 text-xs text-amber-900">
              <div className="font-semibold">Rollout Status Note</div>
              <p className="mt-1">{deployment.pausedReason}</p>
            </div>
          )}

          {(execSummary?.autoRollbackTriggered || rootCauseText) && (
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3.5 text-xs space-y-1.5">
              {execSummary?.autoRollbackTriggered && (
                <div className="font-semibold text-red-800">
                  Automatic rollback triggered for updated targets
                </div>
              )}
              {rootCauseText && (
                <div className="space-y-0.5">
                  <div className="font-semibold text-slate-900">
                    Root-Cause Pattern: {failureAnalysis?.category ? `${failureAnalysis.category}` : 'Summary'}
                  </div>
                  <p className="text-slate-700">{rootCauseText}</p>
                  {failureAnalysis?.suggestedAction && (
                    <p className="text-[11px] text-slate-600">{failureAnalysis.suggestedAction}</p>
                  )}
                </div>
              )}
            </div>
          )}

          {authOrSafetyFailedCount > 0 && (
            <div className="rounded-lg border border-red-200 bg-red-50/80 p-3 text-xs text-red-950">
              <div className="font-semibold">No auto-retry after Auth Failed or Safety Failed</div>
              <p className="mt-0.5 text-[11px] text-red-900">
                {authOrSafetyFailedCount} device{authOrSafetyFailedCount === 1 ? '' : 's'} hit a login lockout limit or safety pre-check blocker. Fix credentials or device blockers before scheduling a new run.
              </p>
            </div>
          )}

          {canRetryFailed && (
            <div className="rounded-lg border border-amber-300 bg-amber-50 p-3.5 text-xs flex flex-wrap items-center justify-between gap-2.5">
              <div className="space-y-0.5 min-w-0">
                <div className="font-semibold text-amber-950">
                  {execFailedRetryableTargets.length} Exec Failed device{execFailedRetryableTargets.length === 1 ? '' : 's'} can be retried
                </div>
                <p className="text-[11px] text-amber-900">
                  Already succeeded, Auth Failed, Safety Failed, and excluded devices are skipped automatically.
                </p>
              </div>
              <button
                type="button"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await onExecute(deployment.id);
                  } finally {
                    setBusy(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-amber-700 text-white font-medium hover:bg-amber-800 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>{busy ? 'Retrying…' : 'Retry failed only'}</span>
              </button>
            </div>
          )}

          <DeploymentRebootPanel
            deployment={deployment}
            rebootPendingCount={rebootPendingTargets.length}
            postPatchRebootMode={workspace.settings.postPatchRebootMode}
            canOperate={canOperate}
            busy={busy}
            setBusy={setBusy}
            rebootStrategy={rebootStrategy}
            setRebootStrategy={setRebootStrategy}
            rebootDelaySec={rebootDelaySec}
            setRebootDelaySec={setRebootDelaySec}
            rebootBatchSize={rebootBatchSize}
            setRebootBatchSize={setRebootBatchSize}
            overrideSuppress={overrideSuppress}
            setOverrideSuppress={setOverrideSuppress}
            onRebootOrchestrate={onRebootOrchestrate}
            onRebootVerify={onRebootVerify}
          />

          {canOperate &&
            (deployment.status === 'Queued' || deployment.status === 'Paused') && (
              <div className="border border-slate-200 rounded-lg p-3.5 bg-slate-50 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="text-xs font-semibold text-slate-800">
                    Actions
                  </div>
                </div>
                <div className="flex flex-wrap gap-2 items-center">
                  <button
                    type="button"
                    disabled={!canRun || busy}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        await onExecute(deployment.id);
                      } finally {
                        setBusy(false);
                      }
                    }}
                    className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45 whitespace-nowrap"
                  >
                    <Play className="w-3.5 h-3.5" />
                    <span>{busy ? 'Dispatching...' : 'Run Live Execution'}</span>
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        await onCancel(deployment.id);
                      } finally {
                        setBusy(false);
                      }
                    }}
                    className="inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-red-300 bg-white text-red-700 hover:bg-red-50 disabled:opacity-45 whitespace-nowrap"
                  >
                    <XCircle className="w-3.5 h-3.5" />
                    <span>Cancel Job</span>
                  </button>
                </div>
              </div>
            )}

          {deployment.executionSummary && (
            <InstallVerificationReport summary={deployment.executionSummary} />
          )}

          {deployment.rollbackSummary && (
            <RollbackVerificationReport summary={deployment.rollbackSummary} />
          )}

          {canRollback && (
            <div className="border border-slate-200 rounded-lg p-3.5 space-y-2.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <div className="font-semibold text-slate-800">Rollback</div>
                <button
                  type="button"
                  aria-expanded={showMoreRollback}
                  onClick={() => setShowMoreRollback((v) => !v)}
                  className="text-[11px] font-medium text-slate-500 hover:text-slate-800"
                >
                  {showMoreRollback ? 'Hide options' : 'More options'}
                </button>
              </div>
              {showMoreRollback && (
                <label className="flex items-center gap-2 text-[11px] text-slate-600 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={recordOnly}
                    onChange={(e) => setRecordOnly(e.target.checked)}
                    className="rounded border-slate-300"
                  />
                  <span>Record rollback only (skip uninstall command)</span>
                </label>
              )}
              <div className="flex flex-col sm:flex-row gap-2">
                <input
                  aria-label="Optional rollback reason"
                  value={rollbackReason}
                  onChange={(e) => setRollbackReason(e.target.value)}
                  placeholder="Optional reason..."
                  className="flex-1 rounded-lg border border-slate-300 px-3 py-1.5"
                />
                <button
                  type="button"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await onRollback(deployment.id, rollbackReason || undefined, {
                        recordOnly,
                      });
                      setRollbackReason('');
                      setRecordOnly(false);
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="inline-flex items-center justify-center gap-1.5 px-3.5 py-1.5 rounded-lg border border-red-300 bg-red-50 text-red-800 font-medium hover:bg-red-100 disabled:opacity-50 whitespace-nowrap"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>{busy ? 'Rolling back…' : recordOnly ? 'Record Rollback' : 'Rollback Deployment'}</span>
                </button>
              </div>
            </div>
          )}

          <DeploymentTargetsSection
            deployment={deployment}
            targets={targets}
            assets={workspace.assets}
            events={events}
            canOperate={canOperate}
            canRollback={canRollback}
            busy={busy}
            setBusy={setBusy}
            rollbackReason={rollbackReason}
            recordOnly={recordOnly}
            showJobLog={showJobLog}
            setShowJobLog={setShowJobLog}
            isExecFailedTarget={isExecFailedTarget}
            onExecute={onExecute}
            onRollback={onRollback}
          />
        </div>
      </div>
    </div>
  );
}
