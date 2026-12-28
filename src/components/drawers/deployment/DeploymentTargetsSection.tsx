import { CheckCircle2, Play, RefreshCw, RotateCcw } from 'lucide-react';
import { translateErrorMessage } from '../../../../shared/errorHints.ts';
import type { Asset, Deployment, DeploymentTarget, JobEvent } from '../../../../shared/types/index.ts';
import { formatShortDate, StatusBadge } from '../../ui/StatusBadge.tsx';

export function DeploymentTargetsSection({
  deployment,
  targets,
  assets,
  events,
  canOperate,
  canRollback,
  busy,
  setBusy,
  rollbackReason,
  recordOnly,
  showJobLog,
  setShowJobLog,
  isExecFailedTarget,
  onExecute,
  onRollback,
}: {
  deployment: Deployment;
  targets: DeploymentTarget[];
  assets: Asset[];
  events: JobEvent[];
  canOperate: boolean;
  canRollback: boolean;
  busy: boolean;
  setBusy: (next: boolean) => void;
  rollbackReason: string;
  recordOnly: boolean;
  showJobLog: boolean;
  setShowJobLog: (updater: (prev: boolean) => boolean) => void;
  isExecFailedTarget: (t: DeploymentTarget) => boolean;
  onExecute: (deploymentId: string, options?: { targetAssetIds?: string[] }) => Promise<void>;
  onRollback: (
    deploymentId: string,
    reason?: string,
    options?: { targetAssetIds?: string[]; recordOnly?: boolean }
  ) => Promise<void>;
}) {
  return (
    <>
      <section>
        <h3 className="text-xs font-semibold text-slate-700 mb-2">
          Target devices ({targets.length})
        </h3>
        <div className="border border-slate-200 rounded-lg divide-y divide-slate-200">
          {targets.map((t) => {
            const asset = assets.find((a) => a.id === t.assetId);
            return (
              <div key={t.id} className="p-3 text-xs space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="font-mono font-semibold text-slate-900 truncate">
                      {asset?.hostname ?? t.assetId}
                    </span>
                    <span className="text-slate-500">{asset?.site}</span>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="font-mono text-[11px] text-slate-600 tabular-nums">
                      {t.progressPercent}%
                    </span>
                    <StatusBadge
                      label={
                        t.skippedExcluded
                          ? 'Skipped (Excluded)'
                          : t.failureType === 'Wake Timeout'
                            ? 'Failed: Wake timeout'
                            : t.failureType || t.status
                      }
                      compact
                    />
                    {canOperate &&
                      targets.length > 1 &&
                      deployment.status !== 'Cancelled' &&
                      deployment.status !== 'Running' &&
                      (t.status === 'Queued' ||
                        t.status === 'Paused' ||
                        isExecFailedTarget(t) ||
                        (t.status === 'Skipped' && !t.skippedExcluded && t.failureType !== 'Safety Failed')) && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={async () => {
                            setBusy(true);
                            try {
                              await onExecute(deployment.id, { targetAssetIds: [t.assetId] });
                            } finally {
                              setBusy(false);
                            }
                          }}
                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-blue-200 bg-blue-50 text-[10px] font-medium text-blue-800 hover:bg-blue-100 disabled:opacity-50"
                        >
                          {isExecFailedTarget(t) || t.status === 'Skipped' ? (
                            <RefreshCw className="w-2.5 h-2.5" />
                          ) : (
                            <Play className="w-2.5 h-2.5" />
                          )}
                          <span>{isExecFailedTarget(t) || t.status === 'Skipped' ? 'Retry' : 'Install'}</span>
                        </button>
                      )}
                    {canRollback &&
                      targets.length > 1 &&
                      (t.status === 'Succeeded' ||
                        isExecFailedTarget(t) ||
                        t.status === 'Reboot Required' ||
                        t.status === 'Paused') && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={async () => {
                            setBusy(true);
                            try {
                              await onRollback(
                                deployment.id,
                                rollbackReason || `Selective rollback of ${asset?.hostname ?? t.assetId}`,
                                { targetAssetIds: [t.assetId], recordOnly }
                              );
                            } finally {
                              setBusy(false);
                            }
                          }}
                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-red-200 bg-red-50 text-[10px] font-medium text-red-800 hover:bg-red-100 disabled:opacity-50"
                        >
                          <RotateCcw className="w-2.5 h-2.5" />
                          <span>Revert</span>
                        </button>
                      )}
                  </div>
                </div>
                {t.lastError && (() => {
                  const hint = translateErrorMessage(t.lastError);
                  return (
                    <div className="rounded border border-red-200 bg-red-50/70 px-2.5 py-1.5 space-y-0.5 text-[11px]">
                      <div className="font-medium text-red-900">{hint.summary}</div>
                      {hint.matched && (
                        <div className="text-red-800/90">{hint.suggestion}</div>
                      )}
                      <div className="font-mono text-[10px] text-red-700/80 break-words">
                        {t.lastError}
                      </div>
                    </div>
                  );
                })()}
                {t.verifiedByScanAt && (
                  <p className="text-emerald-700 text-[11px] flex items-center gap-1">
                    <CheckCircle2 className="w-3 h-3" />
                    <span>
                      Verified by post-install scan at {formatShortDate(t.verifiedByScanAt)}
                    </span>
                  </p>
                )}
              </div>
            );
          })}
        </div>
      </section>

      <section>
        <button
          type="button"
          aria-expanded={showJobLog}
          onClick={() => setShowJobLog((v) => !v)}
          className="text-xs font-medium text-slate-600 hover:text-slate-900"
        >
          {showJobLog ? 'Hide job log' : `Show job log (${events.length})`}
        </button>
        {showJobLog && (
          <div className="mt-2">
            {events.length === 0 ? (
              <p className="text-xs text-slate-500 border border-slate-200 rounded-lg p-3">
                No execution events recorded yet.
              </p>
            ) : (
              <div className="border border-slate-200 rounded-lg bg-slate-950 text-slate-100 p-3 font-mono text-[11px] space-y-1.5 max-h-60 overflow-y-auto">
                {events.map((ev) => (
                  <div key={ev.id} className="leading-relaxed">
                    <span className="text-slate-400 tabular-nums">
                      [{formatShortDate(ev.timestamp)}]
                    </span>{' '}
                    <span
                      className={
                        ev.level === 'ERROR'
                          ? 'text-red-400'
                          : ev.level === 'WARN'
                            ? 'text-amber-300'
                            : 'text-emerald-300'
                      }
                    >
                      {ev.level}
                    </span>{' '}
                    <span>{ev.message}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </section>
    </>
  );
}
