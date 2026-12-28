import { RefreshCw } from 'lucide-react';
import type { Deployment } from '../../../../shared/types/index.ts';
import { formatShortDate, StatusBadge } from '../../ui/StatusBadge.tsx';

export function DeploymentRebootPanel({
  deployment,
  rebootPendingCount,
  postPatchRebootMode,
  canOperate,
  busy,
  setBusy,
  rebootStrategy,
  setRebootStrategy,
  rebootDelaySec,
  setRebootDelaySec,
  rebootBatchSize,
  setRebootBatchSize,
  overrideSuppress,
  setOverrideSuppress,
  onRebootOrchestrate,
  onRebootVerify,
}: {
  deployment: Deployment;
  rebootPendingCount: number;
  postPatchRebootMode?: string;
  canOperate: boolean;
  busy: boolean;
  setBusy: (next: boolean) => void;
  rebootStrategy: 'Staggered' | 'Immediate' | 'VerifyOnly';
  setRebootStrategy: (next: 'Staggered' | 'Immediate' | 'VerifyOnly') => void;
  rebootDelaySec: number;
  setRebootDelaySec: (next: number) => void;
  rebootBatchSize: number;
  setRebootBatchSize: (next: number) => void;
  overrideSuppress: boolean;
  setOverrideSuppress: (next: boolean) => void;
  onRebootOrchestrate?: (
    deploymentId: string,
    options: {
      strategy: 'Staggered' | 'Immediate' | 'VerifyOnly';
      delaySeconds?: number;
      batchSize?: number;
      overrideSuppress?: boolean;
    }
  ) => Promise<void>;
  onRebootVerify: (deploymentId: string) => Promise<void>;
}) {
  return (
    <>
      {rebootPendingCount > 0 && canOperate && (
        <div className="rounded-lg border border-amber-300 bg-amber-50 p-3.5 text-xs space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-semibold text-amber-950">
              Controlled Reboot Required ({rebootPendingCount} target(s) staged, NOT yet Compliant)
            </div>
            {postPatchRebootMode === 'Suppress' && (
              <span className="text-[11px] font-medium text-amber-900">Policy: Reboots Suppressed</span>
            )}
          </div>
          <p className="text-amber-900">
            Choose staggered batches, an immediate restart, or verify endpoints that have already rebooted.
          </p>
          {onRebootOrchestrate && (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <select
                aria-label="Reboot orchestration strategy"
                value={rebootStrategy}
                onChange={(e) =>
                  setRebootStrategy(e.target.value as 'Staggered' | 'Immediate' | 'VerifyOnly')
                }
                className="rounded border border-amber-300 bg-white px-2.5 py-1.5 text-slate-800"
              >
                <option value="Staggered">Staggered Waves + Verify</option>
                <option value="Immediate">Immediate Reboot + Verify</option>
                <option value="VerifyOnly">Verify Already Rebooted</option>
              </select>
              {rebootStrategy !== 'VerifyOnly' && (
                <select
                  aria-label="Reboot grace delay"
                  value={rebootDelaySec}
                  onChange={(e) => setRebootDelaySec(Number(e.target.value))}
                  className="rounded border border-amber-300 bg-white px-2.5 py-1.5 text-slate-800 font-mono"
                >
                  <option value={15}>Delay: 15s grace</option>
                  <option value={30}>Delay: 30s grace</option>
                  <option value={60}>Delay: 60s grace</option>
                </select>
              )}
              {rebootStrategy === 'Staggered' && (
                <select
                  aria-label="Staggered wave batch size"
                  value={rebootBatchSize}
                  onChange={(e) => setRebootBatchSize(Number(e.target.value))}
                  className="rounded border border-amber-300 bg-white px-2.5 py-1.5 text-slate-800 font-mono"
                >
                  <option value={1}>Wave size: 1 host</option>
                  <option value={2}>Wave size: 2 hosts</option>
                  <option value={4}>Wave size: 4 hosts</option>
                </select>
              )}
            </div>
          )}
          {onRebootOrchestrate && postPatchRebootMode === 'Suppress' && rebootStrategy !== 'VerifyOnly' && (
            <label className="flex items-center gap-2 text-[11px] text-amber-950 cursor-pointer">
              <input
                type="checkbox"
                checked={overrideSuppress}
                onChange={(e) => setOverrideSuppress(e.target.checked)}
              />
              <span>Override global Suppress Reboot policy for this rollout</span>
            </label>
          )}
          <div className="flex flex-wrap items-center gap-2">
            {onRebootOrchestrate ? (
              <button
                type="button"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await onRebootOrchestrate(deployment.id, {
                      strategy: rebootStrategy,
                      delaySeconds: rebootDelaySec,
                      batchSize: rebootBatchSize,
                      overrideSuppress,
                    });
                  } finally {
                    setBusy(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-amber-700 text-white font-medium hover:bg-amber-800 disabled:opacity-50"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>
                  {busy
                    ? 'Orchestrating…'
                    : rebootStrategy === 'VerifyOnly'
                      ? 'Verify Reboot & Compliance'
                      : `Run ${rebootStrategy} Reboot & Verify`}
                </span>
              </button>
            ) : (
              <button
                type="button"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await onRebootVerify(deployment.id);
                  } finally {
                    setBusy(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-amber-700 text-white font-medium hover:bg-amber-800 disabled:opacity-50"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Complete Reboot &amp; Run Verification Scan</span>
              </button>
            )}
          </div>
        </div>
      )}

      {deployment.rebootOrchestration && (
        <div className="rounded-lg border border-slate-200 bg-slate-50 p-3.5 space-y-2 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-semibold text-slate-900">
              Post-Patch Reboot Orchestration ({deployment.rebootOrchestration.strategy})
            </span>
            <span className="font-mono text-[11px] text-slate-500 tabular-nums">
              {formatShortDate(deployment.rebootOrchestration.completedAt)}
            </span>
          </div>
          <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] font-mono tabular-nums">
            <span className="text-emerald-700">{deployment.rebootOrchestration.rebootedAndVerifiedCount} verified</span>
            {deployment.rebootOrchestration.triggeredCount > 0 && (
              <span className="text-blue-700">{deployment.rebootOrchestration.triggeredCount} rebooting</span>
            )}
            {deployment.rebootOrchestration.suppressedCount > 0 && (
              <span className="text-slate-600">{deployment.rebootOrchestration.suppressedCount} suppressed</span>
            )}
            {deployment.rebootOrchestration.failedCount > 0 && (
              <span className="text-red-700">{deployment.rebootOrchestration.failedCount} failed</span>
            )}
          </div>
          <div className="border border-slate-200 rounded bg-white divide-y divide-slate-100">
            {deployment.rebootOrchestration.targets.map((rt, idx) => (
              <div key={`${deployment.rebootOrchestration!.jobId}-${rt.assetId}`} className="p-2 text-[11px] flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <span className="font-mono font-semibold text-slate-800">{rt.hostname}</span>
                  <span className="text-slate-500 ml-2">
                    Wave {rt.wave ?? Math.floor(idx / Math.max(1, deployment.rebootOrchestration!.batchSize)) + 1} · {rt.detail}
                  </span>
                </div>
                <StatusBadge label={rt.status} compact />
              </div>
            ))}
          </div>
        </div>
      )}
    </>
  );
}
