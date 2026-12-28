import { Clock, RotateCcw, ShieldCheck } from 'lucide-react';
import type { Deployment } from '../../../../shared/types/index.ts';
import { formatShortDate, StatusBadge } from '../../ui/StatusBadge.tsx';

export function InstallVerificationReport({
  summary,
}: {
  summary: NonNullable<Deployment['executionSummary']>;
}) {
  return (
    <div className="rounded-lg border border-slate-200 bg-slate-50 p-3.5 space-y-2.5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-3.5 h-3.5 text-blue-700" />
          <span className="font-semibold text-slate-900">Install Verification Report</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="font-mono text-[10px] text-slate-500">
            {Math.max(1, Math.round(summary.timeoutPerDeviceMs / 60_000))}m timeout cap
          </span>
          <StatusBadge label={summary.overallStatus} compact />
        </div>
      </div>
      <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] font-mono tabular-nums text-slate-700">
        <span className="text-emerald-700">{summary.succeededCount} verified</span>
        {summary.rebootRequiredCount > 0 && (
          <span className="text-amber-700">{summary.rebootRequiredCount} reboot req</span>
        )}
        {summary.deferredCount > 0 && (
          <span className="text-amber-700 font-semibold inline-flex items-center gap-1">
            <Clock className="w-3 h-3" />
            {summary.deferredCount} deferred (auto-retry in 3m)
          </span>
        )}
        {summary.retriedCount > 0 && (
          <span className="text-blue-700">{summary.retriedCount} auto-retried</span>
        )}
        {summary.skippedCount > 0 && (
          <span className="text-slate-600">{summary.skippedCount} skipped</span>
        )}
        {(summary.skippedExcludedCount ?? 0) > 0 && (
          <span className="text-slate-600">{summary.skippedExcludedCount} skipped (excluded)</span>
        )}
        {(summary.unverifiedCount ?? 0) > 0 && (
          <span className="text-amber-700">{summary.unverifiedCount} unverified</span>
        )}
        {(summary.notExecutedCount ?? 0) > 0 && (
          <span className="text-slate-600">{summary.notExecutedCount} not executed</span>
        )}
        {(summary.authFailedCount ?? 0) > 0 && (
          <span className="text-red-700 font-semibold">{summary.authFailedCount} Auth Failed</span>
        )}
        {(summary.safetyFailedCount ?? 0) > 0 && (
          <span className="text-red-700 font-semibold">{summary.safetyFailedCount} Safety Failed</span>
        )}
        {(summary.execFailedCount ?? 0) > 0 && (
          <span className="text-red-700 font-semibold">{summary.execFailedCount} Exec Failed</span>
        )}
        {(summary.wakeTimeoutCount ?? 0) > 0 && (
          <span className="text-red-700 font-semibold">{summary.wakeTimeoutCount} Failed: Wake timeout</span>
        )}
        {summary.failedCount > 0 && (
          <span className="text-red-700 font-semibold">{summary.failedCount} failed total</span>
        )}
      </div>
      <div className="border border-slate-200 rounded bg-white divide-y divide-slate-100">
        {summary.targets.map((et) => (
          <div key={`${summary.jobId}-${et.assetId}`} className="p-2.5 text-[11px] space-y-1">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono font-semibold text-slate-800 truncate">{et.hostname}</span>
              <div className="flex items-center gap-2 shrink-0">
                <span className="font-mono text-[10px] text-slate-500 tabular-nums">
                  {et.durationMs >= 1000 ? `${(et.durationMs / 1000).toFixed(1)}s` : `${et.durationMs}ms`}
                  {et.attemptsMade > 1 ? ` · ${et.attemptsMade} tries` : ''}
                </span>
                <StatusBadge
                  label={
                    et.skippedExcluded
                      ? 'Skipped (Excluded)'
                      : et.failureType === 'Wake Timeout'
                        ? 'Failed: Wake timeout'
                        : et.failureType || et.status
                  }
                  compact
                />
              </div>
            </div>
            <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-[10px] text-slate-600">
              {et.verifiedInstalled && (
                <span className="text-emerald-700 font-medium">Post-install verified</span>
              )}
              {et.retriedTransientError && (
                <span className="text-blue-700">Retried once on transient error</span>
              )}
              {et.safetyCheck && (
                <>
                  <span className={et.safetyCheck.safe ? 'text-emerald-700' : 'text-amber-800'}>
                    Pre-check: {et.safetyCheck.safe ? 'Clear' : et.safetyCheck.reason || 'Blocked'}
                  </span>
                  {et.safetyCheck.restorePointStatus && et.safetyCheck.restorePointStatus !== 'Skipped' && (
                    <span className="text-slate-700">Restore Point: {et.safetyCheck.restorePointStatus}</span>
                  )}
                  {et.safetyCheck.bitlockerSuspended && (
                    <span className="text-blue-700 font-medium">BitLocker suspended (1 reboot)</span>
                  )}
                </>
              )}
              {et.deferredRetryScheduledAt && (
                <span className="text-amber-800 font-medium">
                  Auto-retry at {formatShortDate(et.deferredRetryScheduledAt)}
                </span>
              )}
              {et.deferredRetryAttempted && !et.verifiedInstalled && (
                <span className="text-slate-600">3m background retry already attempted</span>
              )}
            </div>
            {et.error && <div className="text-[10px] text-red-700 break-words">{et.error}</div>}
          </div>
        ))}
      </div>
    </div>
  );
}

export function RollbackVerificationReport({
  summary,
}: {
  summary: NonNullable<Deployment['rollbackSummary']>;
}) {
  return (
    <div className="rounded-lg border border-slate-200 bg-slate-50 p-3.5 space-y-2.5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <RotateCcw className="w-3.5 h-3.5 text-slate-700" />
          <span className="font-semibold text-slate-900">Rollback Verification Report</span>
        </div>
        <div className="flex items-center gap-2">
          <StatusBadge label={summary.overallStatus} compact />
        </div>
      </div>
      <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] font-mono tabular-nums text-slate-700">
        <span className="text-emerald-700">{summary.revertedCount} reverted</span>
        {summary.rebootRequiredCount > 0 && (
          <span className="text-amber-700">{summary.rebootRequiredCount} reboot req</span>
        )}
        {summary.queuedCount > 0 && (
          <span className="text-blue-700">{summary.queuedCount} queued</span>
        )}
        {summary.cancelledCount > 0 && (
          <span className="text-slate-600">{summary.cancelledCount} cancelled</span>
        )}
        {summary.failedCount > 0 && (
          <span className="text-red-700 font-semibold">{summary.failedCount} failed</span>
        )}
      </div>
      <p className="text-[11px] text-slate-600">
        Initiated by <span className="font-medium text-slate-800">{summary.initiatedByName}</span> at{' '}
        {formatShortDate(summary.initiatedAt)} · {summary.reason}
      </p>
      <div className="border border-slate-200 rounded bg-white divide-y divide-slate-100">
        {summary.targets.map((rt) => (
          <div key={`${summary.jobId}-${rt.assetId}`} className="p-2.5 text-[11px] space-y-1">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono font-semibold text-slate-800 truncate">{rt.hostname}</span>
              <div className="flex items-center gap-2 shrink-0">
                <span className="text-[10px] text-slate-500">
                  {rt.verifiedReverted
                    ? 'Verified'
                    : rt.mode === 'connector-queued'
                      ? 'Awaiting connector'
                      : rt.mode === 'control-plane-only'
                        ? 'Record only'
                        : 'Pending'}
                </span>
                <StatusBadge label={rt.status} compact />
              </div>
            </div>
            {rt.error && <div className="text-[10px] text-red-700 break-words">{rt.error}</div>}
          </div>
        ))}
      </div>
    </div>
  );
}
