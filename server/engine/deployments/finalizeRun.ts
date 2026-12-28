import { analyzeRolloutFailures } from '../../../shared/errorHints.ts';
import type {
  Deployment,
  DeploymentExecutionSummary,
  DeploymentTarget,
  DeploymentTargetExecutionReport,
  PatchPulseDatabase,
  UserAccount,
} from '../../../shared/types/index.ts';
import { finishActivity } from '../../logging-audit/index.ts';
import { appendAudit, persistDatabase } from '../context.ts';
import { pushJobEvent } from '../deploymentHelpers.ts';
import { executeDeploymentRollback, rollbackDeployment } from '../rollback/index.ts';
import { finalizeExecutionSummary, unsavedDeployments } from './stateAndRetry.ts';
import type { RunDeploymentExecutionOptions } from './types.ts';

export async function finalizeDeploymentRun(params: {
  db: PatchPulseDatabase;
  deployment: Deployment;
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>;
  allTargets: DeploymentTarget[];
  reportByAssetId: Map<string, DeploymentTargetExecutionReport>;
  jobId: string;
  nowStart: string;
  effectiveTenantId: string;
  actId: string | null;
  perDeviceTimeoutMs: number;
  deferredRetryDelayMs: number;
  delayLabel: string;
  failureThresholdPct: number;
  autoRollbackEnabled: boolean;
  isDeferredRetryPass: boolean;
  pausedDueToThreshold: boolean;
  stoppedByUser: boolean;
  succeededThisRunAssetIds: string[];
  options?: RunDeploymentExecutionOptions;
}): Promise<void> {
  const {
    db,
    deployment,
    actor,
    allTargets,
    reportByAssetId,
    jobId,
    nowStart,
    effectiveTenantId,
    actId,
    perDeviceTimeoutMs,
    deferredRetryDelayMs,
    delayLabel,
    failureThresholdPct,
    autoRollbackEnabled,
    isDeferredRetryPass,
    pausedDueToThreshold,
    stoppedByUser,
    succeededThisRunAssetIds,
    options,
  } = params;

  const nowEnd = new Date().toISOString();
  let autoRollbackTriggered = false;

  const targetReports = Array.from(reportByAssetId.values());
  const rootCause = analyzeRolloutFailures(targetReports);
  const rootCauseSummary = rootCause
    ? `${rootCause.summary} Next step: ${rootCause.suggestedAction}`
    : null;

  if (pausedDueToThreshold && autoRollbackEnabled && succeededThisRunAssetIds.length > 0 && !stoppedByUser) {
    try {
      const rbReason = `Automatic rollback after reaching ${failureThresholdPct}% failure threshold`;
      if (options?.deployExecutor || options?.skipPersist) {
        rollbackDeployment(db, deployment.id, actor, rbReason, {
          targetAssetIds: succeededThisRunAssetIds,
          skipPersist: true,
        });
      } else {
        await executeDeploymentRollback(db, deployment.id, actor, rbReason, {
          targetAssetIds: succeededThisRunAssetIds,
          skipPersist: true,
          tenantId: effectiveTenantId,
          ephemeralDomainCtx: options?.ephemeralDomainCtx,
          overrideCredentialRefId: options?.overrideCredentialRefId,
        });
      }
      autoRollbackTriggered = true;
      pushJobEvent(
        db,
        jobId,
        deployment.id,
        null,
        'WARN',
        `Automatic rollback triggered for ${succeededThisRunAssetIds.length} wave target(s) because failure threshold (${failureThresholdPct}%) was breached.`
      );
    } catch (rbErr) {
      pushJobEvent(
        db,
        jobId,
        deployment.id,
        null,
        'ERROR',
        `Automatic rollback failed: ${rbErr instanceof Error ? rbErr.message : 'Unable to revert target(s)'}`
      );
    }
  }

  const summary: DeploymentExecutionSummary = {
    jobId,
    initiatedByUserId: actor.id,
    initiatedByName: actor.name,
    initiatedAt: nowStart,
    completedAt: nowEnd,
    timeoutPerDeviceMs: perDeviceTimeoutMs,
    deferredRetryDelayMs,
    overallStatus: 'Completed',
    succeededCount: 0,
    rebootRequiredCount: 0,
    deferredCount: 0,
    skippedCount: 0,
    failedCount: 0,
    queuedCount: 0,
    retriedCount: 0,
    autoRollbackTriggered,
    rootCauseSummary,
    targets: targetReports,
  };
  finalizeExecutionSummary(summary, nowEnd, stoppedByUser, pausedDueToThreshold);
  deployment.executionSummary = summary;

  // Recompute deployment-level counters across ALL targets so selective retries stay accurate.
  const totalSuccess = allTargets.filter((t) => t.status === 'Succeeded').length;
  const totalFailure = allTargets.filter((t) => t.status === 'Failed').length;
  const totalRebootPending = allTargets.filter((t) => t.status === 'Reboot Required').length;
  const totalSkipped = allTargets.filter((t) => t.status === 'Skipped').length;
  const totalDeferred = summary.deferredCount;
  const totalStillPending = allTargets.filter((t) => t.status === 'Queued' || t.status === 'Paused').length;

  deployment.successCount = totalSuccess;
  deployment.failureCount = totalFailure;

  if (stoppedByUser) {
    deployment.status = 'Paused';
    deployment.pausedReason = 'Installation stopped by user. Review the Install Verification Report and retry remaining devices when ready.';
    deployment.completedAt = null;
  } else if (pausedDueToThreshold) {
    deployment.status = 'Paused';
    deployment.completedAt = null;
    if (autoRollbackTriggered && deployment.pausedReason) {
      deployment.pausedReason = `${deployment.pausedReason} Automatic rollback reverted ${succeededThisRunAssetIds.length} earlier target(s).`;
    }
    if (rootCauseSummary && deployment.pausedReason && !deployment.pausedReason.includes(rootCauseSummary)) {
      deployment.pausedReason = `${deployment.pausedReason} ${rootCauseSummary}`;
    }
  } else if (totalDeferred > 0) {
    deployment.status = 'Paused';
    deployment.pausedReason = `${totalDeferred} target(s) deferred due to pending shutdown, reboot, or active installer lock. Automatic retry scheduled in ${delayLabel}.`;
    deployment.completedAt = null;
  } else if (totalRebootPending > 0) {
    deployment.status = 'Paused';
    deployment.pausedReason = `Awaiting controlled reboot and post-reboot verification scan on ${totalRebootPending} target(s). Targets are NOT Compliant until verified.`;
    deployment.completedAt = null;
  } else if (totalFailure > 0 && totalSuccess > 0) {
    deployment.status = 'Partially Completed';
    deployment.completedAt = nowEnd;
    deployment.pausedReason = `${totalSuccess} succeeded, ${totalFailure} failed${totalSkipped > 0 ? `, ${totalSkipped} skipped` : ''}.${rootCauseSummary ? ` ${rootCauseSummary}` : ' Use per-device Retry to finish remaining targets.'}`;
  } else if (totalFailure > 0) {
    deployment.status = 'Failed';
    deployment.completedAt = nowEnd;
    deployment.pausedReason = rootCauseSummary || allTargets.find((t) => t.lastError)?.lastError || 'Deployment failed on target device(s).';
  } else if (totalSkipped > 0 || totalStillPending > 0) {
    deployment.status = 'Partially Completed';
    deployment.completedAt = nowEnd;
    deployment.pausedReason =
      totalSkipped > 0
        ? 'Completed ready targets; blocked/offline targets were skipped and remain unresolved.'
        : 'Selected targets completed; remaining devices are still queued or paused.';
  } else {
    deployment.status = 'Completed';
    deployment.completedAt = nowEnd;
    deployment.pausedReason = null;
  }

  const job = db.jobs.find((j) => j.id === jobId);
  if (job) {
    job.state = deployment.status;
    job.updatedAt = nowEnd;
  }

  if (effectiveTenantId && actId) {
    finishActivity(
      effectiveTenantId,
      actId,
      stoppedByUser || totalDeferred > 0 || totalFailure > 0 || totalSkipped > 0 || totalRebootPending > 0
        ? totalFailure > 0 && totalSuccess === 0
          ? 'failed'
          : 'warning'
        : 'completed',
      `${summary.succeededCount} verified, ${summary.deferredCount} deferred, ${summary.skippedCount} skipped, ${summary.failedCount} failed`
    );
  }

  appendAudit(
    db,
    actor,
    pausedDueToThreshold
      ? 'DEPLOYMENT_AUTO_PAUSED'
      : totalDeferred > 0
        ? 'DEPLOYMENT_DEFERRED_RETRY'
        : totalRebootPending > 0
          ? 'DEPLOYMENT_AWAITING_REBOOT'
          : stoppedByUser
            ? 'DEPLOYMENT_STOPPED'
            : isDeferredRetryPass
              ? 'DEPLOYMENT_DEFERRED_RETRY_COMPLETED'
              : 'DEPLOYMENT_EXECUTED',
    'Deployment',
    deployment.id,
    deployment.name,
    'Approved / Running',
    `${deployment.status} (${totalSuccess} verified, ${totalDeferred} deferred, ${totalRebootPending} reboot pending, ${totalSkipped} skipped, ${totalFailure} failed)`,
    deployment.pausedReason || 'Live adapter execution completed.'
  );

  const totalUnverified = allTargets.filter((t) => t.status === 'Unverified').length;
  const totalNotExecuted = allTargets.filter((t) => t.status === 'Not executed').length;
  if (deployment.status === 'Completed' && (totalUnverified > 0 || totalNotExecuted > 0)) {
    deployment.status = 'Partially Completed';
    deployment.pausedReason = `${totalSuccess} verified${totalUnverified > 0 ? `, ${totalUnverified} unverified (rescan later)` : ''}${totalNotExecuted > 0 ? `, ${totalNotExecuted} not executed (unsupported transport)` : ''}.`;
  }

  if (!options?.skipPersist || options?.persistFn) {
    try {
      (options?.persistFn ?? persistDatabase)();
      deployment.unsavedError = null;
      deployment.unsavedAt = null;
      unsavedDeployments.delete(deployment.id);
    } catch (saveErr) {
      const msg = saveErr instanceof Error ? saveErr.message : 'Unable to save deployment results to SQLite.';
      deployment.status = 'Unsaved';
      deployment.unsavedError = msg;
      deployment.unsavedAt = nowEnd;
      summary.overallStatus = 'Unsaved';
      deployment.pausedReason = `Device changes finished, but saving results failed (${msg}). Click Retry Save — do NOT re-run the change.`;
      unsavedDeployments.set(deployment.id, {
        tenantId: effectiveTenantId,
        deploymentId: deployment.id,
        deploymentName: deployment.name,
        error: msg,
        at: nowEnd,
      });
      pushJobEvent(db, jobId, deployment.id, null, 'ERROR', `UNSAVED RESULT: ${deployment.pausedReason}`);
    }
  }
}
