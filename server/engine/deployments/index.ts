import crypto from 'node:crypto';
import type {
  Deployment,
  DeploymentTarget,
  DeploymentTargetExecutionReport,
  MaintenanceWindow,
  PatchPulseDatabase,
  UserAccount,
} from '../../../shared/types/index.ts';
import { isLocalHostAsset } from '../../adapters/index.ts';
import {
  getActivityAbortSignal,
  isActivityCancelled,
  setActivityProgress,
  startActivity,
} from '../../logging-audit/index.ts';
import { findVerifiedStagedPatchForUpdate } from '../../patch-repo/index.ts';
import { getCurrentTenantId } from '../../storage/index.ts';
import {
  checkpointDatabaseBestEffort,
  createAutoSnapshotBestEffort,
  persistDatabase,
} from '../context.ts';
import {
  orderAndBatchTargets,
  pushJobEvent,
  resolveConnectorForTargets,
} from '../deploymentHelpers.ts';
import { validateMaintenanceWindowEligibility } from '../gates.ts';
import {
  DEFERRED_RETRY_DELAY_MS,
  DEVICE_INSTALL_TIMEOUT_MS,
  runPreInstallSafetyCheck,
} from '../preInstallChecks.ts';
import { cancelDeferredInstallRetries } from '../retryTimers.ts';
import { applyBatchOutcomes, executeActiveBatch } from './batchRunner.ts';
import { dispatchToOnlineConnector } from './connectorDispatch.ts';
import { finalizeDeploymentRun } from './finalizeRun.ts';
import {
  ephemeralCredDeploymentIds,
  formatDelayLabel,
  getUnsavedDeployments,
  isDeploymentCredentialReentryRequired,
  isTransportSupportedForAsset,
  markDeploymentEphemeralCredentials,
  retrySaveDeployment,
} from './stateAndRetry.ts';
import { runTargetPreChecks } from './targetPreChecks.ts';
import type {
  DeployExecutorFn,
  RunDeploymentExecutionOptions,
  SafetyCheckerFn,
  UnsavedDeploymentRecord,
} from './types.ts';

export { cancelDeferredInstallRetries };

export {
  applyConnectorJobResult,
  executeDeploymentRollback,
  rollbackDeployment,
  verifyRebootedDeployment,
} from '../connectorResults.ts';

export { orchestratePostPatchReboots } from '../rebootOrchestration.ts';

export type {
  DeployExecutorFn,
  RunDeploymentExecutionOptions,
  SafetyCheckerFn,
  UnsavedDeploymentRecord,
};

export {
  getUnsavedDeployments,
  isDeploymentCredentialReentryRequired,
  isTransportSupportedForAsset,
  markDeploymentEphemeralCredentials,
  retrySaveDeployment,
};

export async function runDeploymentExecution(
  db: PatchPulseDatabase,
  deploymentId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  options?: RunDeploymentExecutionOptions
): Promise<{ deployment: Deployment; pausedDueToThreshold: boolean }> {
  const deployment = db.deployments.find((d) => d.id === deploymentId);
  if (!deployment) throw new Error('Deployment not found');
  if (deployment.status === 'Running') throw new Error('Deployment execution is already in progress.');
  if (deployment.status === 'Cancelled') throw new Error('Cancelled deployments cannot be executed.');
  const update = db.updates.find((u) => u.id === deployment.updateId);
  if (!update) throw new Error('Update not found');

  const approval = db.approvals.find((a) => a.deploymentId === deployment.id);
  if (approval && approval.status !== 'Approved') {
    throw new Error(`Deployment blocked: Approval ${approval.id} is ${approval.status} (${approval.decisions.length}/${approval.requiredApprovals} approvals)`);
  }

  const mw = deployment.maintenanceWindowId ? db.maintenanceWindows.find((m) => m.id === deployment.maintenanceWindowId) : null;
  if (deployment.maintenanceWindowId && !mw && !deployment.outsideWindowOverride) {
    throw new Error('Assigned maintenance window was not found.');
  }
  const winCheck = validateMaintenanceWindowEligibility(mw, deployment.outsideWindowOverride, options?.referenceIsoDate);
  if (!winCheck.valid) throw new Error(winCheck.reason);

  const failureThresholdPct = mw?.failureThresholdPercent ?? db.settings.defaultFailureThresholdPercent ?? 20;
  const maxConcurrentJobs = mw?.maxConcurrentJobs ?? 5;
  const sequencingStrategy: MaintenanceWindow['sequencingStrategy'] =
    options?.sequencingStrategy ?? mw?.sequencingStrategy ?? 'Rolling';
  const perDeviceTimeoutMs = options?.perDeviceTimeoutMs ?? DEVICE_INSTALL_TIMEOUT_MS;
  const deferredRetryDelayMs = options?.deferredRetryDelayMs ?? DEFERRED_RETRY_DELAY_MS;
  const isDeferredRetryPass = Boolean(options?.isDeferredRetryPass);
  const autoRollbackEnabled = options?.autoRollbackOnFailure ?? Boolean(db.settings.autoRollbackOnFailure);
  const delayLabel = formatDelayLabel(deferredRetryDelayMs);

  const allTargets = db.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  if (allTargets.length === 0) throw new Error('No deployment targets configured');

  const selectedIds =
    options?.targetAssetIds && options.targetAssetIds.length > 0
      ? new Set(options.targetAssetIds.map((id) => id.trim()).filter(Boolean))
      : null;
  const targets = selectedIds
    ? allTargets.filter((t) => selectedIds.has(t.assetId))
    : allTargets;
  if (targets.length === 0) {
    throw new Error('No matching deployment targets found.');
  }

  const assetById = new Map(db.assets.map((a) => [a.id, a]));
  const hasRemoteTargets = targets.some((t) => {
    const a = assetById.get(t.assetId);
    return a ? !isLocalHostAsset(a) : false;
  });
  if (
    hasRemoteTargets &&
    isDeploymentCredentialReentryRequired(deployment) &&
    !options?.ephemeralDomainCtx &&
    !options?.overrideCredentialRefId
  ) {
    const err = new Error(
      'One-time credentials were cleared on restart. Please enter credentials again before retrying.'
    ) as Error & { code?: string };
    err.code = 'CREDENTIAL_REENTRY_REQUIRED';
    throw err;
  }
  if (options?.ephemeralDomainCtx) {
    ephemeralCredDeploymentIds.add(deployment.id);
    deployment.requiresCredentialReentry = true;
  } else if (options?.overrideCredentialRefId) {
    deployment.requiresCredentialReentry = false;
  }

  // Cancel any pending deferred retry timers for targets about to execute immediately.
  for (const t of targets) {
    cancelDeferredInstallRetries(deployment.id, t.assetId);
  }

  const updateByExternalId = new Map(db.updates.map((u) => [u.externalId, u]));
  const assetUpdateByKey = new Map(db.assetUpdates.map((au) => [`${au.assetId}|${au.updateId}`, au]));

  for (const target of targets) {
    const asset = assetById.get(target.assetId);
    if (!asset) continue;
    for (const preExtId of update.prerequisites) {
      const preUpd = updateByExternalId.get(preExtId);
      const preAu = preUpd ? assetUpdateByKey.get(`${asset.id}|${preUpd.id}`) : null;
      if (preAu && preAu.status !== 'Compliant') {
        throw new Error(`Deployment blocked: ${asset.hostname} has unmet prerequisite ${preExtId}.`);
      }
    }
  }

  const primaryConnectorId = resolveConnectorForTargets(db, targets, assetById);
  const primaryConnector = db.connectors.find((c) => c.id === primaryConnectorId);
  const priorJobCount = db.jobs.filter((j) => j.deploymentId === deployment.id).length;
  const jobId = `job-${crypto.randomUUID().slice(0, 8)}`;
  const nowStart = new Date().toISOString();

  const reportByAssetId = new Map<string, DeploymentTargetExecutionReport>();
  if (deployment.executionSummary?.targets) {
    for (const existing of deployment.executionSummary.targets) {
      reportByAssetId.set(existing.assetId, { ...existing });
    }
  }
  const setReport = (entry: DeploymentTargetExecutionReport) => {
    reportByAssetId.set(entry.assetId, entry);
  };

  const hbMs = primaryConnector ? Date.parse(primaryConnector.lastHeartbeatAt) : NaN;
  const connectorHeartbeatStale =
    Boolean(primaryConnector && primaryConnector.status === 'Online') &&
    (!Number.isFinite(hbMs) || Date.now() - hbMs > 15 * 60_000);
  if (primaryConnector && (primaryConnector.status === 'Offline' || connectorHeartbeatStale)) {
    deployment.status = 'Paused';
    deployment.pausedReason = connectorHeartbeatStale
      ? `Assigned connector ${primaryConnector.name} (${primaryConnector.site}) missed heartbeats (>15m); deployment paused before dispatch.`
      : `Assigned connector ${primaryConnector.name} (${primaryConnector.site}) is Offline; deployment paused before dispatch.`;
    db.jobs.unshift({
      id: jobId,
      deploymentId: deployment.id,
      connectorId: primaryConnectorId,
      jobType: 'Deployment',
      state: 'Paused',
      idempotencyKey: `idem-${deployment.id}-r${priorJobCount + 1}`,
      attempts: priorJobCount + 1,
      maxRetries: 3,
      timeoutSeconds: Math.round(perDeviceTimeoutMs / 1000),
      targetAssetIds: targets.map((t) => t.assetId),
      createdAt: nowStart,
      updatedAt: nowStart,
    });
    pushJobEvent(db, jobId, deployment.id, null, 'ERROR', deployment.pausedReason);
    if (!options?.skipPersist) persistDatabase();
    throw new Error(deployment.pausedReason);
  }

  const effectiveTenantId = options?.tenantId || getCurrentTenantId();
  const stagedMatch =
    db.settings.preferLocalPatchRepo || db.settings.requireCentralRepoOnly
      ? findVerifiedStagedPatchForUpdate(db, update.id, effectiveTenantId)
      : null;

  if (db.settings.requireCentralRepoOnly && !stagedMatch) {
    deployment.status = 'Paused';
    deployment.pausedReason = `Central repository enforcement is enabled, but no verified staged package for ${update.externalId} was found in "${db.settings.localPatchRepoPath}". Stage or collect the package into the central repository folder before updating devices.`;
    pushJobEvent(db, jobId, deployment.id, null, 'ERROR', deployment.pausedReason, 'evt');
    if (!options?.skipPersist) persistDatabase();
    throw new Error(deployment.pausedReason);
  }

  const stagedRelPath = stagedMatch
    ? (stagedMatch.record.relativePath || stagedMatch.record.filename)
        .replace(/^\/+/, '')
        .split('/')
        .filter(Boolean)
        .map(encodeURIComponent)
        .join('/')
    : '';
  const jobStagedPatch = stagedMatch
    ? {
        filename: stagedMatch.record.filename,
        sha256: stagedMatch.record.sha256,
        downloadPath: `/api/patch-repo/files/${stagedRelPath}`,
      }
    : null;

  if (!options?.deployExecutor && hasRemoteTargets && primaryConnector && primaryConnector.status === 'Online') {
    return dispatchToOnlineConnector({
      db,
      deployment,
      actor,
      targets,
      assetById,
      primaryConnector,
      primaryConnectorId,
      jobId,
      priorJobCount,
      nowStart,
      perDeviceTimeoutMs,
      deferredRetryDelayMs,
      isDeferredRetryPass,
      jobStagedPatch,
      reportByAssetId,
      setReport,
      skipPersist: options?.skipPersist,
    });
  }

  createAutoSnapshotBestEffort(`deploy-${deployment.id}`, { skipPersist: options?.skipPersist });

  deployment.status = 'Running';
  deployment.startedAt = deployment.startedAt ?? nowStart;
  deployment.pausedReason = null;

  const runningJob = {
    id: jobId,
    deploymentId: deployment.id,
    connectorId: primaryConnectorId,
    jobType: 'Deployment' as const,
    state: 'Running' as const,
    idempotencyKey: `idem-${deployment.id}-r${priorJobCount + 1}`,
    attempts: priorJobCount + 1,
    maxRetries: 3,
    timeoutSeconds: Math.round(perDeviceTimeoutMs / 1000),
    targetAssetIds: targets.map((t) => t.assetId),
    stagedPatch: jobStagedPatch,
    createdAt: nowStart,
    updatedAt: nowStart,
  };
  db.jobs.unshift(runningJob);

  const emitCheckpoint = () => {
    runningJob.updatedAt = new Date().toISOString();
    checkpointDatabaseBestEffort({
      skipPersist: options?.skipPersist,
      onCheckpoint: options?.onCheckpoint,
    });
  };
  emitCheckpoint();

  if (primaryConnector && primaryConnector.status === 'Degraded') {
    pushJobEvent(
      db,
      jobId,
      deployment.id,
      null,
      'WARN',
      `Primary connector ${primaryConnector.name} (${primaryConnector.site}) reports Degraded status; monitoring latency closely.`
    );
  }

  const actId = effectiveTenantId
    ? startActivity(effectiveTenantId, {
        kind: 'deployment',
        title: isDeferredRetryPass
          ? `Retry Install: ${deployment.name}`
          : `Installing: ${deployment.name}`,
        targetLabel:
          targets.length === 1
            ? assetById.get(targets[0].assetId)?.hostname || targets[0].assetId
            : `${targets.length} device(s)`,
        currentStep: `Preparing pre-install safety checks for ${update.externalId}`,
        currentCommand: null,
        totalCount: targets.length,
      })
    : null;
  const abortSignal =
    effectiveTenantId && actId
      ? getActivityAbortSignal(effectiveTenantId, actId) ?? undefined
      : undefined;

  let failureCountThisRun = 0;
  let pausedDueToThreshold = false;
  const succeededThisRunAssetIds: string[] = [];
  let stoppedByUser = false;
  let processed = 0;

  try {
    const runnableTargets: DeploymentTarget[] = [];
    for (const target of targets) {
      if (target.status === 'Succeeded' && !selectedIds) {
        continue;
      } else if (
        (target.status === 'Cancelled' || target.status === 'Reboot Required' || target.status === 'Rolled Back') &&
        !selectedIds
      ) {
        continue;
      } else if (target.attempts >= 3 && target.status === 'Failed' && !selectedIds) {
        failureCountThisRun++;
        pushJobEvent(db, jobId, deployment.id, target.assetId, 'ERROR', `Max retry limit (3/3) reached for target ${target.assetId}; manual remediation required.`);
      } else {
        runnableTargets.push(target);
      }
    }

    const batches = orderAndBatchTargets(runnableTargets, db.assets, sequencingStrategy, maxConcurrentJobs);
    if (batches.length > 0) {
      pushJobEvent(
        db,
        jobId,
        deployment.id,
        null,
        'INFO',
        `${isDeferredRetryPass ? 'Background retry pass' : 'Dispatched'} via ${primaryConnectorId} | Strategy: ${sequencingStrategy} | Max concurrent: ${maxConcurrentJobs} | Waves: ${batches.length} | Timeout: ${formatDelayLabel(perDeviceTimeoutMs)}/device`
      );
    }

    const runDiskPreCheck = (mw?.preHealthChecks ?? ['Disk space check']).some((h) => h.toLowerCase().includes('disk'));
    const safetyChecker = options?.safetyChecker ?? runPreInstallSafetyCheck;
    const retryBackoffMs = perDeviceTimeoutMs < 5_000 ? 25 : 2_000;

    for (let bIdx = 0; bIdx < batches.length; bIdx++) {
      const batch = batches[bIdx];

      if (
        (effectiveTenantId && actId && isActivityCancelled(effectiveTenantId, actId)) ||
        abortSignal?.aborted
      ) {
        stoppedByUser = true;
        for (const target of batch) {
          const asset = assetById.get(target.assetId);
          setReport({
            assetId: target.assetId,
            hostname: asset?.hostname ?? target.assetId,
            status: 'Stopped',
            adapterUsed: 'Stopped by user',
            attemptsMade: target.attempts,
            retriedTransientError: false,
            deferredRetryScheduledAt: null,
            deferredRetryAttempted: isDeferredRetryPass,
            safetyCheck: null,
            verifiedInstalled: false,
            durationMs: 0,
            error: 'Install stopped by user before processing this device.',
            completedAt: new Date().toISOString(),
          });
          processed++;
        }
        if (effectiveTenantId && actId) {
          setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
        }
        continue;
      }

      if (pausedDueToThreshold) {
        for (const target of batch) {
          const asset = assetById.get(target.assetId);
          target.status = 'Paused';
          setReport({
            assetId: target.assetId,
            hostname: asset?.hostname ?? target.assetId,
            status: 'Skipped',
            adapterUsed: 'Threshold Guard',
            attemptsMade: target.attempts,
            retriedTransientError: false,
            deferredRetryScheduledAt: null,
            deferredRetryAttempted: isDeferredRetryPass,
            safetyCheck: null,
            verifiedInstalled: false,
            durationMs: 0,
            error: `Paused after failure threshold (${failureThresholdPct}%) was reached.`,
            completedAt: new Date().toISOString(),
          });
          pushJobEvent(db, jobId, deployment.id, target.assetId, 'WARN', `Skipped ${asset?.hostname ?? target.assetId} (wave ${bIdx + 1}) — rollout automatically paused after reaching failure threshold (${failureThresholdPct}%)`);
          processed++;
        }
        if (effectiveTenantId && actId) {
          setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
        }
        continue;
      }

      pushJobEvent(db, jobId, deployment.id, null, 'INFO', `Starting wave ${bIdx + 1}/${batches.length} (${batch.length} target(s)) under ${sequencingStrategy} sequencing`);

      const preResult = await runTargetPreChecks({
        db,
        deployment,
        update,
        actor,
        batch,
        allTargetsCount: allTargets.length,
        assetById,
        assetUpdateByKey,
        jobId,
        effectiveTenantId,
        actId,
        abortSignal,
        options,
        runDiskPreCheck,
        safetyChecker,
        deferredRetryDelayMs,
        delayLabel,
        isDeferredRetryPass,
        failureThresholdPct,
        failureCountThisRun,
        pausedDueToThreshold,
        processed,
        setReport,
        emitCheckpoint,
        executePass: runDeploymentExecution,
      });
      failureCountThisRun = preResult.failureCountThisRun;
      pausedDueToThreshold = preResult.pausedDueToThreshold;
      processed = preResult.processed;

      const batchOutcomes = await executeActiveBatch({
        db,
        deployment,
        update,
        actor,
        activeBatch: preResult.activeBatch,
        stagedMatch,
        jobId,
        effectiveTenantId,
        actId,
        abortSignal,
        perDeviceTimeoutMs,
        retryBackoffMs,
        options,
      });

      const applied = applyBatchOutcomes({
        db,
        deployment,
        update,
        batchOutcomes,
        assetUpdateByKey,
        allTargetsCount: allTargets.length,
        jobId,
        effectiveTenantId,
        isDeferredRetryPass,
        failureThresholdPct,
        failureCountThisRun,
        pausedDueToThreshold,
        stoppedByUser,
        processed,
        succeededThisRunAssetIds,
        setReport,
        emitCheckpoint,
      });
      failureCountThisRun = applied.failureCountThisRun;
      pausedDueToThreshold = applied.pausedDueToThreshold;
      stoppedByUser = applied.stoppedByUser;
      processed = applied.processed;

      if (effectiveTenantId && actId) {
        setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
      }
    }
  } finally {
    await finalizeDeploymentRun({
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
    });
  }

  return { deployment, pausedDueToThreshold };
}
