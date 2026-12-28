import type {
  Asset,
  AssetUpdate,
  Deployment,
  DeploymentTarget,
  DeploymentTargetExecutionReport,
  PatchPulseDatabase,
  PreInstallSafetyCheck,
  UpdateItem,
  UserAccount,
} from '../../../shared/types/index.ts';
import { WORKFLOW_LIMITS } from '../../../shared/workflowLimits.ts';
import { isLocalHostAsset } from '../../adapters/index.ts';
import {
  addActivityStep,
  setActivityProgress,
  updateActivityStep,
} from '../../logging-audit/index.ts';
import { sendWakeOnLanPacket } from '../../services/wol.ts';
import { appendAudit } from '../context.ts';
import {
  maybePauseForFailureThreshold,
  pushJobEvent,
  resolveWindowsDeployCredentialContext,
} from '../deploymentHelpers.ts';
import { findActiveApprovedExclusion, sweepExpiredExclusions } from '../exclusions.ts';
import { abortableSleep } from '../preInstallChecks.ts';
import {
  formatDelayLabel,
  isTransportSupportedForAsset,
  scheduleDeferredInstallRetry,
} from './stateAndRetry.ts';
import type { RunDeploymentExecutionOptions, SafetyCheckerFn } from './types.ts';

export interface ActiveBatchItem {
  target: DeploymentTarget;
  asset: Asset;
  safetyCheck: PreInstallSafetyCheck | null;
  startedAtMs: number;
}

export async function runTargetPreChecks(params: {
  db: PatchPulseDatabase;
  deployment: Deployment;
  update: UpdateItem;
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>;
  batch: DeploymentTarget[];
  allTargetsCount: number;
  assetById: Map<string, Asset>;
  assetUpdateByKey: Map<string, AssetUpdate>;
  jobId: string;
  effectiveTenantId: string;
  actId: string | null;
  abortSignal?: AbortSignal;
  options?: RunDeploymentExecutionOptions;
  runDiskPreCheck: boolean;
  safetyChecker: SafetyCheckerFn;
  deferredRetryDelayMs: number;
  delayLabel: string;
  isDeferredRetryPass: boolean;
  failureThresholdPct: number;
  failureCountThisRun: number;
  pausedDueToThreshold: boolean;
  processed: number;
  setReport: (entry: DeploymentTargetExecutionReport) => void;
  emitCheckpoint: () => void;
  executePass: (
    db: PatchPulseDatabase,
    deploymentId: string,
    actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
    options?: RunDeploymentExecutionOptions
  ) => Promise<{ deployment: Deployment; pausedDueToThreshold: boolean }>;
}): Promise<{
  activeBatch: ActiveBatchItem[];
  failureCountThisRun: number;
  pausedDueToThreshold: boolean;
  processed: number;
}> {
  const {
    db,
    deployment,
    update,
    actor,
    batch,
    allTargetsCount,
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
    setReport,
    emitCheckpoint,
    executePass,
  } = params;

  let { failureCountThisRun, pausedDueToThreshold, processed } = params;
  const activeBatch: ActiveBatchItem[] = [];

  for (const target of batch) {
    const asset = assetById.get(target.assetId);
    if (!asset) {
      processed++;
      continue;
    }
    const targetStartMs = Date.now();

    // Check transport support before reachability / credentials (Fix #18).
    if (options?.enforceTransportSupport) {
      const transportCheck = isTransportSupportedForAsset(db, asset);
      if (!transportCheck.supported) {
        const unsupportedReason = transportCheck.reason || 'Transport unsupported for this endpoint.';
        target.status = 'Not executed';
        target.progressPercent = 0;
        target.lastError = unsupportedReason;
        const au = assetUpdateByKey.get(`${asset.id}|${update.id}`);
        if (au) {
          au.status = 'Not executed';
          au.evidence = unsupportedReason;
          au.updatedAt = new Date().toISOString();
        }
        setReport({
          assetId: asset.id,
          hostname: asset.hostname,
          status: 'Not executed',
          adapterUsed: 'Transport Check',
          attemptsMade: target.attempts,
          retriedTransientError: false,
          deferredRetryScheduledAt: null,
          deferredRetryAttempted: isDeferredRetryPass,
          safetyCheck: null,
          verifiedInstalled: false,
          durationMs: Date.now() - targetStartMs,
          error: unsupportedReason,
          completedAt: new Date().toISOString(),
        });
        pushJobEvent(db, jobId, deployment.id, asset.id, 'WARN', `${asset.hostname}: ${unsupportedReason} Saved as Not executed.`);
        processed++;
        if (effectiveTenantId && actId) {
          setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
        }
        emitCheckpoint();
        continue;
      }
    }

    const probeReportedOffline =
      options?.reachabilityProbe ? !(await options.reachabilityProbe(asset)) : false;
    if (asset.connectorHealth === 'Unreachable' || asset.connectorHealth === 'Stale' || probeReportedOffline) {
      let wokeBackOnline = false;
      if (asset.macAddress && options?.wolSender) {
        const wolTimeoutMs = options.wolTimeoutMs ?? WORKFLOW_LIMITS.WOL_WAIT_TIMEOUT_MS;
        const wolPollMs = options.wolPollIntervalMs ?? WORKFLOW_LIMITS.WOL_POLL_INTERVAL_MS;
        const deadline = Date.now() + wolTimeoutMs;
        target.status = 'Waiting WoL';
        target.wolAttemptedAt = new Date().toISOString();
        target.wolDeadlineAt = new Date(deadline).toISOString();
        pushJobEvent(db, jobId, deployment.id, asset.id, 'INFO', `${asset.hostname}: sending Wake-on-LAN to ${asset.macAddress} (waiting up to ${formatDelayLabel(wolTimeoutMs)})`);
        await (options.wolSender || sendWakeOnLanPacket)(asset.macAddress);
        while (Date.now() < deadline && !abortSignal?.aborted) {
          if (options.reachabilityProbe && (await options.reachabilityProbe(asset))) {
            wokeBackOnline = true;
            asset.connectorHealth = 'Healthy';
            pushJobEvent(db, jobId, deployment.id, asset.id, 'INFO', `${asset.hostname}: came back online after Wake-on-LAN.`);
            break;
          }
          const slept = await abortableSleep(Math.min(wolPollMs, Math.max(10, deadline - Date.now())), abortSignal);
          if (!slept) break;
        }
        if (!wokeBackOnline) {
          const timeoutMsg = `Wake timeout after ${formatDelayLabel(wolTimeoutMs)}; host remained offline.`;
          target.status = 'Failed';
          target.failureType = 'Wake Timeout';
          target.progressPercent = 0;
          target.lastError = timeoutMsg;
          failureCountThisRun++;
          const au = assetUpdateByKey.get(`${asset.id}|${update.id}`);
          if (au) {
            au.status = 'Failed';
            au.evidence = timeoutMsg;
            au.updatedAt = new Date().toISOString();
          }
          appendAudit(
            db,
            actor,
            'WOL_TIMEOUT_FAILED',
            'DeploymentTarget',
            target.id,
            `${asset.hostname} / ${update.externalId}`,
            'Waiting WoL',
            'Failed (Wake Timeout)',
            timeoutMsg
          );
          setReport({
            assetId: asset.id,
            hostname: asset.hostname,
            status: 'Failed',
            failureType: 'Wake Timeout',
            adapterUsed: 'Wake-on-LAN',
            attemptsMade: target.attempts,
            retriedTransientError: false,
            deferredRetryScheduledAt: null,
            deferredRetryAttempted: isDeferredRetryPass,
            safetyCheck: null,
            verifiedInstalled: false,
            durationMs: Date.now() - targetStartMs,
            error: timeoutMsg,
            completedAt: new Date().toISOString(),
          });
          pushJobEvent(db, jobId, deployment.id, asset.id, 'ERROR', `${asset.hostname}: ${timeoutMsg}`);
          processed++;
          if (effectiveTenantId && actId) {
            setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
          }
          emitCheckpoint();
          continue;
        }
      }

      if (!wokeBackOnline) {
        const offlineReason = isDeferredRetryPass
          ? `Skipped after ${delayLabel} background retry — device remained ${asset.connectorHealth}.`
          : asset.discoveryError || `Asset ${asset.connectorHealth}; left unresolved`;
        target.status = 'Skipped';
        target.progressPercent = 0;
        target.lastError = offlineReason;
        setReport({
          assetId: asset.id,
          hostname: asset.hostname,
          status: 'Skipped',
          adapterUsed: 'Reachability Check',
          attemptsMade: target.attempts,
          retriedTransientError: false,
          deferredRetryScheduledAt: null,
          deferredRetryAttempted: isDeferredRetryPass,
          safetyCheck: null,
          verifiedInstalled: false,
          durationMs: Date.now() - targetStartMs,
          error: offlineReason,
          completedAt: new Date().toISOString(),
        });
        pushJobEvent(db, jobId, deployment.id, asset.id, 'WARN', `${asset.hostname}: ${offlineReason}`);
        processed++;
        if (effectiveTenantId && actId) {
          setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
        }
        emitCheckpoint();
        continue;
      }
    }

    const isLocal = isLocalHostAsset(asset);
    const credCtx = isLocal
      ? null
      : resolveWindowsDeployCredentialContext(db, effectiveTenantId, asset, options);

    let safetyCheck: PreInstallSafetyCheck | null = null;
    if (!options?.skipPreInstallCheck) {
      const preStepId =
        effectiveTenantId && actId
          ? addActivityStep(effectiveTenantId, actId, {
              label: `Checking shutdown, reboot, locks & disk on ${asset.hostname}`,
            })
          : null;
      safetyCheck = await safetyChecker(asset, update, {
        isLocal,
        credCtx,
        signal: abortSignal,
        checkDisk: runDiskPreCheck,
        createRestorePoint: Boolean(
          db.settings.requireRestorePointBeforeOsPatch && update.updateType === 'OS Patch'
        ),
        suspendBitlocker: false,
      });
      if (effectiveTenantId && actId) {
        updateActivityStep(effectiveTenantId, actId, preStepId, {
          status: safetyCheck.safe ? 'completed' : 'warning',
          detail: safetyCheck.safe ? 'Clear to install' : safetyCheck.reason || 'Pre-install check blocked',
        });
      }

      if (safetyCheck.deferrable) {
        const blockerMsg =
          safetyCheck.reason ||
          'Device has a pending shutdown, pending reboot, or active installer lock.';
        if (!isDeferredRetryPass) {
          const scheduledAt = new Date(Date.now() + deferredRetryDelayMs).toISOString();
          target.status = 'Paused';
          target.progressPercent = 10;
          target.lastError = `Deferred (auto-retry in ${delayLabel}): ${blockerMsg}`;
          setReport({
            assetId: asset.id,
            hostname: asset.hostname,
            status: 'Deferred',
            adapterUsed: 'Pre-Install Safety Check',
            attemptsMade: target.attempts,
            retriedTransientError: false,
            deferredRetryScheduledAt: scheduledAt,
            deferredRetryAttempted: false,
            safetyCheck,
            verifiedInstalled: false,
            durationMs: Date.now() - targetStartMs,
            error: target.lastError,
            completedAt: null,
          });
          pushJobEvent(
            db,
            jobId,
            deployment.id,
            asset.id,
            'WARN',
            `Deferred ${asset.hostname}: ${blockerMsg} Automatic retry scheduled in ${delayLabel} (${scheduledAt}).`
          );
          scheduleDeferredInstallRetry({
            tenantId: effectiveTenantId,
            deploymentId: deployment.id,
            assetId: asset.id,
            actor,
            delayMs: deferredRetryDelayMs,
            options: {
              ...options,
              targetAssetIds: [asset.id],
            },
            executePass,
            directDbForTest: options?.skipPersist ? db : undefined,
          });
        } else {
          const skipMsg = `Skipped after ${delayLabel} background retry — device is still busy/blocked: ${blockerMsg}`;
          target.status = 'Skipped';
          target.failureType = 'Safety Failed';
          target.progressPercent = 0;
          target.lastError = skipMsg;
          appendAudit(
            db,
            actor,
            'SAFETY_CHECK_FAILED',
            'DeploymentTarget',
            target.id,
            `${asset.hostname} / ${update.externalId}`,
            'Deferred',
            'Safety Failed (no auto-retry)',
            skipMsg
          );
          setReport({
            assetId: asset.id,
            hostname: asset.hostname,
            status: 'Skipped',
            failureType: 'Safety Failed',
            adapterUsed: 'Pre-Install Safety Check',
            attemptsMade: target.attempts,
            retriedTransientError: false,
            deferredRetryScheduledAt: null,
            deferredRetryAttempted: true,
            safetyCheck,
            verifiedInstalled: false,
            durationMs: Date.now() - targetStartMs,
            error: skipMsg,
            completedAt: new Date().toISOString(),
          });
          pushJobEvent(db, jobId, deployment.id, asset.id, 'WARN', `${asset.hostname}: ${skipMsg}`);
        }
        processed++;
        if (effectiveTenantId && actId) {
          setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
        }
        emitCheckpoint();
        continue;
      }

      if (!safetyCheck.diskOk) {
        const diskErr = safetyCheck.diskReason || safetyCheck.reason || `Insufficient disk space on ${asset.hostname}.`;
        target.status = 'Failed';
        target.failureType = 'Safety Failed';
        target.progressPercent = 5;
        target.lastError = diskErr;
        failureCountThisRun++;
        const au = assetUpdateByKey.get(`${asset.id}|${update.id}`);
        if (au) {
          au.status = 'Failed';
          au.evidence = diskErr;
          au.updatedAt = new Date().toISOString();
        }
        appendAudit(
          db,
          actor,
          'SAFETY_CHECK_FAILED',
          'DeploymentTarget',
          target.id,
          `${asset.hostname} / ${update.externalId}`,
          'Queued',
          'Safety Failed (no auto-retry)',
          diskErr
        );
        setReport({
          assetId: asset.id,
          hostname: asset.hostname,
          status: 'Failed',
          failureType: 'Safety Failed',
          adapterUsed: 'Pre-Install Safety Check',
          attemptsMade: target.attempts,
          retriedTransientError: false,
          deferredRetryScheduledAt: null,
          deferredRetryAttempted: isDeferredRetryPass,
          safetyCheck,
          verifiedInstalled: false,
          durationMs: Date.now() - targetStartMs,
          error: diskErr,
          completedAt: new Date().toISOString(),
        });
        pushJobEvent(db, jobId, deployment.id, asset.id, 'ERROR', diskErr);
        pausedDueToThreshold = maybePauseForFailureThreshold(
          db,
          deployment,
          jobId,
          asset,
          failureCountThisRun,
          allTargetsCount,
          failureThresholdPct,
          pausedDueToThreshold,
          'pre-health check'
        );
        processed++;
        if (effectiveTenantId && actId) {
          setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
        }
        emitCheckpoint();
        continue;
      }
    }

    // Re-check approved, unexpired exclusions right before execution (after approval & pre-check).
    sweepExpiredExclusions(db);
    const activeExclusion = findActiveApprovedExclusion(db, asset.id, update.id);
    if (activeExclusion) {
      const skipReason = `Skipped (Excluded): ${activeExclusion.reason} (expires ${activeExclusion.expiresAt.slice(0, 10)})`;
      target.status = 'Skipped';
      target.skippedExcluded = true;
      target.failureType = null;
      target.progressPercent = 0;
      target.lastError = skipReason;
      const au = assetUpdateByKey.get(`${asset.id}|${update.id}`);
      if (au && au.status !== 'Excluded') {
        au.status = 'Excluded';
        au.exclusionId = activeExclusion.id;
        au.evidence = skipReason;
        au.updatedAt = new Date().toISOString();
      }
      appendAudit(
        db,
        actor,
        'DEPLOYMENT_TARGET_SKIPPED_EXCLUDED',
        'DeploymentTarget',
        target.id,
        `${asset.hostname} / ${update.externalId}`,
        'Queued',
        'Skipped (Excluded)',
        skipReason
      );
      setReport({
        assetId: asset.id,
        hostname: asset.hostname,
        status: 'Skipped',
        skippedExcluded: true,
        adapterUsed: 'Exclusion Policy Check',
        attemptsMade: target.attempts,
        retriedTransientError: false,
        deferredRetryScheduledAt: null,
        deferredRetryAttempted: isDeferredRetryPass,
        safetyCheck,
        verifiedInstalled: false,
        durationMs: Date.now() - targetStartMs,
        error: skipReason,
        completedAt: new Date().toISOString(),
      });
      pushJobEvent(db, jobId, deployment.id, asset.id, 'INFO', `${asset.hostname}: ${skipReason}`);
      processed++;
      if (effectiveTenantId && actId) {
        setActivityProgress(effectiveTenantId, actId, { completedCount: processed });
      }
      emitCheckpoint();
      continue;
    }

    target.status = 'Installing';
    target.progressPercent = 50;
    activeBatch.push({ target, asset, safetyCheck, startedAtMs: targetStartMs });
  }

  return { activeBatch, failureCountThisRun, pausedDueToThreshold, processed };
}
