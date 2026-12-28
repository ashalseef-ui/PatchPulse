import os from 'node:os';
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
import {
  isLocalHostAsset,
  resolveAdapterForAsset,
  type DeploymentExecutionResult,
  type VerificationResult,
} from '../../adapters/index.ts';
import {
  addActivityStep,
  isActivityCancelled,
  updateActivityStep,
} from '../../logging-audit/index.ts';
import { appendRemotePcLog } from '../../patch-repo/index.ts';
import {
  isWindowsAssetForAgentlessScan,
  runRemoteWindowsDeploy,
  verifyRemoteWindowsUpdate,
} from '../../remote-scan/index.ts';
import { appendAudit } from '../context.ts';
import {
  applyTargetVerifiedSuccess,
  maybePauseForFailureThreshold,
  pushJobEvent,
  resolveWindowsDeployCredentialContext,
} from '../deploymentHelpers.ts';
import {
  abortableSleep,
  isRemoteLoginAuthError,
  isTransientInstallError,
  withTimeoutAbort,
} from '../preInstallChecks.ts';
import type { ActiveBatchItem } from './targetPreChecks.ts';
import type { RunDeploymentExecutionOptions } from './types.ts';

export interface StagedPatchMatch {
  record: { filename: string; sha256: string; relativePath?: string };
  absolutePath: string;
}

export interface BatchOutcome {
  target: DeploymentTarget;
  asset: Asset;
  safetyCheck: PreInstallSafetyCheck | null;
  startedAtMs: number;
  attemptsMade: number;
  retriedTransientError: boolean;
  adapterName: string;
  deployRes: DeploymentExecutionResult | null;
  verifyRes: VerificationResult | null;
  thrownError: string | null;
  stopped: boolean;
}

export async function executeActiveBatch(params: {
  db: PatchPulseDatabase;
  deployment: Deployment;
  update: UpdateItem;
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>;
  activeBatch: ActiveBatchItem[];
  stagedMatch: StagedPatchMatch | null;
  jobId: string;
  effectiveTenantId: string;
  actId: string | null;
  abortSignal?: AbortSignal;
  perDeviceTimeoutMs: number;
  retryBackoffMs: number;
  options?: RunDeploymentExecutionOptions;
}): Promise<BatchOutcome[]> {
  const {
    db,
    deployment,
    update,
    actor,
    activeBatch,
    stagedMatch,
    jobId,
    effectiveTenantId,
    actId,
    abortSignal,
    perDeviceTimeoutMs,
    retryBackoffMs,
    options,
  } = params;

  return Promise.all(
    activeBatch.map(async ({ target, asset, safetyCheck, startedAtMs }) => {
      const isLocal = isLocalHostAsset(asset);
      const stagedPayload = stagedMatch
        ? {
            filename: stagedMatch.record.filename,
            sha256: stagedMatch.record.sha256,
            absolutePath: stagedMatch.absolutePath,
          }
        : null;
      const credCtx = isLocal
        ? null
        : resolveWindowsDeployCredentialContext(db, effectiveTenantId, asset, options);

      const stepId =
        effectiveTenantId && actId
          ? addActivityStep(effectiveTenantId, actId, {
              label: `Installing ${update.externalId} on ${asset.hostname}`,
              command: stagedPayload?.filename || update.externalId,
            })
          : null;

      const runOnce = async (signal: AbortSignal) => {
        if (options?.deployExecutor) {
          return options.deployExecutor({
            asset,
            update,
            stagedPayload,
            credCtx,
            isLocal,
            signal,
          });
        }
        if (os.platform() === 'win32' && (isLocal || isWindowsAssetForAgentlessScan(asset))) {
          const deployRes = await runRemoteWindowsDeploy(asset, update, stagedPayload, credCtx, {
            isLocal,
            signal,
            requireAuthenticodeSignature: Boolean(db.settings.requireAuthenticodeSignature),
          });
          const verifyRes =
            deployRes.success && !deployRes.rebootTriggered
              ? await verifyRemoteWindowsUpdate(asset, update, credCtx, { isLocal, signal })
              : null;
          return { deployRes, verifyRes, adapterName: deployRes.adapterName };
        }
        const adapter = resolveAdapterForAsset(asset);
        const deployRes = await adapter.deploy(asset, update, stagedPayload, { signal });
        const verifyRes =
          deployRes.success && !deployRes.rebootTriggered
            ? await adapter.verify(asset, update, { signal })
            : null;
        return { deployRes, verifyRes, adapterName: deployRes.adapterName };
      };

      let attemptsMade = 0;
      let retriedTransientError = false;
      let adapterName = 'Unknown Adapter';
      let deployRes: DeploymentExecutionResult | null = null;
      let verifyRes: VerificationResult | null = null;
      let thrownError: string | null = null;
      let stopped = false;

      for (let attempt = 1; attempt <= 2; attempt++) {
        if (abortSignal?.aborted || (effectiveTenantId && actId && isActivityCancelled(effectiveTenantId, actId))) {
          stopped = true;
          thrownError = 'Stopped by user.';
          break;
        }
        if ((target.loginAttempts ?? 0) >= WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET) {
          thrownError = `Login attempt limit (${WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET}/${WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET}) reached to avoid account lockout.`;
          break;
        }
        attemptsMade++;
        target.attempts += 1;
        if (attempt === 2) {
          retriedTransientError = true;
          pushJobEvent(
            db,
            jobId,
            deployment.id,
            asset.id,
            'WARN',
            `Transient error on ${asset.hostname} — retrying installation once automatically.`
          );
          if (effectiveTenantId && actId) {
            updateActivityStep(effectiveTenantId, actId, stepId, {
              label: `Retrying ${update.externalId} on ${asset.hostname} (attempt 2/2)`,
              status: 'running',
            });
          }
        }

        try {
          const out = await withTimeoutAbort(
            runOnce,
            perDeviceTimeoutMs,
            abortSignal,
            `${update.externalId} on ${asset.hostname}`
          );
          deployRes = out.deployRes;
          verifyRes = out.verifyRes;
          adapterName = out.adapterName;
          thrownError = null;

          if (deployRes.success) break;
          const errMsg = deployRes.error || 'Deployment execution failed';
          if (isRemoteLoginAuthError(errMsg)) {
            target.loginAttempts = (target.loginAttempts ?? 0) + 1;
            appendAudit(
              db,
              actor,
              'REMOTE_LOGIN_FAILED',
              'Asset',
              asset.id,
              asset.hostname,
              `Attempt ${target.loginAttempts}/${WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET}`,
              target.loginAttempts >= WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET
                ? 'Lockout protection triggered'
                : 'Auth failed',
              errMsg
            );
            if (target.loginAttempts >= WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET) {
              thrownError = `${errMsg} (stopped at ${WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET}/${WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET} attempts to avoid account lockout)`;
            }
            break;
          }
          if (attempt === 1 && !abortSignal?.aborted && isTransientInstallError(errMsg)) {
            const slept = await abortableSleep(retryBackoffMs, abortSignal);
            if (!slept) {
              stopped = true;
              thrownError = 'Stopped by user.';
              break;
            }
            continue;
          }
          break;
        } catch (err) {
          const msg = err instanceof Error ? err.message : 'Unexpected deployment error';
          if (abortSignal?.aborted || /stopped by user/i.test(msg)) {
            stopped = true;
            thrownError = 'Stopped by user.';
            break;
          }
          thrownError = msg;
          deployRes = null;
          verifyRes = null;
          if (isRemoteLoginAuthError(msg)) {
            target.loginAttempts = (target.loginAttempts ?? 0) + 1;
            appendAudit(
              db,
              actor,
              'REMOTE_LOGIN_FAILED',
              'Asset',
              asset.id,
              asset.hostname,
              `Attempt ${target.loginAttempts}/${WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET}`,
              target.loginAttempts >= WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET
                ? 'Lockout protection triggered'
                : 'Auth failed',
              msg
            );
            if (target.loginAttempts >= WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET) {
              thrownError = `${msg} (stopped at ${WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET}/${WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET} attempts to avoid account lockout)`;
            }
            break;
          }
          if (attempt === 1 && isTransientInstallError(msg)) {
            const slept = await abortableSleep(retryBackoffMs, abortSignal);
            if (!slept) {
              stopped = true;
              thrownError = 'Stopped by user.';
              break;
            }
            continue;
          }
          break;
        }
      }

      if (effectiveTenantId && actId) {
        const ok = Boolean(deployRes?.success && (deployRes.rebootTriggered || verifyRes?.verified));
        updateActivityStep(effectiveTenantId, actId, stepId, {
          status: stopped ? 'warning' : ok ? 'completed' : 'failed',
          detail: stopped
            ? 'Stopped by user'
            : ok
              ? deployRes?.rebootTriggered
                ? 'Reboot required'
                : 'Verified installed'
              : thrownError || deployRes?.error || verifyRes?.error || 'Install failed',
        });
      }

      return {
        target,
        asset,
        safetyCheck,
        startedAtMs,
        attemptsMade,
        retriedTransientError,
        adapterName,
        deployRes,
        verifyRes,
        thrownError,
        stopped,
      };
    })
  );
}

export function applyBatchOutcomes(params: {
  db: PatchPulseDatabase;
  deployment: Deployment;
  update: UpdateItem;
  batchOutcomes: BatchOutcome[];
  assetUpdateByKey: Map<string, AssetUpdate>;
  allTargetsCount: number;
  jobId: string;
  effectiveTenantId: string;
  isDeferredRetryPass: boolean;
  failureThresholdPct: number;
  failureCountThisRun: number;
  pausedDueToThreshold: boolean;
  stoppedByUser: boolean;
  processed: number;
  succeededThisRunAssetIds: string[];
  setReport: (entry: DeploymentTargetExecutionReport) => void;
  emitCheckpoint: () => void;
}): {
  failureCountThisRun: number;
  pausedDueToThreshold: boolean;
  stoppedByUser: boolean;
  processed: number;
} {
  const {
    db,
    deployment,
    update,
    batchOutcomes,
    assetUpdateByKey,
    allTargetsCount,
    jobId,
    effectiveTenantId,
    isDeferredRetryPass,
    failureThresholdPct,
    succeededThisRunAssetIds,
    setReport,
    emitCheckpoint,
  } = params;

  let { failureCountThisRun, pausedDueToThreshold, stoppedByUser, processed } = params;

  for (const outcome of batchOutcomes) {
    const {
      target,
      asset,
      safetyCheck,
      startedAtMs,
      attemptsMade,
      retriedTransientError,
      adapterName,
      deployRes,
      verifyRes,
      thrownError,
      stopped,
    } = outcome;
    const durationMs = Math.max(0, Date.now() - startedAtMs);
    const doneAt = new Date().toISOString();
    const au = assetUpdateByKey.get(`${asset.id}|${update.id}`);

    if (deployRes?.logs) {
      for (const l of deployRes.logs) pushJobEvent(db, jobId, deployment.id, asset.id, l.level, l.message);
    }
    if (!isLocalHostAsset(asset)) {
      const okTarget = Boolean(deployRes?.success && (deployRes.rebootTriggered || verifyRes?.verified));
      const logLines: string[] = [];
      if (deployRes?.logs) {
        for (const l of deployRes.logs) logLines.push(`[${l.level}] ${l.message}`);
      }
      if (verifyRes?.evidence) logLines.push(`Verify: ${verifyRes.evidence}`);
      appendRemotePcLog({
        db,
        tenantId: effectiveTenantId,
        asset,
        category: verifyRes && deployRes?.success ? 'verify' : 'deploy',
        status: stopped ? 'WARN' : okTarget ? 'INFO' : 'ERROR',
        transport: adapterName,
        summary: stopped
          ? `Deployment of ${update.externalId} stopped by user`
          : okTarget
            ? deployRes?.rebootTriggered
              ? `Installed ${update.externalId} (reboot required)`
              : `Installed and verified ${update.externalId}`
            : `Deployment failed for ${update.externalId}`,
        details: logLines.length > 0 ? logLines : undefined,
        error: okTarget ? null : (thrownError || deployRes?.error || verifyRes?.error || null),
        timestamp: doneAt,
      });
    }

    if (stopped) {
      stoppedByUser = true;
      target.status = 'Paused';
      target.lastError = 'Install stopped by user.';
      setReport({
        assetId: asset.id,
        hostname: asset.hostname,
        status: 'Stopped',
        adapterUsed: adapterName,
        attemptsMade,
        retriedTransientError,
        deferredRetryScheduledAt: null,
        deferredRetryAttempted: isDeferredRetryPass,
        safetyCheck,
        verifiedInstalled: false,
        durationMs,
        error: 'Install stopped by user.',
        completedAt: doneAt,
      });
      pushJobEvent(db, jobId, deployment.id, asset.id, 'WARN', `Stopped installation on ${asset.hostname} at user request.`);
    } else if (!deployRes || !deployRes.success) {
      const err = thrownError || deployRes?.error || 'Deployment execution failed';
      const isAuthLockout =
        (target.loginAttempts ?? 0) >= WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET &&
        /account lockout|logon failure|access (?:is )?denied|permission denied|authentication failed|invalid credentials|0x80070005|0x8007052e/i.test(err);
      const failureType = isAuthLockout ? 'Auth Failed' : 'Exec Failed';
      target.status = 'Failed';
      target.failureType = failureType;
      target.progressPercent = 45;
      target.lastError = err;
      failureCountThisRun++;
      if (au) {
        au.status = 'Failed';
        au.evidence = err;
        au.updatedAt = doneAt;
      }
      setReport({
        assetId: asset.id,
        hostname: asset.hostname,
        status: 'Failed',
        failureType,
        loginAttempts: target.loginAttempts ?? 0,
        adapterUsed: adapterName,
        attemptsMade,
        retriedTransientError,
        deferredRetryScheduledAt: null,
        deferredRetryAttempted: isDeferredRetryPass,
        safetyCheck,
        verifiedInstalled: false,
        durationMs,
        error: err,
        completedAt: doneAt,
      });
      pushJobEvent(db, jobId, deployment.id, asset.id, 'ERROR', `${failureType}: ${err}`);
      pausedDueToThreshold = maybePauseForFailureThreshold(
        db,
        deployment,
        jobId,
        asset,
        failureCountThisRun,
        allTargetsCount,
        failureThresholdPct,
        pausedDueToThreshold,
        ''
      );
    } else if (deployRes.rebootTriggered) {
      target.status = 'Reboot Required';
      target.progressPercent = 70;
      target.lastError = null;
      succeededThisRunAssetIds.push(asset.id);
      if (au) {
        au.status = 'Reboot required';
        au.evidence = 'Package staged; reboot pending before post-reboot verification scan can confirm compliance.';
        au.updatedAt = doneAt;
      }
      setReport({
        assetId: asset.id,
        hostname: asset.hostname,
        status: 'Reboot Required',
        adapterUsed: adapterName,
        attemptsMade,
        retriedTransientError,
        deferredRetryScheduledAt: null,
        deferredRetryAttempted: isDeferredRetryPass,
        safetyCheck,
        verifiedInstalled: false,
        durationMs,
        error: null,
        completedAt: doneAt,
      });
      pushJobEvent(db, jobId, deployment.id, asset.id, 'WARN', `${asset.hostname} staged ${update.externalId} and requires a controlled reboot + fresh verification scan before marking Compliant.`);
    } else {
      target.status = 'Verifying';
      target.progressPercent = 85;
      if (verifyRes?.verified) {
        succeededThisRunAssetIds.push(asset.id);
        applyTargetVerifiedSuccess(db, target, asset, update, au, verifyRes.detectedVersion, verifyRes.evidence);
        setReport({
          assetId: asset.id,
          hostname: asset.hostname,
          status: 'Succeeded',
          adapterUsed: adapterName,
          attemptsMade,
          retriedTransientError,
          deferredRetryScheduledAt: null,
          deferredRetryAttempted: isDeferredRetryPass,
          safetyCheck,
          verifiedInstalled: true,
          durationMs,
          error: null,
          completedAt: doneAt,
        });
        pushJobEvent(db, jobId, deployment.id, asset.id, 'INFO', verifyRes.evidence);
      } else {
        const verifyErr = verifyRes?.error || 'Verification inconclusive; rescan later to confirm installed state.';
        target.status = 'Unverified';
        target.progressPercent = 85;
        target.lastError = verifyErr;
        if (au) {
          au.status = 'Unverified';
          au.evidence = verifyRes?.evidence || verifyErr;
          au.updatedAt = doneAt;
        }
        setReport({
          assetId: asset.id,
          hostname: asset.hostname,
          status: 'Unverified',
          adapterUsed: adapterName,
          attemptsMade,
          retriedTransientError,
          deferredRetryScheduledAt: null,
          deferredRetryAttempted: isDeferredRetryPass,
          safetyCheck,
          verifiedInstalled: false,
          durationMs,
          error: verifyErr,
          completedAt: doneAt,
          loginAttempts: target.loginAttempts ?? 0,
        });
        pushJobEvent(db, jobId, deployment.id, asset.id, 'WARN', `${asset.hostname}: ${verifyRes?.evidence || verifyErr}`);
      }
    }

    processed++;
    emitCheckpoint();
  }

  return { failureCountThisRun, pausedDueToThreshold, stoppedByUser, processed };
}
