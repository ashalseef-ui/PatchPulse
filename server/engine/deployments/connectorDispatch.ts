import type {
  Asset,
  Deployment,
  DeploymentExecutionSummary,
  DeploymentTarget,
  DeploymentTargetExecutionReport,
  PatchPulseDatabase,
  UserAccount,
} from '../../../shared/types/index.ts';
import { appendAudit, persistDatabase } from '../context.ts';
import { pushJobEvent } from '../deploymentHelpers.ts';
import { finalizeExecutionSummary } from './stateAndRetry.ts';

export interface StagedPatchRef {
  filename: string;
  sha256: string;
  downloadPath: string;
}

export function dispatchToOnlineConnector(params: {
  db: PatchPulseDatabase;
  deployment: Deployment;
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>;
  targets: DeploymentTarget[];
  assetById: Map<string, Asset>;
  primaryConnector: PatchPulseDatabase['connectors'][number];
  primaryConnectorId: string;
  jobId: string;
  priorJobCount: number;
  nowStart: string;
  perDeviceTimeoutMs: number;
  deferredRetryDelayMs: number;
  isDeferredRetryPass: boolean;
  jobStagedPatch: StagedPatchRef | null;
  reportByAssetId: Map<string, DeploymentTargetExecutionReport>;
  setReport: (entry: DeploymentTargetExecutionReport) => void;
  skipPersist?: boolean;
}): { deployment: Deployment; pausedDueToThreshold: false } {
  const {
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
    skipPersist,
  } = params;

  deployment.status = 'Running';
  deployment.startedAt = deployment.startedAt ?? nowStart;
  deployment.pausedReason = `Dispatched job ${jobId} to online connector ${primaryConnector.name}; awaiting HMAC-SHA256 signed execution result.`;

  for (const target of targets) {
    const asset = assetById.get(target.assetId);
    if (
      target.status === 'Queued' ||
      target.status === 'Paused' ||
      target.status === 'Failed' ||
      target.status === 'Skipped'
    ) {
      target.status = 'Downloading';
      target.progressPercent = 25;
      target.attempts += 1;
      target.lastError = null;
    }
    setReport({
      assetId: target.assetId,
      hostname: asset?.hostname ?? target.assetId,
      status: 'Queued',
      adapterUsed: `On-Premises Connector (${primaryConnector.name})`,
      attemptsMade: target.attempts,
      retriedTransientError: false,
      deferredRetryScheduledAt: null,
      deferredRetryAttempted: isDeferredRetryPass,
      safetyCheck: null,
      verifiedInstalled: false,
      durationMs: 0,
      error: null,
      completedAt: null,
    });
  }

  const summary: DeploymentExecutionSummary = {
    jobId,
    initiatedByUserId: actor.id,
    initiatedByName: actor.name,
    initiatedAt: nowStart,
    completedAt: null,
    timeoutPerDeviceMs: perDeviceTimeoutMs,
    deferredRetryDelayMs,
    overallStatus: 'Running',
    succeededCount: 0,
    rebootRequiredCount: 0,
    deferredCount: 0,
    skippedCount: 0,
    failedCount: 0,
    queuedCount: 0,
    retriedCount: 0,
    targets: Array.from(reportByAssetId.values()),
  };
  finalizeExecutionSummary(summary, nowStart, false, false);
  deployment.executionSummary = summary;

  db.jobs.unshift({
    id: jobId,
    deploymentId: deployment.id,
    connectorId: primaryConnectorId,
    jobType: 'Deployment',
    state: 'Queued',
    idempotencyKey: `idem-${deployment.id}-r${priorJobCount + 1}`,
    attempts: priorJobCount + 1,
    maxRetries: 3,
    timeoutSeconds: Math.round(perDeviceTimeoutMs / 1000),
    targetAssetIds: targets.map((t) => t.assetId),
    stagedPatch: jobStagedPatch,
    createdAt: nowStart,
    updatedAt: nowStart,
  });

  pushJobEvent(
    db,
    jobId,
    deployment.id,
    null,
    'INFO',
    jobStagedPatch
      ? `Queued job ${jobId} for ${primaryConnector.name} (${primaryConnector.site}) delivering from central local storage: ${jobStagedPatch.filename} (SHA-256 ${jobStagedPatch.sha256.slice(0, 12)}..., saving ${Math.max(0, targets.length - 1)} redundant WAN downloads).`
      : `Queued job ${jobId} for On-Premises Connector ${primaryConnector.name} (${primaryConnector.site}) covering ${targets.length} target(s).`
  );

  appendAudit(
    db,
    actor,
    'DEPLOYMENT_DISPATCHED_TO_CONNECTOR',
    'Deployment',
    deployment.id,
    deployment.name,
    'Approved / Queued',
    `Running (Connector job ${jobId})`,
    `Dispatched to online connector ${primaryConnector.name}`
  );
  if (!skipPersist) persistDatabase();
  return { deployment, pausedDueToThreshold: false };
}
