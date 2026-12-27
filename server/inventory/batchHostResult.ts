import crypto from 'node:crypto';
import os from 'node:os';
import type {
  Asset,
  InstalledSoftware,
  PatchPulseDatabase,
} from '../../shared/types/index.ts';
import type { DiscoveryResult } from '../adapters/types.ts';
import {
  addActivityStep,
  setActivityProgress,
  updateActivityStep,
} from '../logging-audit/index.ts';
import { appendRemotePcLog } from '../patch-repo/index.ts';
import {
  formatFriendlyWindowsScanError,
  isWindowsAssetForAgentlessScan,
  type RemoteScanOutcome,
  type VaultedCredentialContext,
} from '../remote-scan/index.ts';
import { applyPendingUpdatesToAsset } from '../routes/assets/helpers.ts';

const MAX_SOFTWARE_PER_ASSET = 2500;

export interface BatchScanState {
  discoveredCount: number;
  unreachableCount: number;
  queuedConnectorCount: number;
  credentialedCount: number;
  authFailedCount: number;
  inventoryWarningCount: number;
  softwareItemsCollected: number;
  processedCount: number;
  lastInventoryWarning: string | null;
  lastError: string | null;
  replacedSoftwareByAsset: Map<string, InstalledSoftware[]>;
}

export function createBatchScanState(): BatchScanState {
  return {
    discoveredCount: 0,
    unreachableCount: 0,
    queuedConnectorCount: 0,
    credentialedCount: 0,
    authFailedCount: 0,
    inventoryWarningCount: 0,
    softwareItemsCollected: 0,
    processedCount: 0,
    lastInventoryWarning: null,
    lastError: null,
    replacedSoftwareByAsset: new Map(),
  };
}

export function applyReachabilityOutcome(params: {
  asset: Asset;
  result: DiscoveryResult;
  tenantId: string;
  actId: string;
  stepId: string | null;
  ownActivity: boolean;
  state: BatchScanState;
}): void {
  const { asset, result, tenantId, actId, stepId, ownActivity, state } = params;
  asset.lastDiscoveryAt = result.timestamp;
  asset.lastScanAt = result.timestamp;
  if (result.reachable) {
    asset.lastCheckInAt = result.timestamp;
    asset.connectorHealth = 'Healthy';
    asset.discoveryError = null;
    state.discoveredCount++;
  } else {
    asset.connectorHealth = 'Unreachable';
    asset.discoveryError = result.error || 'Host unreachable during network probe';
    state.lastError = asset.discoveryError;
    state.unreachableCount++;
  }
  if (stepId) {
    updateActivityStep(tenantId, actId, stepId, {
      status: result.reachable ? 'completed' : 'warning',
      command: result.adapterName,
      detail: result.reachable ? 'Online and responding' : result.error || 'Host unreachable',
    });
  }
  state.processedCount++;
  if (ownActivity) {
    setActivityProgress(tenantId, actId, { completedCount: state.processedCount });
  }
}

export function applyReachableRemoteOutcome(params: {
  db: PatchPulseDatabase;
  tenantId: string;
  actId: string;
  stepId: string | null;
  asset: Asset;
  ctx: VaultedCredentialContext | null;
  outcome: RemoteScanOutcome;
  isHardwareOnly: boolean;
  isSoftwareOnly: boolean;
  ownActivity: boolean;
  state: BatchScanState;
}): { isWinAsset: boolean; pendingHandledInline: boolean } {
  const {
    db,
    tenantId,
    actId,
    stepId,
    asset,
    ctx,
    outcome,
    isHardwareOnly,
    isSoftwareOnly,
    ownActivity,
    state,
  } = params;
  const { result } = outcome;
  asset.lastDiscoveryAt = result.timestamp;
  asset.lastScanAt = result.timestamp;
  asset.lastCheckInAt = result.timestamp;
  asset.connectorHealth = 'Healthy';

  const collectedAnyInventory = Boolean(
    outcome.collectedHardware ||
      (outcome.collectedSoftware && outcome.collectedSoftware.length > 0)
  );
  const isWinAsset = isWindowsAssetForAgentlessScan(asset);

  if (result.error) {
    asset.discoveryError = result.error;
    state.inventoryWarningCount++;
    state.lastInventoryWarning = result.error;
  } else if (!collectedAnyInventory && !asset.hardware && isWinAsset) {
    const targetHost = asset.hostname || asset.ipAddresses[0] || asset.id;
    const honestMsg =
      os.platform() !== 'win32'
        ? `${targetHost} is reachable on the network, but full Windows hardware/software inventory requires running PatchPulse on a Windows host or pairing an online Windows On-Premises Connector.`
        : formatFriendlyWindowsScanError(null, {
            host: targetHost,
            hasCredentials: Boolean(ctx?.hasSecret),
            reachable: true,
            purpose: 'inventory',
          });
    asset.discoveryError = honestMsg;
    state.inventoryWarningCount++;
    state.lastInventoryWarning = honestMsg;
  } else {
    asset.discoveryError = null;
  }

  if (outcome.collectedOsVersion) asset.osOrFirmwareVersion = outcome.collectedOsVersion;
  if (outcome.collectedModel) asset.model = outcome.collectedModel;
  if (outcome.collectedSerial) asset.serialNumber = outcome.collectedSerial;
  if (outcome.collectedPrimaryMac && outcome.collectedPrimaryMac !== '00:00:00:00:00:00') {
    asset.macAddress = outcome.collectedPrimaryMac;
  }
  if (!isSoftwareOnly && outcome.collectedHardware) {
    asset.hardware = outcome.collectedHardware;
    if (outcome.collectedHardware.domainOrWorkgroup) {
      asset.adMetadata = {
        ...asset.adMetadata,
        domain: asset.adMetadata?.domain || outcome.collectedHardware.domainOrWorkgroup,
      };
    }
  }
  if (!isHardwareOnly && outcome.collectedSoftware && outcome.collectedSoftware.length > 0) {
    const swRows: InstalledSoftware[] = outcome.collectedSoftware
      .slice(0, MAX_SOFTWARE_PER_ASSET)
      .map((p) => ({
        id: `sw-${crypto.randomUUID().slice(0, 8)}`,
        assetId: asset.id,
        name: p.name,
        vendor: p.vendor,
        version: p.version,
        installDate: result.timestamp,
        source: p.source,
        sourceCategory: p.sourceCategory,
        architecture: p.architecture,
        installPath: p.installPath,
        sizeMb: p.sizeMb,
      }));
    state.replacedSoftwareByAsset.set(asset.id, swRows);
    state.softwareItemsCollected += swRows.length;
  }

  const swCount = isHardwareOnly ? 0 : (outcome.collectedSoftware?.length ?? 0);
  const drvCount = isSoftwareOnly ? 0 : (outcome.collectedHardware?.drivers?.length ?? 0);
  if (stepId) {
    updateActivityStep(tenantId, actId, stepId, {
      status:
        result.error || (!collectedAnyInventory && !asset.hardware && isWinAsset)
          ? 'warning'
          : 'completed',
      command: result.adapterName,
      detail: asset.discoveryError
        ? asset.discoveryError
        : `${result.adapterName}${swCount ? ` · ${swCount} apps/KBs` : ''}${drvCount ? ` · ${drvCount} drivers` : ''}`,
    });
  }
  appendRemotePcLog({
    db,
    tenantId,
    asset,
    category: 'scan',
    status: asset.discoveryError ? 'WARN' : 'INFO',
    transport: result.adapterName,
    summary: asset.discoveryError
      ? `Scan reachable with warning (${result.adapterName})`
      : `${result.adapterName}${swCount ? ` · ${swCount} apps/KBs` : ''}${drvCount ? ` · ${drvCount} drivers` : ''}`,
    details: outcome.credentialDetail ? [outcome.credentialDetail] : undefined,
    error: asset.discoveryError || null,
    timestamp: result.timestamp,
  });

  let pendingHandledInline = false;
  if (outcome.pendingChecked && outcome.collectedPendingUpdates) {
    const cmd = `WinRM single-pass -> Microsoft.Update.Session.Search -> ${asset.hostname}`;
    const pStepId = addActivityStep(tenantId, actId, {
      label: `Checking missing updates on ${asset.hostname} (single-pass)`,
      command: cmd,
    });
    applyPendingUpdatesToAsset(asset, outcome.collectedPendingUpdates, {
      tenantId,
      useLocalFallback: false,
      command: cmd,
      activity: { tenantId, actId, stepId: pStepId },
    });
    pendingHandledInline = true;
  }

  state.processedCount++;
  if (ownActivity) {
    setActivityProgress(tenantId, actId, { completedCount: state.processedCount });
  }
  state.discoveredCount++;
  return { isWinAsset, pendingHandledInline };
}

export function queueConnectorDiscoveryOrFail(params: {
  db: PatchPulseDatabase;
  tenantId: string;
  actId: string;
  stepId: string | null;
  asset: Asset;
  ctx: VaultedCredentialContext | null;
  outcome: RemoteScanOutcome;
  ownActivity: boolean;
  scanSignal: AbortSignal;
  state: BatchScanState;
}): void {
  const { db, tenantId, actId, stepId, asset, ctx, outcome, ownActivity, scanSignal, state } =
    params;
  const { result } = outcome;
  const onlineConn =
    asset.connectorId &&
    asset.connectorId !== 'local-host' &&
    asset.connectorId !== 'direct-probe'
      ? db.connectors.find((c) => c.id === asset.connectorId && c.status === 'Online')
      : undefined;

  if (onlineConn && outcome.credentialVerified !== false && !scanSignal.aborted) {
    const existingQueued = db.jobs.find(
      (j) =>
        j.jobType === 'Discovery' &&
        j.connectorId === onlineConn.id &&
        (j.state === 'Queued' || j.state === 'Running') &&
        j.targetAssetIds?.includes(asset.id)
    );
    const jobId = existingQueued?.id || `job-${crypto.randomUUID().slice(0, 8)}`;
    if (!existingQueued) {
      db.jobs.unshift({
        id: jobId,
        deploymentId: null,
        connectorId: onlineConn.id,
        jobType: 'Discovery',
        state: 'Queued',
        targetAssetIds: [asset.id],
        credentialRefId:
          ctx?.cred.id && ctx.cred.id !== 'ephemeral-domain'
            ? ctx.cred.id
            : (asset.credentialRefId ?? null),
        idempotencyKey: `idem-disc-${asset.id}-${Date.now()}`,
        attempts: 0,
        maxRetries: 2,
        timeoutSeconds: 300,
        createdAt: result.timestamp,
        updatedAt: result.timestamp,
      });
    }
    asset.discoveryError = `Direct control-plane probe unreachable (${result.error || 'private network'}); queued Discovery job ${jobId} for Online connector ${onlineConn.name}.`;
    state.queuedConnectorCount++;
    state.processedCount++;
    if (ownActivity) {
      setActivityProgress(tenantId, actId, { completedCount: state.processedCount });
    }
    return;
  }

  if (scanSignal.aborted) {
    if (stepId) {
      updateActivityStep(tenantId, actId, stepId, {
        status: 'warning',
        detail: 'Stopped by user',
      });
    }
    state.processedCount++;
    if (ownActivity) {
      setActivityProgress(tenantId, actId, { completedCount: state.processedCount });
    }
    return;
  }

  asset.lastDiscoveryAt = result.timestamp;
  asset.lastScanAt = result.timestamp;
  asset.connectorHealth = 'Unreachable';
  asset.discoveryError = result.error ?? 'Device unreachable during live network probe';
  state.lastError = asset.discoveryError;
  if (stepId) {
    updateActivityStep(tenantId, actId, stepId, {
      status: 'failed',
      detail: asset.discoveryError,
    });
  }
  appendRemotePcLog({
    db,
    tenantId,
    asset,
    category: 'scan',
    status: 'ERROR',
    transport: result.adapterName,
    summary:
      outcome.credentialVerified === false
        ? 'Authentication failed during remote scan'
        : 'Device unreachable during remote scan',
    details: outcome.credentialDetail ? [outcome.credentialDetail] : undefined,
    error: asset.discoveryError,
    timestamp: result.timestamp,
  });
  state.processedCount++;
  if (ownActivity) {
    setActivityProgress(tenantId, actId, { completedCount: state.processedCount });
  }
  state.unreachableCount++;
}
