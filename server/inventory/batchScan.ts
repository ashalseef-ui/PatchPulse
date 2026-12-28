import os from 'node:os';
import type { Asset, PatchPulseDatabase, ScanScope, UserAccount } from '../../shared/types/index.ts';
import { isLocalHostAsset, resolveAdapterForAsset } from '../adapters/index.ts';
import {
  addActivityStep,
  finishActivity,
  getActivityAbortSignal,
  isActivityCancelled,
  setActivityProgress,
  startActivity,
  updateActivityStep,
} from '../logging-audit/index.ts';
import { appendAudit, persistDatabase } from '../engine/context.ts';
import { recordDailyTrendSnapshot } from '../engine/reporting.ts';
import { assessAllAssetsAgainstUpdates, discoverLiveLocalHost } from '../feeds/index.ts';
import {
  applyCredentialVerificationStatus,
  discoverRemoteAssetWithCredential,
  isWindowsAssetForAgentlessScan,
  resolveVaultedCredentialContext,
  type RemotePendingUpdatesPayload,
  type VaultedCredentialContext,
} from '../remote-scan/index.ts';
import { scanLivePendingUpdatesForAsset } from '../routes/assets/helpers.ts';
import {
  applyReachabilityOutcome,
  applyReachableRemoteOutcome,
  createBatchScanState,
  queueConnectorDiscoveryOrFail,
} from './batchHostResult.ts';

interface InventoryScanBatchOptions {
  db: PatchPulseDatabase;
  tenantId: string;
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>;
  targets: Asset[];
  overrideCredId?: string | null;
  ephemeralDomainCtx?: VaultedCredentialContext | null;
  activityId?: string;
  ownActivity?: boolean;
  activityTitle?: string;
  auditAction?: string;
  auditReason?: string;
  signal?: AbortSignal;
  concurrency?: number;
  scanScope?: ScanScope;
}

interface InventoryScanBatchResult {
  discoveredCount: number;
  unreachableCount: number;
  queuedConnectorCount: number;
  credentialedCount: number;
  authFailedCount: number;
  inventoryWarningCount: number;
  lastInventoryWarning: string | null;
  lastError: string | null;
  softwareItemsCollected: number;
  matchedPairs: number;
  stopped: boolean;
  timestamp: string;
}

export async function runInventoryScanForTargets(
  opts: InventoryScanBatchOptions
): Promise<InventoryScanBatchResult> {
  const {
    db,
    tenantId,
    actor,
    targets,
    overrideCredId = null,
    ephemeralDomainCtx = null,
    ownActivity = !opts.activityId,
    activityTitle = 'Full Hardware & Software Inventory Scan',
    auditAction = 'DISCOVERY_SCAN_EXECUTED',
    auditReason = 'On-demand live host & credentialed protocol scan',
    concurrency = 16,
  } = opts;

  const state = createBatchScanState();
  let stoppedByUser = false;

  if (opts.scanScope === 'compliance') {
    const matchedPairs = assessAllAssetsAgainstUpdates(db);
    recordDailyTrendSnapshot(db);
    persistDatabase();
    appendAudit(
      db,
      actor,
      'FLEET_COMPLIANCE_EVALUATED',
      'Asset',
      'fleet',
      'Fleet Threat Feed & Catalog Compliance',
      'Prior catalog state',
      `Evaluated ${targets.length} asset(s) against catalog: ${matchedPairs} update match(es) refreshed.`,
      opts.auditReason || 'Threat Feed & Catalog Compliance Scan'
    );
    if (ownActivity) {
      const compActId = startActivity(tenantId, {
        kind: 'manual-scan',
        title: activityTitle,
        targetLabel: targets.length === 1 ? targets[0].hostname : `${targets.length} device(s)`,
        currentStep: 'Re-evaluated fleet against catalog',
        currentCommand: 'Local threat-feed & catalog compliance matching',
        totalCount: 1,
      });
      setActivityProgress(tenantId, compActId, { completedCount: 1 });
      finishActivity(
        tenantId,
        compActId,
        'completed',
        `Evaluated ${targets.length} asset(s) · ${matchedPairs} update match(es)`
      );
    }
    return {
      discoveredCount: targets.length,
      unreachableCount: 0,
      queuedConnectorCount: 0,
      credentialedCount: 0,
      authFailedCount: 0,
      inventoryWarningCount: 0,
      lastInventoryWarning: null,
      lastError: null,
      softwareItemsCollected: 0,
      matchedPairs,
      stopped: false,
      timestamp: new Date().toISOString(),
    };
  }

  if (targets.length === 0) {
    return {
      discoveredCount: 0,
      unreachableCount: 0,
      queuedConnectorCount: 0,
      credentialedCount: 0,
      authFailedCount: 0,
      inventoryWarningCount: 0,
      lastInventoryWarning: null,
      lastError: null,
      softwareItemsCollected: 0,
      matchedPairs: assessAllAssetsAgainstUpdates(db),
      stopped: false,
      timestamp: new Date().toISOString(),
    };
  }

  const localTargets = targets.filter((a) => isLocalHostAsset(a));
  const remoteTargets = targets.filter((a) => !isLocalHostAsset(a));
  const targetLabel =
    targets.length === 1 ? targets[0].hostname : `${targets.length} device(s)`;

  const actId =
    opts.activityId ??
    startActivity(tenantId, {
      kind: 'manual-scan',
      title: activityTitle,
      targetLabel,
      currentStep: `Preparing scan for ${targetLabel}`,
      currentCommand: ephemeralDomainCtx
        ? 'Using inline Domain Login (memory only)'
        : 'Using saved credential profile or current Windows login',
      totalCount: targets.length,
    });

  const activitySignal = getActivityAbortSignal(tenantId, actId);
  const externalSignal = opts.signal;
  const combinedController = new AbortController();
  const abortCombined = () => {
    if (!combinedController.signal.aborted) combinedController.abort();
  };
  if (activitySignal?.aborted || externalSignal?.aborted) abortCombined();
  activitySignal?.addEventListener('abort', abortCombined, { once: true });
  externalSignal?.addEventListener('abort', abortCombined, { once: true });
  const scanSignal = combinedController.signal;

  const isReachabilityOnly = opts.scanScope === 'reachability';
  const isPendingOnly = opts.scanScope === 'pending_updates';
  const isHardwareOnly = opts.scanScope === 'hardware';
  const isSoftwareOnly = opts.scanScope === 'software';
  const includePendingInFullScan =
    (!opts.scanScope || opts.scanScope === 'all') && os.platform() === 'win32';

  try {
    for (const asset of localTargets) {
      if (scanSignal.aborted || isActivityCancelled(tenantId, actId)) {
        stoppedByUser = true;
        break;
      }
      const stepId = addActivityStep(tenantId, actId, {
        label: `Scanning local host ${asset.hostname}`,
        command: isReachabilityOnly
          ? 'Local host loopback reachability probe'
          : isPendingOnly
            ? 'Microsoft.Update.Session.Search (OS Updates)'
            : os.platform() === 'win32'
              ? 'powershell.exe -> Local OS, hardware, drivers, KBs, software'
              : 'Local host OS & package inventory collector',
      });

      if (isReachabilityOnly) {
        asset.lastScanAt = new Date().toISOString();
        asset.lastCheckInAt = asset.lastScanAt;
        asset.connectorHealth = 'Healthy';
        asset.discoveryError = null;
        updateActivityStep(tenantId, actId, stepId, {
          status: 'completed',
          command: 'Local loopback',
          detail: 'Host online and responding',
        });
        state.processedCount++;
        if (ownActivity) setActivityProgress(tenantId, actId, { completedCount: state.processedCount });
        state.discoveredCount++;
        continue;
      }

      if (!isPendingOnly) {
        await discoverLiveLocalHost(db, asset);
        state.softwareItemsCollected += db.installedSoftware.filter((s) => s.assetId === asset.id).length;
      }

      if (
        (includePendingInFullScan || isPendingOnly) &&
        os.platform() === 'win32' &&
        !scanSignal.aborted &&
        !isActivityCancelled(tenantId, actId)
      ) {
        setActivityProgress(tenantId, actId, {
          currentStep: `Checking live updates on ${asset.hostname}`,
          currentCommand: `Microsoft.Update.Session.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")`,
        });
        await scanLivePendingUpdatesForAsset(asset, null, true, undefined, scanSignal);
      }
      updateActivityStep(tenantId, actId, stepId, {
        status: asset.pendingUpdatesNote ? 'warning' : 'completed',
        detail:
          asset.pendingUpdatesNote ||
          (isPendingOnly
            ? 'Pending Windows updates checked'
            : isHardwareOnly
              ? 'Local hardware & drivers collected'
              : isSoftwareOnly
                ? 'Local software & KBs collected'
                : 'Hardware, software & live updates collected'),
      });
      state.processedCount++;
      if (ownActivity) setActivityProgress(tenantId, actId, { completedCount: state.processedCount });
      state.discoveredCount++;
    }

    const workerCount = Math.max(1, Math.min(concurrency, 32, remoteTargets.length || 1));
    const PENDING_CONCURRENCY = 8;
    let activePending = 0;
    const pendingWaiters: Array<() => void> = [];
    const acquirePendingSlot = async (): Promise<void> => {
      if (activePending < PENDING_CONCURRENCY) {
        activePending++;
        return;
      }
      await new Promise<void>((resolve) => pendingWaiters.push(resolve));
      activePending++;
    };
    const releasePendingSlot = (): void => {
      activePending--;
      const next = pendingWaiters.shift();
      if (next) next();
    };

    let nextRemoteIdx = 0;
    const processRemoteHost = async (asset: Asset) => {
      const targetHint = asset.hostname || asset.ipAddresses[0] || asset.id;

      if (isReachabilityOnly) {
        const stepId = addActivityStep(tenantId, actId, {
          label: `Probing reachability for ${targetHint}`,
          command: `TCP / ICMP network reachability probe -> ${targetHint}`,
        });
        const probeRes = await resolveAdapterForAsset(asset).discover(asset);
        applyReachabilityOutcome({
          asset,
          result: probeRes,
          tenantId,
          actId,
          stepId,
          ownActivity,
          state,
        });
        return;
      }

      const ctx = overrideCredId
        ? resolveVaultedCredentialContext(db, tenantId, overrideCredId, asset)
        : ephemeralDomainCtx ??
          resolveVaultedCredentialContext(db, tenantId, asset.credentialRefId, asset);
      const isWin = isWindowsAssetForAgentlessScan(asset);

      // On Windows pending_updates scans, go straight to runWindowsPendingUpdatesScan
      // (which already performs sub-second DNS + TCP/5985/135 preflight without double probing).
      if (isPendingOnly && isWin && os.platform() === 'win32') {
        if (ctx) state.credentialedCount++;
        let pendingRes: RemotePendingUpdatesPayload | null = null;
        await acquirePendingSlot();
        try {
          if (!scanSignal.aborted && !isActivityCancelled(tenantId, actId)) {
            pendingRes = await scanLivePendingUpdatesForAsset(
              asset,
              ctx,
              false,
              {
                tenantId,
                actId,
                label: `Checking missing updates on ${asset.hostname}`,
                command: `Preflight + Invoke-Command -> Microsoft.Update.Session.Search -> ${asset.hostname}`,
              },
              scanSignal
            );
          }
        } finally {
          releasePendingSlot();
        }
        const ts = pendingRes?.scannedAt || new Date().toISOString();
        const noteText = pendingRes?.note || '';
        const wasAborted =
          scanSignal.aborted ||
          isActivityCancelled(tenantId, actId) ||
          /^Stopped by user\.?$/i.test(noteText);
        if (wasAborted) {
          stoppedByUser = true;
          state.processedCount++;
          if (ownActivity) setActivityProgress(tenantId, actId, { completedCount: state.processedCount });
          return;
        }
        asset.lastDiscoveryAt = ts;
        asset.lastScanAt = ts;
        const isConnFailure =
          !pendingRes ||
          /could not connect|could not resolve hostname|timed out waiting/i.test(noteText);
        const isAuthFailure = /(?:access (?:was )?denied|windows could not verify)/i.test(noteText);
        if (isAuthFailure) state.authFailedCount++;
        if (isConnFailure) {
          asset.connectorHealth = 'Unreachable';
          asset.discoveryError = noteText || 'Device unreachable during pending updates check';
          state.lastError = asset.discoveryError;
          state.unreachableCount++;
        } else {
          asset.lastCheckInAt = ts;
          asset.connectorHealth = 'Healthy';
          asset.discoveryError = isAuthFailure ? noteText : null;
          state.discoveredCount++;
        }
        state.processedCount++;
        if (ownActivity) setActivityProgress(tenantId, actId, { completedCount: state.processedCount });
        return;
      }

      const cmdHint =
        isWin && os.platform() === 'win32'
          ? `Preflight + WinRM/CIM${includePendingInFullScan ? ' (single-pass + WUA)' : ''} -> ${targetHint}:5985`
          : ctx?.cred.protocol
            ? `${ctx.cred.protocol} probe -> ${targetHint}`
            : `TCP/network reachability probe -> ${targetHint}`;
      const stepId = addActivityStep(tenantId, actId, {
        label: `Scanning ${targetHint}`,
        command: cmdHint,
      });

      const outcome = isPendingOnly
        ? { result: await resolveAdapterForAsset(asset).discover(asset), credentialUsed: Boolean(ctx) }
        : await discoverRemoteAssetWithCredential(
            asset,
            ctx,
            (a) => resolveAdapterForAsset(a).discover(a),
            scanSignal,
            includePendingInFullScan
          );

      if (outcome.credentialUsed) {
        state.credentialedCount++;
        if (ctx?.cred && ctx.cred.id !== 'ephemeral-domain' && outcome.credentialVerified !== undefined) {
          applyCredentialVerificationStatus(
            ctx.cred,
            outcome.credentialVerified,
            outcome.credentialDetail ||
              (outcome.credentialVerified
                ? `Verified against ${asset.hostname}`
                : `Authentication failed on ${asset.hostname}`)
          );
        }
        if (outcome.credentialVerified === false) state.authFailedCount++;
      }

      if (outcome.result.reachable) {
        const { isWinAsset, pendingHandledInline } = applyReachableRemoteOutcome({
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
        });

        if (
          (includePendingInFullScan || isPendingOnly) &&
          isWinAsset &&
          !pendingHandledInline &&
          outcome.credentialVerified !== false &&
          !stoppedByUser &&
          !scanSignal.aborted &&
          !isActivityCancelled(tenantId, actId)
        ) {
          await acquirePendingSlot();
          try {
            if (!scanSignal.aborted && !isActivityCancelled(tenantId, actId)) {
              await scanLivePendingUpdatesForAsset(
                asset,
                ctx,
                false,
                {
                  tenantId,
                  actId,
                  label: `Checking missing updates on ${asset.hostname}`,
                  command: `Invoke-Command -> Microsoft.Update.Session.Search("IsInstalled=0 and IsHidden=0 and Type='Software'") -> ${asset.hostname}`,
                },
                scanSignal
              );
            }
          } finally {
            releasePendingSlot();
          }
        }
        return;
      }

      queueConnectorDiscoveryOrFail({
        db,
        tenantId,
        actId,
        stepId,
        asset,
        ctx,
        outcome,
        ownActivity,
        scanSignal,
        state,
      });
    };

    if (
      remoteTargets.length > 0 &&
      !stoppedByUser &&
      !scanSignal.aborted &&
      !isActivityCancelled(tenantId, actId)
    ) {
      await Promise.all(
        Array.from({ length: workerCount }, async () => {
          while (nextRemoteIdx < remoteTargets.length) {
            if (stoppedByUser || scanSignal.aborted || isActivityCancelled(tenantId, actId)) {
              stoppedByUser = true;
              break;
            }
            const asset = remoteTargets[nextRemoteIdx++];
            await processRemoteHost(asset);
          }
        })
      );
    }

    if (state.replacedSoftwareByAsset.size > 0) {
      const kept = db.installedSoftware.filter((s) => !state.replacedSoftwareByAsset.has(s.assetId));
      for (const rows of state.replacedSoftwareByAsset.values()) kept.push(...rows);
      db.installedSoftware = kept;
    }

    const matchedPairs =
      isReachabilityOnly ? db.assetUpdates.length : assessAllAssetsAgainstUpdates(db);

    appendAudit(
      db,
      actor,
      auditAction,
      'Discovery',
      'scan-batch',
      `${targets.length} infrastructure asset(s)`,
      'Prior scan state',
      `${state.discoveredCount} reachable, ${state.unreachableCount} unreachable${state.softwareItemsCollected ? `, ${state.softwareItemsCollected} software/KB items` : ''}${state.credentialedCount ? `, ${state.credentialedCount} credentialed` : ''}${state.authFailedCount ? `, ${state.authFailedCount} auth failure(s)` : ''}${state.queuedConnectorCount ? `, ${state.queuedConnectorCount} queued via connector` : ''}`,
      auditReason
    );
    recordDailyTrendSnapshot(db);
    persistDatabase();

    const summaryReason = state.lastError || state.lastInventoryWarning;
    const summary = `${stoppedByUser ? 'Stopped by user · ' : ''}${state.discoveredCount} reachable, ${state.unreachableCount} unreachable${state.authFailedCount ? `, ${state.authFailedCount} auth failure(s)` : ''}${state.inventoryWarningCount ? `, ${state.inventoryWarningCount} warning(s)` : ''}${state.queuedConnectorCount ? `, ${state.queuedConnectorCount} queued` : ''}${summaryReason ? ` — ${summaryReason.slice(0, 140)}` : ''}`;
    if (ownActivity) {
      finishActivity(
        tenantId,
        actId,
        stoppedByUser
          ? 'warning'
          : state.unreachableCount > 0 && state.discoveredCount === 0
            ? 'failed'
            : state.unreachableCount > 0 || state.inventoryWarningCount > 0 || state.authFailedCount > 0
              ? 'warning'
              : 'completed',
        summary
      );
    }

    return {
      discoveredCount: state.discoveredCount,
      unreachableCount: state.unreachableCount,
      queuedConnectorCount: state.queuedConnectorCount,
      credentialedCount: state.credentialedCount,
      authFailedCount: state.authFailedCount,
      inventoryWarningCount: state.inventoryWarningCount,
      lastInventoryWarning: state.lastInventoryWarning,
      lastError: state.lastError,
      softwareItemsCollected: state.softwareItemsCollected,
      matchedPairs,
      stopped: stoppedByUser,
      timestamp: new Date().toISOString(),
    };
  } catch (err) {
    if (ownActivity) {
      finishActivity(
        tenantId,
        actId,
        'failed',
        err instanceof Error ? err.message : 'Manual scan failed.'
      );
    }
    throw err;
  } finally {
    activitySignal?.removeEventListener('abort', abortCombined);
    externalSignal?.removeEventListener('abort', abortCombined);
  }
}
