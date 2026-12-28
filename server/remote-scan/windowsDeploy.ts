import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import type { Asset, UpdateItem } from '../../shared/types/index.ts';
import { extractKbId } from '../../shared/uninstall.ts';
import {
  type AdapterLog,
  type DeploymentExecutionResult,
  type StagedLocalPatchRef,
  type VerificationResult,
  failDeploy,
} from '../adapters/types.ts';
import { compareComparableVersions, isComparableVersion } from '../adapters/versions.ts';
import { parseJsonSafe, runPowerShellPlain } from '../inventory/helpers.ts';
import { sanitizePatchFilename } from '../patch-repo/paths.ts';
import {
  type VaultedCredentialContext,
  buildWinRmConnectionConfig,
  extractPrimaryTargetHost,
  formatFriendlyWindowsScanError,
  isSafeRemoteHost,
} from './context.ts';
import { buildRemoteWindowsDeployPsScript } from './windowsDeployScript.ts';
import { buildRemoteWindowsVerifyPsScript } from './windowsVerifyScript.ts';

export { buildRemoteWindowsDeployPsScript, buildRemoteWindowsVerifyPsScript };

interface RawRemoteDeployPayload {
  ok?: boolean;
  transport?: string | null;
  rebootRequired?: boolean;
  alreadyInstalled?: boolean;
  commandExecuted?: string | null;
  details?: string | null;
  error?: string | null;
}

interface RawRemoteVerifyPayload {
  ok?: boolean;
  verified?: boolean;
  transport?: string | null;
  method?: string | null;
  detectedVersion?: string | null;
  rebootPending?: boolean;
  installPending?: boolean;
  evidence?: string | null;
  error?: string | null;
}

function resolveUpdateMetadataForWindows(asset: Asset, update: UpdateItem) {
  const kbId =
    extractKbId(update.externalId) ||
    extractKbId(update.bulletinId || '') ||
    extractKbId(update.title) ||
    '';
  const pendingMatch = (asset.pendingUpdates ?? []).find((p) => {
    if (kbId && p.kbId && p.kbId.toUpperCase() === kbId) return true;
    if (
      update.sourceUpdateId &&
      p.sourceUpdateId &&
      p.sourceUpdateId.toLowerCase() === update.sourceUpdateId.toLowerCase()
    ) {
      return true;
    }
    return p.title.trim().toLowerCase() === update.title.trim().toLowerCase();
  });
  const sourceUpdateId = update.sourceUpdateId || pendingMatch?.sourceUpdateId || '';
  const productHints = Array.from(
    new Set(
      [
        ...(update.affectedProducts || []),
        pendingMatch?.title || '',
        update.title,
      ]
        .map((s) => s.trim())
        .filter((s) => s.length >= 2)
    )
  ).slice(0, 8);

  return { kbId, pendingMatch, sourceUpdateId, productHints };
}

export async function runRemoteWindowsDeploy(
  asset: Asset,
  update: UpdateItem,
  stagedPatch: StagedLocalPatchRef | null,
  ctx: VaultedCredentialContext | null,
  options?: { isLocal?: boolean; signal?: AbortSignal; requireAuthenticodeSignature?: boolean }
): Promise<DeploymentExecutionResult> {
  const isLocal = Boolean(options?.isLocal);
  const logs: AdapterLog[] = [
    {
      level: 'INFO',
      message: `${isLocal ? 'Executing local Windows deployment' : 'Connecting via WinRM'} to ${asset.hostname} for ${update.externalId}`,
    },
  ];

  if (os.platform() !== 'win32') {
    return failDeploy(
      'Remote Windows WinRM',
      logs,
      `Direct control-plane deployment for ${update.externalId} on Windows (${asset.connectionMethod}) cannot run from a ${os.platform()} server host without an Online On-Premises Connector (${asset.connectorId}). Run PatchPulse on a Windows host or install an Online On-Premises Connector in the target subnet.`
    );
  }

  let verifiedStaged: StagedLocalPatchRef | null = stagedPatch ?? null;
  if (verifiedStaged) {
    if (!fs.existsSync(verifiedStaged.absolutePath)) {
      return failDeploy(
        'Remote Windows WinRM',
        logs,
        `Staged patch file missing on disk before deployment: ${verifiedStaged.filename}`
      );
    }
    const liveSha = await new Promise<string>((resolve, reject) => {
      const hash = crypto.createHash('sha256');
      const stream = fs.createReadStream(verifiedStaged!.absolutePath);
      stream.on('data', (chunk) => hash.update(chunk));
      stream.on('error', reject);
      stream.on('end', () => resolve(hash.digest('hex')));
    });
    if (liveSha !== verifiedStaged.sha256.toLowerCase()) {
      return failDeploy(
        'Remote Windows WinRM',
        logs,
        `SHA-256 verification failed for ${verifiedStaged.filename} (expected ${verifiedStaged.sha256.slice(0, 12)}..., got ${liveSha.slice(0, 12)}...).`
      );
    }
    logs.push({
      level: 'INFO',
      message: `Verified local repository package ${verifiedStaged.filename} (SHA-256 ${liveSha.slice(0, 12)}...)`,
    });
  }

  const { host, explicitPort, fallbackIp } = isLocal
    ? { host: 'localhost', explicitPort: 5985, fallbackIp: undefined }
    : extractPrimaryTargetHost(asset, true);

  if (!isLocal && !isSafeRemoteHost(host)) {
    return failDeploy(
      'Remote Windows WinRM',
      logs,
      `Blocked deployment against invalid or restricted target address "${host}".`
    );
  }

  if (!isLocal && ctx && !ctx.hasSecret) {
    return failDeploy(
      ctx.cred.protocol,
      logs,
      `Bound credential "${ctx.cred.name}" (${ctx.cred.protocol}) is missing password/secret material.`
    );
  }

  const winRmCfg = isLocal
    ? {
        host: 'localhost',
        fallbackIp: '',
        port: 5985,
        username: '',
        password: '',
        authMode: 'Default' as const,
        useSsl: false,
      }
    : buildWinRmConnectionConfig({ host, explicitPort, fallbackIp, ctx });

  const { kbId, sourceUpdateId, productHints } = resolveUpdateMetadataForWindows(asset, update);
  const stdinPayload = JSON.stringify({
    local: isLocal,
    ...winRmCfg,
    kbId,
    externalId: update.externalId,
    updateTitle: update.title,
    updateType: update.updateType,
    sourceUpdateId,
    targetVersion: update.targetVersion || '',
    productHints,
    stagedFilePath: verifiedStaged ? verifiedStaged.absolutePath : '',
    stagedFilename: verifiedStaged ? sanitizePatchFilename(verifiedStaged.filename) : '',
    stagedSha256: verifiedStaged ? verifiedStaged.sha256 : '',
    requireAuthenticode: Boolean(options?.requireAuthenticodeSignature),
  });

  const psScript = buildRemoteWindowsDeployPsScript();
  let psRes = await runPowerShellPlain(
    'powershell.exe',
    psScript,
    300_000,
    4 * 1024 * 1024,
    undefined,
    stdinPayload,
    options?.signal
  );
  let parsed = parseJsonSafe<RawRemoteDeployPayload>(psRes.stdout);

  if (!parsed && psRes.code === 'ENOENT' && !options?.signal?.aborted) {
    const pwshRes = await runPowerShellPlain(
      'pwsh.exe',
      psScript,
      300_000,
      4 * 1024 * 1024,
      undefined,
      stdinPayload,
      options?.signal
    );
    if (pwshRes.code !== 'ENOENT' || pwshRes.stdout.trim()) {
      psRes = pwshRes;
      parsed = parseJsonSafe<RawRemoteDeployPayload>(pwshRes.stdout);
    }
  }

  const adapterName =
    parsed?.transport || (isLocal ? 'Local Host (Windows)' : ctx ? `WinRM (${ctx.cred.protocol})` : 'WinRM');

  if (parsed?.ok) {
    const cmdInfo = parsed.commandExecuted ? ` [${parsed.commandExecuted}]` : '';
    logs.push({
      level: parsed.rebootRequired ? 'WARN' : 'INFO',
      message: `${parsed.details || `Installed ${update.externalId} on ${asset.hostname}`}${cmdInfo}`,
    });
    return {
      success: true,
      rebootTriggered: Boolean(parsed.rebootRequired),
      verifiedInstalled: Boolean(parsed.alreadyInstalled),
      adapterName,
      logs,
    };
  }

  const rawErr =
    parsed?.error ||
    psRes.stderr?.trim() ||
    psRes.errorMessage ||
    `Remote Windows deployment failed on ${host}.`;
  const formattedErr = isLocal
    ? rawErr
    : formatFriendlyWindowsScanError(rawErr, {
        host,
        hasCredentials: Boolean(ctx?.hasSecret),
        port: winRmCfg.port,
        purpose: 'deploy',
      });
  return failDeploy(adapterName, logs, formattedErr.slice(0, 900));
}

export async function verifyRemoteWindowsUpdate(
  asset: Asset,
  update: UpdateItem,
  ctx: VaultedCredentialContext | null,
  options?: { isLocal?: boolean; signal?: AbortSignal }
): Promise<VerificationResult> {
  const isLocal = Boolean(options?.isLocal);
  if (os.platform() !== 'win32') {
    return {
      verified: false,
      adapterName: 'Remote Windows WinRM',
      evidence: `Remote Windows verification cannot run from a ${os.platform()} server host without an Online On-Premises Connector.`,
      detectedVersion: asset.osOrFirmwareVersion,
      error: 'Windows host or Online On-Premises Connector required for verification',
    };
  }

  const { host, explicitPort, fallbackIp } = isLocal
    ? { host: 'localhost', explicitPort: 5985, fallbackIp: undefined }
    : extractPrimaryTargetHost(asset, true);

  if (!isLocal && !isSafeRemoteHost(host)) {
    return {
      verified: false,
      adapterName: 'Remote Windows WinRM',
      evidence: `Blocked verification against invalid target address "${host}".`,
      detectedVersion: asset.osOrFirmwareVersion,
      error: 'Invalid target host',
    };
  }

  const winRmCfg = isLocal
    ? {
        host: 'localhost',
        fallbackIp: '',
        port: 5985,
        username: '',
        password: '',
        authMode: 'Default' as const,
        useSsl: false,
      }
    : buildWinRmConnectionConfig({ host, explicitPort, fallbackIp, ctx });

  const { kbId, sourceUpdateId, productHints } = resolveUpdateMetadataForWindows(asset, update);
  const stdinPayload = JSON.stringify({
    local: isLocal,
    ...winRmCfg,
    kbId,
    externalId: update.externalId,
    updateTitle: update.title,
    updateType: update.updateType,
    sourceUpdateId,
    productHints,
  });

  const psScript = buildRemoteWindowsVerifyPsScript();
  let psRes = await runPowerShellPlain(
    'powershell.exe',
    psScript,
    120_000,
    2 * 1024 * 1024,
    undefined,
    stdinPayload,
    options?.signal
  );
  let parsed = parseJsonSafe<RawRemoteVerifyPayload>(psRes.stdout);

  if (!parsed && psRes.code === 'ENOENT' && !options?.signal?.aborted) {
    const pwshRes = await runPowerShellPlain(
      'pwsh.exe',
      psScript,
      120_000,
      2 * 1024 * 1024,
      undefined,
      stdinPayload,
      options?.signal
    );
    if (pwshRes.code !== 'ENOENT' || pwshRes.stdout.trim()) {
      psRes = pwshRes;
      parsed = parseJsonSafe<RawRemoteVerifyPayload>(pwshRes.stdout);
    }
  }

  const adapterName = parsed?.transport || (isLocal ? 'Local Host (Windows)' : 'WinRM');
  if (!parsed) {
    const rawErr = psRes.stderr?.trim() || psRes.errorMessage || 'Verification command returned no response';
    return {
      verified: false,
      adapterName,
      evidence: rawErr,
      detectedVersion: asset.osOrFirmwareVersion,
      error: rawErr,
    };
  }

  if (!parsed.ok) {
    const friendly = isLocal
      ? parsed.error || 'Verification failed'
      : formatFriendlyWindowsScanError(parsed.error, {
          host,
          hasCredentials: Boolean(ctx?.hasSecret),
          port: winRmCfg.port,
          purpose: 'verify',
        });
    return {
      verified: false,
      adapterName,
      evidence: friendly,
      detectedVersion: asset.osOrFirmwareVersion,
      error: friendly,
    };
  }

  const detectedVer = parsed.detectedVersion?.trim() || asset.osOrFirmwareVersion;
  if (
    parsed.verified &&
    update.updateType === 'Application Update' &&
    isComparableVersion(update.targetVersion) &&
    isComparableVersion(detectedVer)
  ) {
    const cmp = compareComparableVersions(detectedVer, update.targetVersion);
    if (cmp !== null && cmp < 0) {
      return {
        verified: false,
        adapterName,
        detectedVersion: detectedVer,
        evidence: `${parsed.evidence || 'Registry check'} — installed version ${detectedVer} is still older than target ${update.targetVersion}.`,
        error: `Version mismatch: found ${detectedVer}, expected >= ${update.targetVersion}`,
      };
    }
  }

  return {
    verified: Boolean(parsed.verified),
    adapterName,
    evidence: parsed.evidence || `Checked ${update.externalId} via ${parsed.method || adapterName}`,
    detectedVersion: detectedVer,
    error: parsed.verified ? undefined : parsed.error || `Could not confirm ${update.externalId} installed`,
  };
}
