import type { Asset, DomainScanRequest } from '../../../shared/types/index.ts';
import { addActivityStep, updateActivityStep } from '../../logging-audit/index.ts';
import type { EphemeralAdAuth } from '../../domain-scan/index.ts';
import { getDatabase } from '../../engine/context.ts';
import { appendRemotePcLog } from '../../patch-repo/index.ts';
import {
  type RemotePendingUpdatesPayload,
  type VaultedCredentialContext,
  applyCredentialVerificationStatus,
  resolveVaultedCredentialContext,
  runWindowsPendingUpdatesScan,
} from '../../remote-scan/index.ts';

export const activeDomainJobActivityIds = new Map<string, string>();

export function sanitizeDomainScanRequestPayload(
  raw: Partial<DomainScanRequest>
): DomainScanRequest {
  const mode = raw.mode === 'ad' || raw.mode === 'subnet' || raw.mode === 'both' ? raw.mode : 'both';
  const cidrTrimmed = typeof raw.cidr === 'string' ? raw.cidr.trim() : '';
  return {
    mode,
    domain: typeof raw.domain === 'string' ? raw.domain.trim() || undefined : undefined,
    ouFilter: typeof raw.ouFilter === 'string' ? raw.ouFilter.trim() || undefined : undefined,
    cidr: cidrTrimmed || undefined,
    maxHosts: raw.maxHosts,
    probePorts: raw.probePorts,
    ports: Array.isArray(raw.ports) ? raw.ports : undefined,
    timeoutMs: raw.timeoutMs,
    concurrency: raw.concurrency,
    delayMs: raw.delayMs,
    portProbeMode:
      raw.portProbeMode === 'parallel' || raw.portProbeMode === 'sequential'
        ? raw.portProbeMode
        : undefined,
    includeDisabled: raw.includeDisabled,
    windowsOnly: raw.windowsOnly !== false,
    adCredentialRefId:
      mode !== 'subnet' && typeof raw.adCredentialRefId === 'string' && raw.adCredentialRefId.trim()
        ? raw.adCredentialRefId.trim()
        : null,
  };
}

export function buildAdAuthForDomainScan(
  db: ReturnType<typeof getDatabase>,
  tenantId: string,
  mode: DomainScanRequest['mode'],
  body: Partial<DomainScanRequest> & { bindUsername?: unknown; bindPassword?: unknown }
): { auth?: EphemeralAdAuth; error?: string } {
  // Basic subnet/CIDR scan never uses credentials
  if (mode === 'subnet') return {};

  const adCredId =
    typeof body.adCredentialRefId === 'string' && body.adCredentialRefId.trim()
      ? body.adCredentialRefId.trim()
      : null;

  const manualUser =
    typeof body.bindUsername === 'string' && body.bindUsername.trim()
      ? body.bindUsername.trim()
      : undefined;
  const manualPass =
    typeof body.bindPassword === 'string' && body.bindPassword.length > 0
      ? body.bindPassword
      : undefined;

  if (adCredId) {
    const ctx = resolveVaultedCredentialContext(db, tenantId, adCredId);
    if (!ctx) {
      return { error: 'Selected vaulted AD credential profile was not found.' };
    }
    if (!ctx.hasSecret) {
      return {
        error: `Vaulted credential "${ctx.cred.name}" has no secret stored. Rotate or update it in Credentials.`,
      };
    }
    const vaultedPass = ctx.secrets.password || ctx.secrets.rawSecret;
    const effectivePass = manualPass ?? vaultedPass;
    const effectiveUser = manualUser ?? ctx.cred.username;
    const isLdapPort =
      typeof ctx.cred.port === 'number' && [389, 636, 3268, 3269].includes(ctx.cred.port);
    const effectivePort =
      ctx.cred.protocol === 'AD / LDAP Bind' || isLdapPort ? ctx.cred.port : undefined;
    return {
      auth: {
        username: effectiveUser,
        password: effectivePass,
        domain:
          (typeof body.domain === 'string' && body.domain.trim()) ||
          ctx.cred.domain ||
          undefined,
        port: effectivePort,
        useTls: ctx.cred.useTls,
        credentialRefId: ctx.cred.id,
        credentialName: ctx.cred.name,
        onAuthOutcome: ({ verified, detail }) => {
          const liveDb = getDatabase();
          const liveCred = liveDb.credentialRefs.find((c) => c.id === ctx.cred.id);
          if (liveCred) {
            applyCredentialVerificationStatus(liveCred, verified, detail);
          }
        },
      },
    };
  }

  if (manualUser && manualPass) {
    return {
      auth: {
        username: manualUser,
        password: manualPass,
      },
    };
  }

  const adPriorityProtocols = [
    'AD / LDAP Bind',
    'Domain User / Password',
    'WinRM / Kerberos',
    'WinRM / NTLM',
  ];
  const savedAdCred = adPriorityProtocols
    .map((proto) =>
      db.credentialRefs.find(
        (c) =>
          c.protocol === proto &&
          resolveVaultedCredentialContext(db, tenantId, c.id)?.hasSecret
      )
    )
    .find(Boolean);

  if (savedAdCred) {
    const ctx = resolveVaultedCredentialContext(db, tenantId, savedAdCred.id);
    if (ctx?.hasSecret) {
      const vaultedPass = ctx.secrets.password || ctx.secrets.rawSecret;
      const isLdapPort =
        typeof ctx.cred.port === 'number' && [389, 636, 3268, 3269].includes(ctx.cred.port);
      const effectivePort =
        ctx.cred.protocol === 'AD / LDAP Bind' || isLdapPort ? ctx.cred.port : undefined;
      return {
        auth: {
          username: ctx.cred.username,
          password: vaultedPass,
          domain:
            (typeof body.domain === 'string' && body.domain.trim()) ||
            ctx.cred.domain ||
            undefined,
          port: effectivePort,
          useTls: ctx.cred.useTls,
          credentialRefId: ctx.cred.id,
          credentialName: ctx.cred.name,
          onAuthOutcome: ({ verified, detail }) => {
            const liveDb = getDatabase();
            const liveCred = liveDb.credentialRefs.find((c) => c.id === ctx.cred.id);
            if (liveCred) {
              applyCredentialVerificationStatus(liveCred, verified, detail);
            }
          },
        },
      };
    }
  }

  return {};
}

export function describeDomainScanCommand(reqPayload: DomainScanRequest): string {
  if (reqPayload.mode === 'ad') {
    return `AD LDAP query -> ${reqPayload.domain || 'auto-detected domain'}${reqPayload.ouFilter ? ` (OU: ${reqPayload.ouFilter})` : ''}`;
  }
  if (reqPayload.mode === 'subnet') {
    return `ICMP/TCP subnet sweep -> ${reqPayload.cidr || 'local subnet'}`;
  }
  return `AD LDAP + subnet sweep -> ${reqPayload.domain || 'auto domain'} / ${reqPayload.cidr || 'local subnet'}`;
}

export function applyPendingUpdatesToAsset(
  asset: Asset,
  livePending: RemotePendingUpdatesPayload,
  options?: {
    tenantId?: string;
    useLocalFallback?: boolean;
    command?: string | null;
    activity?: {
      tenantId: string;
      actId: string;
      stepId?: string | null;
      pluralUnit?: string;
    };
  }
): void {
  const unit = options?.activity?.pluralUnit ?? 'OS update(s)';
  asset.pendingUpdatesWuaOk = livePending.wuaSucceeded;
  asset.pendingUpdatesRebootPending = livePending.rebootPending;
  if (livePending.wuaSucceeded) {
    asset.pendingUpdates = livePending.items;
  } else {
    asset.pendingUpdates = (asset.pendingUpdates ?? []).filter(
      (p) => p.source === 'Windows Update' && p.category === 'OS Patch'
    );
  }
  asset.pendingUpdatesScannedAt = livePending.scannedAt;
  asset.pendingUpdatesNote = livePending.note;

  if (!options?.useLocalFallback) {
    appendRemotePcLog({
      db: getDatabase(),
      tenantId: options?.tenantId ?? options?.activity?.tenantId,
      asset,
      category: 'pending-updates',
      status: livePending.note ? 'WARN' : 'INFO',
      command: options?.command ?? null,
      summary: `${livePending.items.length} missing ${unit}${livePending.rebootPending ? ' (reboot pending)' : ''}`,
      error: livePending.note || null,
      timestamp: livePending.scannedAt,
    });
  }
  if (options?.activity?.stepId) {
    updateActivityStep(options.activity.tenantId, options.activity.actId, options.activity.stepId, {
      status: livePending.note ? 'warning' : 'completed',
      detail: livePending.note
        ? `${livePending.items.length} item(s) · ${livePending.note}`
        : `${livePending.items.length} missing ${unit}`,
    });
  }
}

/** Collects live missing Windows OS updates onto an asset and optionally logs an activity step. */
export async function scanLivePendingUpdatesForAsset(
  asset: Asset,
  ctx: VaultedCredentialContext | null,
  useLocalFallback: boolean,
  activity?: {
    tenantId: string;
    actId: string;
    label: string;
    command: string;
    pluralUnit?: string;
  },
  signal?: AbortSignal
): Promise<RemotePendingUpdatesPayload | null> {
  const stepId = activity
    ? addActivityStep(activity.tenantId, activity.actId, {
        label: activity.label,
        command: activity.command,
      })
    : null;
  try {
    const livePending = await runWindowsPendingUpdatesScan(asset, ctx, useLocalFallback, signal);
    applyPendingUpdatesToAsset(asset, livePending, {
      tenantId: activity?.tenantId,
      useLocalFallback,
      command: activity?.command ?? null,
      activity: activity && stepId ? { ...activity, stepId } : undefined,
    });
    return livePending;
  } catch (err) {
    asset.pendingUpdatesWuaOk = false;
    asset.pendingUpdatesScannedAt = new Date().toISOString();
    asset.pendingUpdatesNote =
      err instanceof Error ? err.message : 'Live pending-updates check failed.';
    if (!useLocalFallback) {
      appendRemotePcLog({
        db: getDatabase(),
        tenantId: activity?.tenantId,
        asset,
        category: 'pending-updates',
        status: 'ERROR',
        command: activity?.command ?? null,
        summary: 'Live pending-updates check failed',
        error: asset.pendingUpdatesNote,
        timestamp: asset.pendingUpdatesScannedAt,
      });
    }
    if (activity && stepId) {
      updateActivityStep(activity.tenantId, activity.actId, stepId, {
        status: 'warning',
        detail: asset.pendingUpdatesNote,
      });
    }
    return null;
  }
}
