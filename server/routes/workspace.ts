import { Router } from 'express';
import { rankVulnerabilitiesByRisk } from '../../shared/risk.ts';
import { getDatabase, persistDatabase } from '../engine/context.ts';
import { computeDashboardSummary } from '../engine/reporting.ts';
import { type AuthedRequest, requireAuth, requireRole } from '../security/middleware.ts';
import {
  getPatchRepoHealth,
  getRequiredPatchManifest,
  resolvePatchRepoDir,
} from '../patch-repo/index.ts';
import {
  buildSoftwareCountsByAsset,
  computeTenantUsage,
  getCurrentTenant,
  getStorageHealth,
  sanitizeUserForClient,
} from '../storage/index.ts';
import { getProtocolDefinition } from '../../shared/credentials.ts';
import {
  enrichAuditEvent,
  filterAuditEvents,
  getActivitySnapshot,
  requestStopActivity,
  requestStopAllActive,
} from '../logging-audit/index.ts';
import { hasVaultSecret } from '../security/vault.ts';

export { filterAuditEvents };

export function createWorkspaceRouter(): Router {
  const router = Router();
  router.use(requireAuth);

  router.get('/activity', (req: AuthedRequest, res) => {
    res.json(getActivitySnapshot(req.tenantId!));
  });

  router.post(
    '/activity/stop-all',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const stoppedCount = requestStopAllActive(req.tenantId!);
      res.json({ ok: true, stoppedCount });
    }
  );

  router.post(
    '/activity/:id/stop',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const taskId = String(req.params.id || '').trim();
      if (!taskId) {
        res.status(400).json({ error: 'Activity task id is required.' });
        return;
      }
      const outcome = requestStopActivity(req.tenantId!, taskId);
      if (!outcome.found) {
        res.status(404).json({ error: outcome.message });
        return;
      }
      res.json({
        ok: true,
        alreadyFinished: Boolean(outcome.alreadyFinished),
        status: outcome.status,
        message: outcome.message,
      });
    }
  );

  router.get('/workspace', (req: AuthedRequest, res) => {
    const tenantId = req.tenantId!;
    const tenant = getCurrentTenant();
    const db = getDatabase();
    const summary = computeDashboardSummary(db);
    const softwareCountsByAsset = buildSoftwareCountsByAsset(db.installedSoftware);
    const includeFullSoftware = req.query.lite !== 'true';
    const auditLimit = Math.min(500, Math.max(50, Number(req.query.auditLimit) || 200));

    res.json({
      summary,
      tenant,
      usage: computeTenantUsage(tenantId),
      storageHealth: getStorageHealth(tenantId),
      users: db.users.map((u) => sanitizeUserForClient(u, tenantId)),
      assets: db.assets,
      installedSoftware: includeFullSoftware ? db.installedSoftware : [],
      softwareCountsByAsset,
      totalSoftwareCount: db.installedSoftware.length,
      updates: db.updates,
      stagedPatches: db.stagedPatches ?? [],
      customUpdateSources: db.customUpdateSources ?? [],
      requiredPatchManifest: getRequiredPatchManifest(db),
      resolvedPatchRepoPath: (() => {
        try {
          return resolvePatchRepoDir(db.settings.localPatchRepoPath, tenantId);
        } catch {
          return db.settings.localPatchRepoPath;
        }
      })(),
      patchRepoHealth: getPatchRepoHealth(db.settings.localPatchRepoPath, tenantId),
      assetUpdates: db.assetUpdates,
      maintenanceWindows: db.maintenanceWindows,
      deployments: db.deployments,
      deploymentTargets: db.deploymentTargets,
      approvals: db.approvals,
      exclusions: db.exclusions,
      connectors: db.connectors,
      jobs: db.jobs,
      jobEvents: db.jobEvents,
      configurationBackups: db.configurationBackups,
      auditLog: db.auditLog.slice(0, auditLimit).map(enrichAuditEvent),
      totalAuditCount: db.auditLog.length,
      credentialRefs: db.credentialRefs.map((cr) => {
        const def = getProtocolDefinition(cr.protocol);
        return {
          ...cr,
          category: cr.category || def.category,
          authType: cr.authType || def.authType,
          port: cr.port ?? (cr.useTls && def.tlsPort ? def.tlsPort : def.defaultPort),
          useTls: cr.useTls ?? def.defaultTls,
          rotationIntervalDays: cr.rotationIntervalDays ?? 90,
          secretPresent: hasVaultSecret(cr.vaultKeyId, tenantId),
        };
      }),
      settings: db.settings,
      discoveryProfiles: db.discoveryProfiles ?? [],
      domainScanJobSummaries: (db.domainScanJobs ?? [])
        .slice(0, 20)
        .map(({ result: _r, ...meta }) => meta),
      uninstallJobs: db.uninstallJobs ?? [],
      quarantinedPatches: db.quarantinedPatches ?? [],
      wizardProgress: db.wizardProgress ?? null,
      currentUser: sanitizeUserForClient(req.user!, tenantId),
    });
  });

  router.get('/dashboard', (_req, res) => {
    const db = getDatabase();
    res.json(computeDashboardSummary(db));
  });

  router.get('/risk/prioritization', (_req: AuthedRequest, res) => {
    const db = getDatabase();
    const ranked = rankVulnerabilitiesByRisk({
      assets: db.assets,
      updates: db.updates,
      assetUpdates: db.assetUpdates,
      stagedPatches: db.stagedPatches ?? [],
      staleHours: db.settings.staleAssetHours || 72,
      riskSlaDays: db.settings.riskSlaDays,
    });
    res.json(ranked);
  });

  router.put('/wizard-progress', (req: AuthedRequest, res) => {
    const validSteps = new Set<'policy' | 'credentials' | 'discover'>([
      'policy',
      'credentials',
      'discover',
    ]);
    const isWizardStep = (s: unknown): s is 'policy' | 'credentials' | 'discover' =>
      typeof s === 'string' && validSteps.has(s as 'policy' | 'credentials' | 'discover');

    const db = getDatabase();
    const body = (req.body || {}) as {
      lastStepId?: unknown;
      skippedStepIds?: unknown;
      credentialsPending?: unknown;
      completedAt?: unknown;
    };
    const prev = db.wizardProgress ?? {
      lastStepId: 'policy' as const,
      skippedStepIds: [] as Array<'policy' | 'credentials' | 'discover'>,
      credentialsPending: false,
      completedAt: null,
      savedAt: new Date().toISOString(),
    };
    const skippedStepIds = Array.isArray(body.skippedStepIds)
      ? Array.from(new Set(body.skippedStepIds.filter(isWizardStep)))
      : prev.skippedStepIds;
    db.wizardProgress = {
      ...prev,
      ...(isWizardStep(body.lastStepId) ? { lastStepId: body.lastStepId } : {}),
      skippedStepIds,
      ...(typeof body.credentialsPending === 'boolean'
        ? { credentialsPending: body.credentialsPending }
        : {}),
      ...(body.completedAt === null || typeof body.completedAt === 'string'
        ? { completedAt: body.completedAt }
        : {}),
      savedAt: new Date().toISOString(),
    };
    persistDatabase();
    res.json({ wizardProgress: db.wizardProgress });
  });

  return router;
}
