import fs from 'node:fs';
import { Router } from 'express';
import { appendAudit, getDatabase, persistDatabase } from '../../engine/context.ts';
import { resetDatabase } from '../../engine/reporting.ts';
import { resetAuditChainLedger } from '../../logging-audit/index.ts';
import { tryCreatePreClearSafetyBackup } from '../../services/backup/index.ts';
import { diffGovernanceSettings, normalizeSettingsPatch } from './settingsHelpers.ts';
import {
  type AuthedRequest,
  abortTenantDomainScans,
  asyncHandler,
  requireAuth,
} from '../../security/middleware.ts';
import { getVaultDiagnostics, rotateVaultMasterKey } from '../../security/vault.ts';
import {
  resolvePatchRepoDir,
  resolveSafeRepoRelativeFile,
  validateAndConfigurePatchRepoPath,
} from '../../patch-repo/index.ts';
import {
  DEFAULT_TENANT_ID,
  createSqliteBackup,
  getCurrentTenant,
  persistPlatformState,
} from '../../storage/index.ts';

export function createAdminRouter(): Router {
  const router = Router();
  router.use(requireAuth);

  router.put('/settings', asyncHandler(async (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const patch = (req.body || {}) as Partial<typeof db.settings>;

    if (typeof patch.orgName === 'string' && !patch.orgName.trim()) {
      res.status(400).json({ error: 'Workspace name cannot be blank.' });
      return;
    }
    if (typeof patch.localPatchRepoPath === 'string') {
      try {
        validateAndConfigurePatchRepoPath(db, patch.localPatchRepoPath, req.tenantId);
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Invalid local patch storage path.',
        });
        return;
      }
    }

    const prevSettings = { ...db.settings };
    const safePatch = normalizeSettingsPatch(patch, db.settings);
    db.settings = { ...db.settings, ...safePatch };
    if (db.settings.requireCentralRepoOnly) {
      db.settings.preferLocalPatchRepo = true;
    }
    if (db.settings.orgName !== prevSettings.orgName && db.settings.orgName.trim()) {
      const tenant = getCurrentTenant();
      if (tenant.name !== db.settings.orgName) {
        tenant.name = db.settings.orgName;
        tenant.updatedAt = new Date().toISOString();
        persistPlatformState();
      }
    }

    const diff = diffGovernanceSettings(prevSettings, db.settings);
    appendAudit(
      db,
      actor,
      'GOVERNANCE_SETTINGS_UPDATED',
      'Settings',
      'global',
      'Policy & Safety Settings',
      diff.previousSummary,
      diff.newSummary,
      `Updated ${diff.changedCount} policy setting(s)`
    );
    persistDatabase();
    res.json({ settings: db.settings });
  }));

  router.post('/admin/clear-all', (req: AuthedRequest, res) => {
    const actor = req.user!;
    const tenantId = req.tenantId!;
    const body = (req.body || {}) as { confirmText?: string };
    if (body.confirmText !== 'CLEAR ALL') {
      res.status(400).json({ error: 'Confirmation phrase must equal "CLEAR ALL".' });
      return;
    }
    abortTenantDomainScans(tenantId);

    const existingDb = getDatabase();
    let cleanedPatchFiles = 0;
    try {
      const repoDir = resolvePatchRepoDir(existingDb.settings.localPatchRepoPath, tenantId);
      for (const patchFile of existingDb.stagedPatches ?? []) {
        try {
          const safePath = resolveSafeRepoRelativeFile(
            repoDir,
            patchFile.relativePath || patchFile.filename
          );
          if (fs.existsSync(safePath)) {
            fs.unlinkSync(safePath);
            cleanedPatchFiles++;
          }
        } catch {
          // Skip symlinks or files outside the confined patch repository
        }
      }
    } catch {
      // Ignore invalid legacy repo path while still completing database reset
    }

    const safetyBackup = tryCreatePreClearSafetyBackup();
    resetAuditChainLedger(existingDb, tenantId);
    const fresh = resetDatabase(actor);
    appendAudit(
      fresh,
      actor,
      'STAGED_PATCHES_CLEANED_ON_RESET',
      'PatchRepository',
      'local-repo',
      'Local Patch Storage',
      `${(existingDb.stagedPatches ?? []).length} tracked file(s)`,
      `${cleanedPatchFiles} file(s) deleted from disk`,
      safetyBackup.backupId
        ? `Database reset confirmed; pre-clear safety backup: ${safetyBackup.backupId}`
        : 'Database reset confirmed'
    );
    persistDatabase();

    res.json({
      ok: true,
      clearedAt: new Date().toISOString(),
      preservedAdminId: actor.id,
      cleanedPatchFiles,
      safetyBackupId: safetyBackup.backupId,
    });
  });

  router.post('/admin/sqlite-backup', (req: AuthedRequest, res) => {
    if (req.tenantId !== DEFAULT_TENANT_ID) {
      res.status(403).json({
        error: 'SQLite backups can only be created in the primary workspace.',
      });
      return;
    }
    const actor = req.user!;
    const db = getDatabase();
    try {
      const backup = createSqliteBackup();
      appendAudit(
        db,
        actor,
        'SQLITE_BACKUP_CREATED',
        'Database',
        backup.filename,
        backup.filename,
        'WAL live database',
        `${backup.sizeBytes} bytes`,
        'Created a WAL-safe SQLite backup using VACUUM INTO'
      );
      persistDatabase();
      res.status(201).json({ ok: true, backup });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to create WAL-safe SQLite backup.',
      });
    }
  });

  router.post('/admin/vault/rotate-key', (req: AuthedRequest, res) => {
    if (req.tenantId !== DEFAULT_TENANT_ID) {
      res.status(403).json({
        error: 'Vault master key rotation can only be executed in the primary workspace.',
      });
      return;
    }
    const actor = req.user!;
    const db = getDatabase();
    const { rotateSessionSecret, rotateConnectorSecret } = (req.body || {}) as {
      rotateSessionSecret?: boolean;
      rotateConnectorSecret?: boolean;
    };
    try {
      const result = rotateVaultMasterKey({
        rotateSessionSecret: Boolean(rotateSessionSecret),
        rotateConnectorSecret: Boolean(rotateConnectorSecret),
      });
      appendAudit(
        db,
        actor,
        'VAULT_MASTER_KEY_ROTATED',
        'Security',
        'vault',
        'Master Key Rotation',
        'Previous vault key version',
        `Rotated ${result.rotatedCount} encrypted secret(s)`,
        `sessionRotated=${result.sessionSecretRotated}, connectorRotated=${result.connectorSecretRotated}`
      );
      persistDatabase();
      res.json({
        ok: true,
        rotatedCount: result.rotatedCount,
        rotatedAt: result.rotatedAt,
        sessionSecretRotated: result.sessionSecretRotated,
        connectorSecretRotated: result.connectorSecretRotated,
        diagnostics: getVaultDiagnostics(),
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Vault master key rotation failed.',
      });
    }
  });

  return router;
}
