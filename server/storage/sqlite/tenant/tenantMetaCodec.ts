import type { DatabaseSync } from 'node:sqlite';
import type {
  AutoGroupUndoSnapshot,
  GovernanceSettings,
  SetupWizardProgress,
  SsoConfig,
  TenantRecord,
} from '../../../../shared/types/index.ts';
import { toBoolInt } from '../codecs/types.ts';

// ---------- Tenants + SSO Config ----------

export function loadTenantsWithSso(db: DatabaseSync): TenantRecord[] {
  const rows = db
    .prepare(
      `SELECT t.id, t.name, t.slug, t.subscription_status, t.billing_email, t.created_at, t.updated_at,
              s.enabled, s.provider, s.issuer_url, s.client_id, s.domain_hint, s.enforce_sso,
              s.default_role, s.has_client_secret, s.last_tested_at, s.last_test_status
       FROM tenants t
       LEFT JOIN tenant_sso_config s ON s.tenant_id = t.id
       ORDER BY t.created_at ASC`
    )
    .all() as Array<{
    id: string;
    name: string;
    slug: string;
    subscription_status: TenantRecord['subscriptionStatus'];
    billing_email: string;
    created_at: string;
    updated_at: string;
    enabled: number | null;
    provider: SsoConfig['provider'] | null;
    issuer_url: string | null;
    client_id: string | null;
    domain_hint: string | null;
    enforce_sso: number | null;
    default_role: SsoConfig['defaultRole'] | null;
    has_client_secret: number | null;
    last_tested_at: string | null;
    last_test_status: string | null;
  }>;

  return rows.map((r) => {
    const ssoConfig: SsoConfig = {
      enabled: Boolean(r.enabled),
      provider: r.provider || 'OIDC',
      issuerUrl: r.issuer_url || '',
      clientId: r.client_id || '',
      domainHint: r.domain_hint || '',
      enforceSso: Boolean(r.enforce_sso),
      defaultRole: r.default_role || 'Read-only user',
      hasClientSecret: Boolean(r.has_client_secret),
      lastTestedAt: r.last_tested_at ?? null,
      lastTestStatus: r.last_test_status ?? null,
    };
    return {
      id: r.id,
      name: r.name,
      slug: r.slug,
      subscriptionStatus: r.subscription_status,
      billingEmail: r.billing_email,
      createdAt: r.created_at,
      updatedAt: r.updated_at,
      ssoConfig,
    };
  });
}

export function upsertTenantWithSso(db: DatabaseSync, t: TenantRecord): void {
  db.prepare(
    `INSERT INTO tenants (id, name, slug, subscription_status, billing_email, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET
       name = excluded.name,
       slug = excluded.slug,
       subscription_status = excluded.subscription_status,
       billing_email = excluded.billing_email,
       created_at = excluded.created_at,
       updated_at = excluded.updated_at`
  ).run(
    t.id,
    t.name,
    t.slug,
    t.subscriptionStatus,
    t.billingEmail || '',
    t.createdAt,
    t.updatedAt
  );

  const s = t.ssoConfig;
  db.prepare(
    `INSERT INTO tenant_sso_config (
       tenant_id, enabled, provider, issuer_url, client_id, domain_hint, enforce_sso,
       default_role, has_client_secret, last_tested_at, last_test_status
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(tenant_id) DO UPDATE SET
       enabled = excluded.enabled,
       provider = excluded.provider,
       issuer_url = excluded.issuer_url,
       client_id = excluded.client_id,
       domain_hint = excluded.domain_hint,
       enforce_sso = excluded.enforce_sso,
       default_role = excluded.default_role,
       has_client_secret = excluded.has_client_secret,
       last_tested_at = excluded.last_tested_at,
       last_test_status = excluded.last_test_status`
  ).run(
    t.id,
    s?.enabled ? 1 : 0,
    s?.provider || 'OIDC',
    s?.issuerUrl || '',
    s?.clientId || '',
    s?.domainHint || '',
    s?.enforceSso ? 1 : 0,
    s?.defaultRole || 'Read-only user',
    s?.hasClientSecret ? 1 : 0,
    s?.lastTestedAt ?? null,
    s?.lastTestStatus ?? null
  );
}

// ---------- Tenant Settings & Singletons ----------

export function loadTenantSettings(db: DatabaseSync, tenantId: string): GovernanceSettings | null {
  const r = db
    .prepare('SELECT * FROM tenant_settings WHERE tenant_id = ?')
    .get(tenantId) as Record<string, string | number | null> | undefined;
  if (!r) return null;

  const settings: GovernanceSettings = {
    orgName: String(r.org_name ?? ''),
    requireSecondApproverForCritical: Boolean(r.require_second_approver_critical),
    requireSecondApproverForProdInfra: Boolean(r.require_second_approver_prod_infra),
    requireBackupBeforeFirmware: Boolean(r.require_backup_before_firmware),
    defaultFailureThresholdPercent: Number(r.default_failure_threshold_percent ?? 25),
    staleAssetHours: Number(r.stale_asset_hours ?? 24),
    connectorTokenTtlMinutes: Number(r.connector_token_ttl_minutes ?? 60),
    alertEmailRecipients: String(r.alert_email_recipients ?? ''),
    alertWebhookEnabled: Boolean(r.alert_webhook_enabled),
    alertWebhookUrl: String(r.alert_webhook_url ?? ''),
    alertLastDispatchAt: (r.alert_last_dispatch_at as string | null) ?? null,
    alertLastDispatchStatus: (r.alert_last_dispatch_status as string | null) ?? null,
    alertOnKevMissing: Boolean(r.alert_on_kev_missing),
    alertOnDeploymentFailure: Boolean(r.alert_on_deployment_failure),
    alertOnStaleConnector: Boolean(r.alert_on_stale_connector),
    localPatchRepoPath: String(r.local_patch_repo_path ?? './patch-repository'),
    patchRepoMode: r.patch_repo_mode === 'shared' ? 'shared' : 'local',
    sharedPatchFolderPath: String(r.shared_patch_folder_path ?? ''),
    organizeByUpdateFolders: Boolean(r.organize_by_update_folders),
    preferLocalPatchRepo: Boolean(r.prefer_local_patch_repo),
    requireCentralRepoOnly: Boolean(r.require_central_repo_only),
    requireStagedPackageChecksum: Boolean(r.require_staged_package_checksum),
    requireAuthenticodeSignature: Boolean(r.require_authenticode_signature),
    autoRollbackOnFailure: Boolean(r.auto_rollback_on_failure),
    manualScanOnly: Boolean(r.manual_scan_only),
    auditRetentionDays: Number(r.audit_retention_days ?? 365),
    riskSlaDays: {
      Critical: Number(r.risk_sla_critical ?? 7),
      High: Number(r.risk_sla_high ?? 14),
      Medium: Number(r.risk_sla_medium ?? 30),
      Low: Number(r.risk_sla_low ?? 90),
    },
    autoSyncFeedsHours: Number(r.auto_sync_feeds_hours ?? 0),
    lastFeedSyncAt: (r.last_feed_sync_at as string | null) ?? null,
    lastGoodFeedSyncAt: (r.last_good_feed_sync_at as string | null) ?? null,
    lastFeedSyncStatus: (r.last_feed_sync_status as GovernanceSettings['lastFeedSyncStatus']) ?? null,
    lastFeedSyncError: (r.last_feed_sync_error as string | null) ?? null,
    feedStale: Boolean(r.feed_stale),
  };

  if (r.auto_discovery_interval_hours !== null) {
    settings.autoDiscoveryIntervalHours = Number(r.auto_discovery_interval_hours);
  }
  if (r.auto_discovery_cidrs !== null) {
    settings.autoDiscoveryCidrs = String(r.auto_discovery_cidrs);
  }
  if (r.auto_import_discovered_hosts !== null) {
    settings.autoImportDiscoveredHosts = Boolean(r.auto_import_discovered_hosts);
  }
  if (r.last_auto_discovery_at !== null) {
    settings.lastAutoDiscoveryAt = String(r.last_auto_discovery_at);
  }
  if (r.last_auto_discovery_summary !== null) {
    settings.lastAutoDiscoverySummary = String(r.last_auto_discovery_summary);
  }
  if (r.post_patch_reboot_mode !== null) {
    settings.postPatchRebootMode = r.post_patch_reboot_mode as GovernanceSettings['postPatchRebootMode'];
  }
  if (r.require_restore_point_before_os_patch !== null) {
    settings.requireRestorePointBeforeOsPatch = Boolean(r.require_restore_point_before_os_patch);
  }
  if (r.suspend_bitlocker_for_firmware !== null) {
    settings.suspendBitlockerForFirmware = Boolean(r.suspend_bitlocker_for_firmware);
  }
  if (r.require_reboot_approval !== null) {
    settings.requireRebootApproval = Boolean(r.require_reboot_approval);
  }
  return settings;
}

export function saveTenantSettings(
  db: DatabaseSync,
  tenantId: string,
  s: GovernanceSettings,
  nowIso: string
): void {
  db.prepare(
    `INSERT INTO tenant_settings (
       tenant_id, org_name, require_second_approver_critical, require_second_approver_prod_infra,
       require_backup_before_firmware, default_failure_threshold_percent, stale_asset_hours,
       connector_token_ttl_minutes, alert_email_recipients, alert_webhook_enabled, alert_webhook_url,
       alert_last_dispatch_at, alert_last_dispatch_status, alert_on_kev_missing,
       alert_on_deployment_failure, alert_on_stale_connector, local_patch_repo_path,
       patch_repo_mode, shared_patch_folder_path, organize_by_update_folders,
       prefer_local_patch_repo, require_central_repo_only, require_staged_package_checksum,
       require_authenticode_signature, auto_rollback_on_failure, manual_scan_only,
       audit_retention_days, risk_sla_critical, risk_sla_high, risk_sla_medium, risk_sla_low,
       auto_sync_feeds_hours, last_feed_sync_at, last_good_feed_sync_at, last_feed_sync_status,
       last_feed_sync_error, feed_stale, auto_discovery_interval_hours, auto_discovery_cidrs,
       auto_import_discovered_hosts, last_auto_discovery_at, last_auto_discovery_summary,
       post_patch_reboot_mode, require_restore_point_before_os_patch,
       suspend_bitlocker_for_firmware, require_reboot_approval, updated_at
     ) VALUES (
       ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
       ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
     )
     ON CONFLICT(tenant_id) DO UPDATE SET
       org_name = excluded.org_name,
       require_second_approver_critical = excluded.require_second_approver_critical,
       require_second_approver_prod_infra = excluded.require_second_approver_prod_infra,
       require_backup_before_firmware = excluded.require_backup_before_firmware,
       default_failure_threshold_percent = excluded.default_failure_threshold_percent,
       stale_asset_hours = excluded.stale_asset_hours,
       connector_token_ttl_minutes = excluded.connector_token_ttl_minutes,
       alert_email_recipients = excluded.alert_email_recipients,
       alert_webhook_enabled = excluded.alert_webhook_enabled,
       alert_webhook_url = excluded.alert_webhook_url,
       alert_last_dispatch_at = excluded.alert_last_dispatch_at,
       alert_last_dispatch_status = excluded.alert_last_dispatch_status,
       alert_on_kev_missing = excluded.alert_on_kev_missing,
       alert_on_deployment_failure = excluded.alert_on_deployment_failure,
       alert_on_stale_connector = excluded.alert_on_stale_connector,
       local_patch_repo_path = excluded.local_patch_repo_path,
       patch_repo_mode = excluded.patch_repo_mode,
       shared_patch_folder_path = excluded.shared_patch_folder_path,
       organize_by_update_folders = excluded.organize_by_update_folders,
       prefer_local_patch_repo = excluded.prefer_local_patch_repo,
       require_central_repo_only = excluded.require_central_repo_only,
       require_staged_package_checksum = excluded.require_staged_package_checksum,
       require_authenticode_signature = excluded.require_authenticode_signature,
       auto_rollback_on_failure = excluded.auto_rollback_on_failure,
       manual_scan_only = excluded.manual_scan_only,
       audit_retention_days = excluded.audit_retention_days,
       risk_sla_critical = excluded.risk_sla_critical,
       risk_sla_high = excluded.risk_sla_high,
       risk_sla_medium = excluded.risk_sla_medium,
       risk_sla_low = excluded.risk_sla_low,
       auto_sync_feeds_hours = excluded.auto_sync_feeds_hours,
       last_feed_sync_at = excluded.last_feed_sync_at,
       last_good_feed_sync_at = excluded.last_good_feed_sync_at,
       last_feed_sync_status = excluded.last_feed_sync_status,
       last_feed_sync_error = excluded.last_feed_sync_error,
       feed_stale = excluded.feed_stale,
       auto_discovery_interval_hours = excluded.auto_discovery_interval_hours,
       auto_discovery_cidrs = excluded.auto_discovery_cidrs,
       auto_import_discovered_hosts = excluded.auto_import_discovered_hosts,
       last_auto_discovery_at = excluded.last_auto_discovery_at,
       last_auto_discovery_summary = excluded.last_auto_discovery_summary,
       post_patch_reboot_mode = excluded.post_patch_reboot_mode,
       require_restore_point_before_os_patch = excluded.require_restore_point_before_os_patch,
       suspend_bitlocker_for_firmware = excluded.suspend_bitlocker_for_firmware,
       require_reboot_approval = excluded.require_reboot_approval,
       updated_at = excluded.updated_at`
  ).run(
    tenantId,
    s.orgName ?? '',
    s.requireSecondApproverForCritical ? 1 : 0,
    s.requireSecondApproverForProdInfra ? 1 : 0,
    s.requireBackupBeforeFirmware ? 1 : 0,
    s.defaultFailureThresholdPercent ?? 25,
    s.staleAssetHours ?? 24,
    s.connectorTokenTtlMinutes ?? 60,
    s.alertEmailRecipients ?? '',
    s.alertWebhookEnabled ? 1 : 0,
    s.alertWebhookUrl ?? '',
    s.alertLastDispatchAt ?? null,
    s.alertLastDispatchStatus ?? null,
    (s.alertOnKevMissing ?? true) ? 1 : 0,
    (s.alertOnDeploymentFailure ?? true) ? 1 : 0,
    (s.alertOnStaleConnector ?? true) ? 1 : 0,
    s.localPatchRepoPath ?? './patch-repository',
    s.patchRepoMode === 'shared' ? 'shared' : 'local',
    s.sharedPatchFolderPath ?? '',
    s.organizeByUpdateFolders ? 1 : 0,
    (s.preferLocalPatchRepo ?? true) ? 1 : 0,
    s.requireCentralRepoOnly ? 1 : 0,
    (s.requireStagedPackageChecksum ?? true) ? 1 : 0,
    s.requireAuthenticodeSignature ? 1 : 0,
    s.autoRollbackOnFailure ? 1 : 0,
    (s.manualScanOnly ?? true) ? 1 : 0,
    s.auditRetentionDays ?? 365,
    s.riskSlaDays?.Critical ?? 7,
    s.riskSlaDays?.High ?? 14,
    s.riskSlaDays?.Medium ?? 30,
    s.riskSlaDays?.Low ?? 90,
    s.autoSyncFeedsHours ?? 0,
    s.lastFeedSyncAt ?? null,
    s.lastGoodFeedSyncAt ?? null,
    s.lastFeedSyncStatus ?? null,
    s.lastFeedSyncError ?? null,
    s.feedStale ? 1 : 0,
    s.autoDiscoveryIntervalHours ?? null,
    s.autoDiscoveryCidrs ?? null,
    toBoolInt(s.autoImportDiscoveredHosts),
    s.lastAutoDiscoveryAt ?? null,
    s.lastAutoDiscoverySummary ?? null,
    s.postPatchRebootMode ?? null,
    toBoolInt(s.requireRestorePointBeforeOsPatch),
    toBoolInt(s.suspendBitlockerForFirmware),
    toBoolInt(s.requireRebootApproval),
    nowIso
  );
}

export function loadAcknowledgedAlerts(
  db: DatabaseSync,
  tenantId: string
): Record<string, { by: string; at: string }> {
  const rows = db
    .prepare(
      'SELECT alert_key, acknowledged_by, acknowledged_at FROM tenant_acknowledged_alerts WHERE tenant_id = ?'
    )
    .all(tenantId) as Array<{
    alert_key: string;
    acknowledged_by: string;
    acknowledged_at: string;
  }>;
  const out: Record<string, { by: string; at: string }> = {};
  for (const r of rows) {
    out[r.alert_key] = { by: r.acknowledged_by, at: r.acknowledged_at };
  }
  return out;
}

export function saveAcknowledgedAlerts(
  db: DatabaseSync,
  tenantId: string,
  alerts: Record<string, { by: string; at: string }>
): void {
  db.prepare('DELETE FROM tenant_acknowledged_alerts WHERE tenant_id = ?').run(tenantId);
  const stmt = db.prepare(
    'INSERT INTO tenant_acknowledged_alerts (tenant_id, alert_key, acknowledged_by, acknowledged_at) VALUES (?, ?, ?, ?)'
  );
  for (const [k, v] of Object.entries(alerts || {})) {
    stmt.run(tenantId, k, v.by ?? '', v.at ?? '');
  }
}

export function loadWizardProgress(
  db: DatabaseSync,
  tenantId: string
): SetupWizardProgress | null {
  const r = db
    .prepare(
      'SELECT last_step_id, credentials_pending, completed_at, saved_at FROM tenant_wizard_progress WHERE tenant_id = ?'
    )
    .get(tenantId) as
    | {
        last_step_id: SetupWizardProgress['lastStepId'];
        credentials_pending: number | null;
        completed_at: string | null;
        saved_at: string | null;
      }
    | undefined;
  if (!r) return null;
  const skippedRows = db
    .prepare(
      'SELECT step_id FROM tenant_wizard_skipped_steps WHERE tenant_id = ? ORDER BY seq ASC'
    )
    .all(tenantId) as Array<{ step_id: SetupWizardProgress['lastStepId'] }>;
  const out: SetupWizardProgress = {
    lastStepId: r.last_step_id,
    skippedStepIds: skippedRows.map((s) => s.step_id),
    completedAt: r.completed_at ?? null,
    savedAt: r.saved_at ?? null,
  };
  if (r.credentials_pending !== null) {
    out.credentialsPending = Boolean(r.credentials_pending);
  }
  return out;
}

export function saveWizardProgress(
  db: DatabaseSync,
  tenantId: string,
  progress: SetupWizardProgress | null | undefined
): void {
  db.prepare('DELETE FROM tenant_wizard_progress WHERE tenant_id = ?').run(tenantId);
  if (!progress) return;
  db.prepare(
    'INSERT INTO tenant_wizard_progress (tenant_id, last_step_id, credentials_pending, completed_at, saved_at) VALUES (?, ?, ?, ?, ?)'
  ).run(
    tenantId,
    progress.lastStepId,
    toBoolInt(progress.credentialsPending),
    progress.completedAt ?? null,
    progress.savedAt ?? null
  );
  const skipped = progress.skippedStepIds ?? [];
  if (skipped.length > 0) {
    const stmt = db.prepare(
      'INSERT INTO tenant_wizard_skipped_steps (tenant_id, seq, step_id) VALUES (?, ?, ?)'
    );
    for (let i = 0; i < skipped.length; i++) stmt.run(tenantId, i, skipped[i]);
  }
}

export function loadAutoGroupUndo(
  db: DatabaseSync,
  tenantId: string
): AutoGroupUndoSnapshot | null {
  const r = db
    .prepare(
      'SELECT id, created_at, strategy_label FROM tenant_auto_group_undo WHERE tenant_id = ?'
    )
    .get(tenantId) as { id: string; created_at: string; strategy_label: string } | undefined;
  if (!r) return null;
  const entryRows = db
    .prepare(
      'SELECT asset_id, hostname, previous_group_tag FROM tenant_auto_group_undo_entries WHERE tenant_id = ? ORDER BY seq ASC'
    )
    .all(tenantId) as Array<{ asset_id: string; hostname: string; previous_group_tag: string }>;
  return {
    id: r.id,
    createdAt: r.created_at,
    strategyLabel: r.strategy_label,
    entries: entryRows.map((e) => ({
      assetId: e.asset_id,
      hostname: e.hostname,
      previousGroupTag: e.previous_group_tag,
    })),
  };
}

export function saveAutoGroupUndo(
  db: DatabaseSync,
  tenantId: string,
  undo: AutoGroupUndoSnapshot | null | undefined
): void {
  db.prepare('DELETE FROM tenant_auto_group_undo WHERE tenant_id = ?').run(tenantId);
  if (!undo) return;
  db.prepare(
    'INSERT INTO tenant_auto_group_undo (tenant_id, id, created_at, strategy_label) VALUES (?, ?, ?, ?)'
  ).run(tenantId, undo.id, undo.createdAt, undo.strategyLabel);
  const entries = undo.entries ?? [];
  if (entries.length > 0) {
    const stmt = db.prepare(
      'INSERT INTO tenant_auto_group_undo_entries (tenant_id, seq, asset_id, hostname, previous_group_tag) VALUES (?, ?, ?, ?, ?)'
    );
    for (let i = 0; i < entries.length; i++) {
      stmt.run(tenantId, i, entries[i].assetId, entries[i].hostname, entries[i].previousGroupTag);
    }
  }
}
