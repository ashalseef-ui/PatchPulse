import type { DatabaseSync } from 'node:sqlite';
import type {
  AssetUpdate,
  AuditEvent,
  InstalledSoftware,
  UpdateItem,
} from '../../../../shared/types/index.ts';
import { groupByKey, toBoolInt } from '../codecs/types.ts';

// ---------- Installed Software ----------

export function loadInstalledSoftwareRelational(db: DatabaseSync, tenantId: string): InstalledSoftware[] {
  const rows = db
    .prepare('SELECT * FROM installed_software WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  return rows.map((r) => {
    const sw: InstalledSoftware = {
      id: String(r.id),
      assetId: String(r.asset_id),
      name: String(r.name),
      vendor: String(r.vendor ?? ''),
      version: String(r.version ?? ''),
      installDate: String(r.install_date ?? ''),
      source: String(r.source ?? ''),
    };
    if (r.source_category !== null) sw.sourceCategory = r.source_category as InstalledSoftware['sourceCategory'];
    if (r.architecture !== null) sw.architecture = String(r.architecture);
    if (r.install_path !== null) sw.installPath = String(r.install_path);
    if (r.size_mb !== null) sw.sizeMb = Number(r.size_mb);
    return sw;
  });
}

export function upsertInstalledSoftwareRelational(
  db: DatabaseSync,
  tenantId: string,
  upserts: ReadonlyArray<{ id: string; sortOrder: number; item: InstalledSoftware }>
): void {
  if (upserts.length === 0) return;
  const stmt = db.prepare(
    `INSERT OR REPLACE INTO installed_software (
       tenant_id, id, asset_id, name, vendor, version, install_date, source,
       source_category, architecture, install_path, size_mb, sort_order
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  for (const rec of upserts) {
    const s = rec.item;
    stmt.run(
      tenantId, s.id, s.assetId, s.name, s.vendor ?? '', s.version ?? '',
      s.installDate ?? '', s.source ?? '', s.sourceCategory ?? null,
      s.architecture ?? null, s.installPath ?? null, s.sizeMb ?? null, rec.sortOrder
    );
  }
}

// ---------- Updates ----------

export function loadUpdatesRelational(db: DatabaseSync, tenantId: string): UpdateItem[] {
  const rows = db
    .prepare('SELECT * FROM updates WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  if (rows.length === 0) return [];

  const listsByUpd = groupByKey(
    db
      .prepare('SELECT update_id, list_kind, value FROM update_list_values WHERE tenant_id = ? ORDER BY update_id ASC, list_kind ASC, seq ASC')
      .all(tenantId) as Array<{ update_id: string; list_kind: string; value: string }>,
    (r) => r.update_id
  );

  return rows.map((r) => {
    const id = String(r.id);
    const lists = listsByUpd.get(id) ?? [];
    const cves: string[] = [];
    const cwes: string[] = [];
    const affectedProducts: string[] = [];
    const intermediateReleases: string[] = [];
    const prerequisites: string[] = [];
    for (const lv of lists) {
      if (lv.list_kind === 'cve') cves.push(lv.value);
      else if (lv.list_kind === 'cwe') cwes.push(lv.value);
      else if (lv.list_kind === 'product') affectedProducts.push(lv.value);
      else if (lv.list_kind === 'intermediate') intermediateReleases.push(lv.value);
      else if (lv.list_kind === 'prereq') prerequisites.push(lv.value);
    }

    const u: UpdateItem = {
      id,
      externalId: String(r.external_id),
      title: String(r.title),
      updateType: r.update_type as UpdateItem['updateType'],
      vendor: String(r.vendor ?? ''),
      category: String(r.category ?? ''),
      bulletinId: String(r.bulletin_id ?? ''),
      cves,
      severity: r.severity as UpdateItem['severity'],
      cvssScore: Number(r.cvss_score ?? 0),
      knownExploited: Boolean(r.known_exploited),
      affectedProducts,
      targetVersion: String(r.target_version ?? ''),
      minRequiredVersion: (r.min_required_version as string | null) ?? null,
      intermediateReleases,
      releaseDate: String(r.release_date ?? ''),
      downloadSizeMb: Number(r.download_size_mb ?? 0),
      source: r.source as UpdateItem['source'],
      supersededBy: (r.superseded_by as string | null) ?? null,
      prerequisites,
      rebootRequired: Boolean(r.reboot_required),
      serviceDisruption: Boolean(r.service_disruption),
      upgradePathNotes: String(r.upgrade_path_notes ?? ''),
      supportStatus: r.support_status as UpdateItem['supportStatus'],
      eolDate: (r.eol_date as string | null) ?? null,
    };
    if (r.known_ransomware_campaign !== null) u.knownRansomwareCampaign = Boolean(r.known_ransomware_campaign);
    if (r.kev_due_date !== null) u.kevDueDate = String(r.kev_due_date);
    if (Boolean(r.has_cwes)) u.cwes = cwes;
    if (r.epss_score !== null) u.epssScore = Number(r.epss_score);
    if (r.epss_percentile !== null) u.epssPercentile = Number(r.epss_percentile);
    if (r.threat_intel_updated_at !== null) u.threatIntelUpdatedAt = String(r.threat_intel_updated_at);
    if (r.download_url !== null) u.downloadUrl = String(r.download_url);
    if (r.expected_sha256 !== null) u.expectedSha256 = String(r.expected_sha256);
    if (r.source_update_id !== null) u.sourceUpdateId = String(r.source_update_id);
    if (r.revision_number !== null) u.revisionNumber = Number(r.revision_number);
    return u;
  });
}

export function upsertUpdatesRelational(
  db: DatabaseSync,
  tenantId: string,
  upserts: ReadonlyArray<{ id: string; sortOrder: number; item: UpdateItem }>
): void {
  if (upserts.length === 0) return;
  const stmt = db.prepare(
    `INSERT OR REPLACE INTO updates (
       tenant_id, id, external_id, title, update_type, vendor, category, bulletin_id, severity,
       cvss_score, known_exploited, known_ransomware_campaign, kev_due_date, epss_score,
       epss_percentile, threat_intel_updated_at, target_version, min_required_version,
       release_date, download_size_mb, source, superseded_by, reboot_required, service_disruption,
       upgrade_path_notes, download_url, expected_sha256, source_update_id, revision_number,
       support_status, eol_date, has_cwes, sort_order
     ) VALUES (
       ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
     )`
  );
  const insertList = db.prepare(
    'INSERT INTO update_list_values (tenant_id, update_id, list_kind, seq, value) VALUES (?, ?, ?, ?, ?)'
  );
  for (const rec of upserts) {
    const u = rec.item;
    stmt.run(
      tenantId, u.id, u.externalId, u.title, u.updateType, u.vendor ?? '', u.category ?? '',
      u.bulletinId ?? '', u.severity, u.cvssScore ?? 0, u.knownExploited ? 1 : 0,
      toBoolInt(u.knownRansomwareCampaign), u.kevDueDate ?? null, u.epssScore ?? null,
      u.epssPercentile ?? null, u.threatIntelUpdatedAt ?? null, u.targetVersion ?? '',
      u.minRequiredVersion ?? null, u.releaseDate ?? '', u.downloadSizeMb ?? 0,
      u.source ?? 'Manual Import', u.supersededBy ?? null, u.rebootRequired ? 1 : 0,
      u.serviceDisruption ? 1 : 0, u.upgradePathNotes ?? '', u.downloadUrl ?? null,
      u.expectedSha256 ?? null, u.sourceUpdateId ?? null, u.revisionNumber ?? null,
      u.supportStatus ?? 'Supported', u.eolDate ?? null, Array.isArray(u.cwes) ? 1 : 0, rec.sortOrder
    );
    const writeList = (kind: string, arr: string[] | undefined) => {
      if (!Array.isArray(arr)) return;
      for (let i = 0; i < arr.length; i++) insertList.run(tenantId, u.id, kind, i, String(arr[i]));
    };
    writeList('cve', u.cves);
    writeList('cwe', u.cwes);
    writeList('product', u.affectedProducts);
    writeList('intermediate', u.intermediateReleases);
    writeList('prereq', u.prerequisites);
  }
}

// ---------- Asset Updates ----------

export function loadAssetUpdatesRelational(db: DatabaseSync, tenantId: string): AssetUpdate[] {
  const rows = db
    .prepare('SELECT * FROM asset_updates WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  return rows.map((r) => ({
    id: String(r.id),
    assetId: String(r.asset_id),
    updateId: String(r.update_id),
    status: r.status as AssetUpdate['status'],
    evidence: String(r.evidence ?? ''),
    detectedVersion: (r.detected_version as string | null) ?? null,
    targetVersion: (r.target_version as string | null) ?? null,
    assessedAt: (r.assessed_at as string | null) ?? null,
    updatedAt: String(r.updated_at ?? ''),
    verifiedAt: (r.verified_at as string | null) ?? null,
    exclusionId: (r.exclusion_id as string | null) ?? null,
  }));
}

export function upsertAssetUpdatesRelational(
  db: DatabaseSync,
  tenantId: string,
  upserts: ReadonlyArray<{ id: string; sortOrder: number; item: AssetUpdate }>
): void {
  if (upserts.length === 0) return;
  const stmt = db.prepare(
    `INSERT OR REPLACE INTO asset_updates (
       tenant_id, id, asset_id, update_id, status, evidence, detected_version, target_version,
       assessed_at, updated_at, verified_at, exclusion_id, sort_order
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  for (const rec of upserts) {
    const au = rec.item;
    stmt.run(
      tenantId, au.id, au.assetId, au.updateId, au.status, au.evidence ?? '',
      au.detectedVersion ?? null, au.targetVersion ?? null, au.assessedAt ?? null,
      au.updatedAt ?? '', au.verifiedAt ?? null, au.exclusionId ?? null, rec.sortOrder
    );
  }
}

// ---------- Audit Log ----------

export function loadAuditLogRelational(db: DatabaseSync, tenantId: string): AuditEvent[] {
  const rows = db
    .prepare('SELECT * FROM audit_log WHERE tenant_id = ? ORDER BY sort_order ASC')
    .all(tenantId) as Array<Record<string, string | number | null>>;
  return rows.map((r) => ({
    id: String(r.id),
    timestamp: String(r.timestamp),
    actorUserId: String(r.actor_user_id),
    actorName: String(r.actor_name ?? ''),
    actorRole: r.actor_role as AuditEvent['actorRole'],
    action: String(r.action),
    targetType: String(r.target_type),
    targetId: String(r.target_id),
    targetLabel: String(r.target_label ?? ''),
    previousValue: String(r.previous_value ?? ''),
    newValue: String(r.new_value ?? ''),
    reason: String(r.reason ?? ''),
    correlationId: String(r.correlation_id ?? ''),
  }));
}

export function upsertAuditLogRelational(
  db: DatabaseSync,
  tenantId: string,
  upserts: ReadonlyArray<{ id: string; sortOrder: number; item: AuditEvent }>
): void {
  if (upserts.length === 0) return;
  const stmt = db.prepare(
    `INSERT OR REPLACE INTO audit_log (
       tenant_id, id, timestamp, actor_user_id, actor_name, actor_role, action, target_type,
       target_id, target_label, previous_value, new_value, reason, correlation_id, sort_order
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  for (const rec of upserts) {
    const ev = rec.item;
    stmt.run(
      tenantId, ev.id, ev.timestamp, ev.actorUserId ?? '', ev.actorName ?? '',
      ev.actorRole ?? 'Administrator', ev.action ?? '', ev.targetType ?? '',
      ev.targetId ?? '', ev.targetLabel ?? '', ev.previousValue ?? '',
      ev.newValue ?? '', ev.reason ?? '', ev.correlationId ?? '', rec.sortOrder
    );
  }
}
