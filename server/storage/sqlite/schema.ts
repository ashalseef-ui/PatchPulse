import type { DatabaseSync } from 'node:sqlite';
import type { PatchPulseDatabase } from '../../../shared/types/index.ts';
import { CATALOG_SCHEMA_SQL } from './schema/catalogSchema.ts';
import { CORE_SCHEMA_SQL } from './schema/coreSchema.ts';
import { OPERATIONS_SCHEMA_SQL } from './schema/operationsSchema.ts';

export const SQLITE_NORMALIZED_SCHEMA_VERSION = '2';

export type TenantCollectionKey = Exclude<
  keyof PatchPulseDatabase,
  | 'users'
  | 'assets'
  | 'installedSoftware'
  | 'updates'
  | 'assetUpdates'
  | 'auditLog'
  | 'settings'
  | 'acknowledgedAlerts'
  | 'lastAutoGroupUndo'
  | 'wizardProgress'
>;

const TENANT_COLLECTION_KEY_MAP: Record<TenantCollectionKey, true> = {
  stagedPatches: true,
  customUpdateSources: true,
  maintenanceWindows: true,
  deployments: true,
  deploymentTargets: true,
  approvals: true,
  exclusions: true,
  connectors: true,
  jobs: true,
  jobEvents: true,
  configurationBackups: true,
  credentialRefs: true,
  savedFilters: true,
  trendHistory: true,
  autoGroupRules: true,
  discoveryProfiles: true,
  domainScanJobs: true,
  uninstallJobs: true,
  quarantinedPatches: true,
};

export const TENANT_COLLECTION_KEYS: ReadonlyArray<TenantCollectionKey> = Object.keys(
  TENANT_COLLECTION_KEY_MAP
) as TenantCollectionKey[];

export function tableExists(db: DatabaseSync, tableName: string): boolean {
  const row = db
    .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?")
    .get(tableName) as { name: string } | undefined;
  return Boolean(row?.name);
}

export function tableHasColumn(db: DatabaseSync, tableName: string, columnName: string): boolean {
  if (!tableExists(db, tableName)) return false;
  const cols = db.prepare(`PRAGMA table_info("${tableName.replace(/"/g, '""')}")`).all() as Array<{
    name: string;
  }>;
  return cols.some((c) => c.name === columnName);
}

export function applySqlitePragmas(db: DatabaseSync): void {
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA busy_timeout = 5000;
    PRAGMA foreign_keys = ON;
    PRAGMA wal_autocheckpoint = 1000;
    PRAGMA temp_store = MEMORY;
    PRAGMA cache_size = -32000;
    PRAGMA mmap_size = 134217728;
  `);
}

export const NORMALIZED_SCHEMA_SQL = `${CORE_SCHEMA_SQL}\n${CATALOG_SCHEMA_SQL}\n${OPERATIONS_SCHEMA_SQL}`;

export function withSqliteTransaction<T>(db: DatabaseSync, fn: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    try {
      db.exec('ROLLBACK');
    } catch {
      // Ignore rollback failure when connection already closed/rolled back
    }
    throw err;
  }
}
