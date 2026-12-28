import fs from 'node:fs';
import { getSqliteDatabasePath, openSqliteDatabase } from './connection.ts';
import { withSqliteTransaction } from './schema.ts';

export interface VaultEntryRecord {
  vaultKeyId: string;
  tenantId: string;
  encryptedPayload: string;
  iv: string;
  tag: string;
  keyVersion: number;
  updatedAt: string;
}

export function loadVaultEntriesFromSqlite(dataDir: string): VaultEntryRecord[] {
  const dbPath = getSqliteDatabasePath(dataDir);
  if (!fs.existsSync(dbPath)) return [];
  const db = openSqliteDatabase(dataDir);
  const rows = db
    .prepare(
      'SELECT vault_key_id, tenant_id, encrypted_payload, iv, tag, key_version, updated_at FROM vault_entries'
    )
    .all() as Array<{
    vault_key_id: string;
    tenant_id: string;
    encrypted_payload: string;
    iv: string;
    tag: string;
    key_version: number;
    updated_at: string;
  }>;
  return rows.map((r) => ({
    vaultKeyId: r.vault_key_id,
    tenantId: r.tenant_id,
    encryptedPayload: r.encrypted_payload,
    iv: r.iv,
    tag: r.tag,
    keyVersion: Number(r.key_version) || 1,
    updatedAt: r.updated_at,
  }));
}

export function hasVaultEntriesInSqlite(dataDir: string): boolean {
  const dbPath = getSqliteDatabasePath(dataDir);
  if (!fs.existsSync(dbPath)) return false;
  const db = openSqliteDatabase(dataDir);
  const row = db.prepare('SELECT 1 AS present FROM vault_entries LIMIT 1').get() as
    | { present: number }
    | undefined;
  return Boolean(row?.present);
}

export function upsertVaultEntryInSqlite(dataDir: string, entry: VaultEntryRecord): void {
  const db = openSqliteDatabase(dataDir);
  db.prepare(
    `INSERT OR REPLACE INTO vault_entries (
      vault_key_id, tenant_id, encrypted_payload, iv, tag, key_version, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(
    entry.vaultKeyId,
    entry.tenantId,
    entry.encryptedPayload,
    entry.iv,
    entry.tag,
    entry.keyVersion,
    entry.updatedAt
  );
}

export function upsertVaultEntriesBatchInSqlite(
  dataDir: string,
  entries: ReadonlyArray<VaultEntryRecord>
): void {
  if (entries.length === 0) return;
  const db = openSqliteDatabase(dataDir);
  withSqliteTransaction(db, () => {
    const stmt = db.prepare(
      `INSERT OR IGNORE INTO vault_entries (
        vault_key_id, tenant_id, encrypted_payload, iv, tag, key_version, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?)`
    );
    for (const entry of entries) {
      stmt.run(
        entry.vaultKeyId,
        entry.tenantId,
        entry.encryptedPayload,
        entry.iv,
        entry.tag,
        entry.keyVersion,
        entry.updatedAt
      );
    }
  });
}

export function deleteVaultEntryInSqlite(
  dataDir: string,
  vaultKeyId: string,
  tenantId: string
): boolean {
  const dbPath = getSqliteDatabasePath(dataDir);
  if (!fs.existsSync(dbPath)) return false;
  const db = openSqliteDatabase(dataDir);
  const result = db
    .prepare('DELETE FROM vault_entries WHERE vault_key_id = ? AND tenant_id = ?')
    .run(vaultKeyId, tenantId);
  return Number(result.changes) > 0;
}
