import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { getSqliteDatabasePath, openSqliteDatabase } from './connection.ts';
import { tableExists } from './schema.ts';

export function verifySqliteIntegrity(dataDir: string): { ok: boolean; details: string[] } {
  try {
    const db = openSqliteDatabase(dataDir);
    const rows = db.prepare('PRAGMA quick_check').all() as Array<{ quick_check: string }>;
    const details = rows.map((r) => String(r.quick_check));
    const ok = details.length === 1 && details[0].toLowerCase() === 'ok';
    return { ok, details };
  } catch (err) {
    return {
      ok: false,
      details: [err instanceof Error ? err.message : 'Integrity check failed'],
    };
  }
}

export function getSqliteFileSizeBytes(dataDir: string): number {
  try {
    const dbPath = getSqliteDatabasePath(dataDir);
    let total = 0;
    for (const candidate of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) {
      if (fs.existsSync(candidate)) total += fs.statSync(candidate).size;
    }
    return total;
  } catch {
    return 0;
  }
}

export function checkpointSqlite(dataDir: string): void {
  try {
    const db = openSqliteDatabase(dataDir);
    db.exec('PRAGMA optimize');
    db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
  } catch {
    // Best-effort checkpoint; WAL remains intact on failure
  }
}

export function createSqliteSnapshotFile(dataDir: string, destinationPath: string): void {
  if (!destinationPath || destinationPath.includes('\0')) {
    throw new Error('Invalid SQLite snapshot destination path.');
  }
  const db = openSqliteDatabase(dataDir);
  const resolvedDest = path.resolve(destinationPath);
  const destDir = path.dirname(resolvedDest);
  if (!fs.existsSync(destDir)) {
    fs.mkdirSync(destDir, { recursive: true, mode: 0o700 });
  }
  try {
    const existingStat = fs.lstatSync(resolvedDest);
    if (existingStat.isSymbolicLink() || existingStat.isDirectory()) {
      throw new Error('Refusing to overwrite symlink or directory snapshot destination.');
    }
    fs.rmSync(resolvedDest, { force: true });
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
      throw err;
    }
  }
  const escapedPath = resolvedDest.replace(/'/g, "''");
  db.exec(`VACUUM INTO '${escapedPath}'`);
  try {
    fs.chmodSync(resolvedDest, 0o600);
  } catch {
    // Windows filesystems ignore POSIX chmod
  }
}

export function createSqliteBackupFile(dataDir: string): {
  filename: string;
  sizeBytes: number;
  createdAt: string;
} {
  const now = new Date();
  const stamp = now.toISOString().replace(/[:.]/g, '-');
  const filename = `patchpulse-backup-${stamp}.sqlite`;
  const destPath = path.resolve(dataDir, 'backups', filename);
  createSqliteSnapshotFile(dataDir, destPath);
  const stat = fs.statSync(destPath);
  return {
    filename,
    sizeBytes: stat.size,
    createdAt: now.toISOString(),
  };
}

const AUTO_SNAPSHOT_FILE_RE = /^patchpulse-auto-.*\.sqlite$/;
const lastAutoSnapshotAtMs = new Map<string, number>();

export function createAutoSqliteSnapshot(
  dataDir: string,
  options?: {
    reason?: string;
    maxSnapshots?: number;
    minIntervalMs?: number;
  }
): { created: boolean; filename?: string; path?: string; skippedReason?: string } {
  const resolvedDir = path.resolve(dataDir);
  const minIntervalMs = options?.minIntervalMs ?? 5 * 60_000;
  const maxSnapshots = Math.max(1, Math.min(20, options?.maxSnapshots ?? 5));
  const nowMs = Date.now();
  const prevMs = lastAutoSnapshotAtMs.get(resolvedDir) ?? 0;
  if (minIntervalMs > 0 && nowMs - prevMs < minIntervalMs) {
    return { created: false, skippedReason: 'cooldown' };
  }

  const autoDir = path.resolve(resolvedDir, 'backups', 'auto');
  const now = new Date(nowMs);
  const stamp = now.toISOString().replace(/[:.]/g, '-');
  const reasonSlug =
    (options?.reason || 'pre-change')
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 32) || 'pre-change';
  const filename = `patchpulse-auto-${stamp}-${reasonSlug}.sqlite`;
  const destPath = path.resolve(autoDir, filename);
  createSqliteSnapshotFile(resolvedDir, destPath);
  lastAutoSnapshotAtMs.set(resolvedDir, nowMs);

  try {
    const entries = fs
      .readdirSync(autoDir)
      .filter((name) => AUTO_SNAPSHOT_FILE_RE.test(name))
      .sort()
      .reverse();
    for (let i = maxSnapshots; i < entries.length; i++) {
      const candidate = path.resolve(autoDir, entries[i]);
      try {
        const stat = fs.lstatSync(candidate);
        if (!stat.isSymbolicLink() && stat.isFile()) {
          fs.unlinkSync(candidate);
        }
      } catch {
        /* ignore rotation unlink failure */
      }
    }
  } catch {
    /* ignore auto snapshot rotation error */
  }

  return { created: true, filename, path: destPath };
}

export function inspectSqliteBackupFile(sqliteFilePath: string): {
  integrityOk: boolean;
  integrityDetails: string[];
  counts: {
    tenants: number;
    assets: number;
    software: number;
    updates: number;
    deployments: number;
    credentials: number;
    users: number;
    auditEvents: number;
    vaultEntries: number;
  };
} {
  const resolved = path.resolve(sqliteFilePath);
  const probe = new DatabaseSync(resolved, { readOnly: true });
  try {
    const checkRows = probe.prepare('PRAGMA quick_check').all() as Array<{ quick_check: string }>;
    const integrityDetails = checkRows.map((r) => String(r.quick_check));
    const integrityOk =
      integrityDetails.length === 1 && integrityDetails[0].toLowerCase() === 'ok';

    const countTable = (table: string): number => {
      try {
        if (!tableExists(probe, table)) return 0;
        const row = probe.prepare(`SELECT COUNT(*) AS cnt FROM ${table}`).get() as
          | { cnt: number }
          | undefined;
        return Number(row?.cnt || 0);
      } catch {
        return 0;
      }
    };

    const countNormalizedOrLegacy = (table: string, legacyDocType: string): number => {
      if (tableExists(probe, table)) return countTable(table);
      try {
        if (!tableExists(probe, 'tenant_documents')) return 0;
        const row = probe
          .prepare('SELECT COUNT(*) AS cnt FROM tenant_documents WHERE doc_type = ?')
          .get(legacyDocType) as { cnt: number } | undefined;
        return Number(row?.cnt || 0);
      } catch {
        return 0;
      }
    };

    return {
      integrityOk,
      integrityDetails,
      counts: {
        tenants: countTable('tenants'),
        assets: countTable('assets'),
        software: countTable('installed_software'),
        updates: countTable('updates'),
        deployments: countNormalizedOrLegacy('deployments', 'deployments'),
        credentials: countNormalizedOrLegacy('credential_refs', 'credentialRefs'),
        users: countTable('users'),
        auditEvents: countTable('audit_log'),
        vaultEntries: countTable('vault_entries'),
      },
    };
  } finally {
    probe.close();
  }
}
