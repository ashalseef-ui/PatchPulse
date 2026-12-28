import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { ensureNormalizedSqliteSchema } from './legacyMigrate.ts';
import { applySqlitePragmas } from './schema.ts';

let sqliteInstance: DatabaseSync | null = null;
let activeSqlitePath: string | null = null;
let exitHookRegistered = false;
const resetListeners: Array<() => void> = [];

export function onSqliteReset(listener: () => void): void {
  resetListeners.push(listener);
}

function notifyResetListeners(): void {
  for (const listener of resetListeners) listener();
}

export function getActiveSqlitePath(): string | null {
  return activeSqlitePath;
}

export function getSqliteDatabasePath(dataDir: string): string {
  const configured = process.env.PATCHPULSE_SQLITE_FILE?.trim();
  if (configured) {
    return path.isAbsolute(configured) ? configured : path.resolve(process.cwd(), configured);
  }
  return path.join(dataDir, 'patchpulse.sqlite');
}

export function closeSqlite(): void {
  const instance = sqliteInstance;
  sqliteInstance = null;
  activeSqlitePath = null;
  notifyResetListeners();
  if (!instance) return;
  try {
    instance.exec('PRAGMA optimize');
  } catch {
    // Best-effort query planner maintenance
  }
  try {
    instance.exec('PRAGMA wal_checkpoint(TRUNCATE)');
  } catch {
    // Best-effort checkpoint before closing handle
  }
  try {
    instance.close();
  } catch {
    // Safe best-effort close
  }
}

function registerExitCheckpoint(): void {
  if (exitHookRegistered) return;
  exitHookRegistered = true;
  process.once('exit', () => {
    closeSqlite();
  });
}

export function openSqliteDatabase(dataDir: string): DatabaseSync {
  const targetPath = getSqliteDatabasePath(dataDir);
  if (sqliteInstance && activeSqlitePath === targetPath) {
    return sqliteInstance;
  }
  if (sqliteInstance) closeSqlite();
  notifyResetListeners();
  const dir = path.dirname(targetPath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const db = new DatabaseSync(targetPath);
  applySqlitePragmas(db);
  ensureNormalizedSqliteSchema(db);
  try {
    fs.chmodSync(targetPath, 0o600);
  } catch {
    // Windows filesystems ignore POSIX chmod
  }
  sqliteInstance = db;
  activeSqlitePath = targetPath;
  registerExitCheckpoint();
  return db;
}

export function getSqliteDatabase(dataDir: string): DatabaseSync {
  return openSqliteDatabase(dataDir);
}
