import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { hasVaultEntriesInSqlite } from '../storage/sqlite/db.ts';

export const DATA_DIR = path.resolve(process.cwd(), process.env.PATCHPULSE_DATA_DIR?.trim() || 'data');
export const KEYS_FILE = process.env.PATCHPULSE_KEYS_FILE?.trim()
  ? path.resolve(process.cwd(), process.env.PATCHPULSE_KEYS_FILE.trim())
  : path.join(DATA_DIR, '.patchpulse-keys.json');
export const VAULT_FILE = path.join(DATA_DIR, 'vault-store.json');
export const MIN_SECRET_LENGTH = 32;

export interface PersistedKeyBundle {
  sessionSecret: string;
  connectorSecret: string;
  vaultKey: string;
  createdAt: string;
  rotatedAt?: string;
}

export interface MasterKeyBundle {
  sessionSecret: string;
  connectorSecret: string;
  vaultKey: string;
  createdAt: string;
}

export interface ResolvedKeyState {
  sessionSecret: string;
  connectorSecret: string;
  vaultKey: string;
  persistentKeysActive: boolean;
}

export function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  }
}

export function backupCorruptFile(filePath: string): string | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const backupPath = `${filePath}.corrupt.${stamp}.bak`;
    fs.copyFileSync(filePath, backupPath);
    try {
      fs.chmodSync(backupPath, 0o600);
    } catch {
      // Windows filesystems ignore POSIX chmod
    }
    return backupPath;
  } catch {
    return null;
  }
}

export function hasNonEmptyVaultFile(): boolean {
  try {
    if (!fs.existsSync(VAULT_FILE)) return false;
    return fs.statSync(VAULT_FILE).size > 2;
  } catch {
    return false;
  }
}

export function hasExistingEncryptedVault(): boolean {
  try {
    if (hasVaultEntriesInSqlite(DATA_DIR)) return true;
  } catch {
    // If SQLite cannot be read right now, fall back to checking legacy file safely
  }
  return hasNonEmptyVaultFile();
}

export function atomicWriteJsonRestricted(filePath: string, payload: unknown): void {
  ensureDataDir();
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const tmpFile = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  const serialized = JSON.stringify(payload);
  try {
    const fd = fs.openSync(tmpFile, 'w', 0o600);
    try {
      fs.writeFileSync(fd, serialized, 'utf8');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    try {
      fs.renameSync(tmpFile, filePath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === 'EEXIST' || code === 'EPERM' || code === 'EBUSY') {
        if (fs.existsSync(filePath)) fs.rmSync(filePath, { force: true });
        fs.renameSync(tmpFile, filePath);
      } else {
        throw err;
      }
    }
    try {
      fs.chmodSync(filePath, 0o600);
    } catch {
      // Windows filesystems ignore POSIX chmod
    }
    try {
      const dirFd = fs.openSync(dir, 'r');
      try {
        fs.fsyncSync(dirFd);
      } finally {
        fs.closeSync(dirFd);
      }
    } catch {
      // Best-effort directory fsync (unsupported on Windows/some virtual filesystems)
    }
  } finally {
    try {
      if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
    } catch {
      // Ignore already moved temp file
    }
  }
}

export function loadOrCreatePersistedKeys(): ResolvedKeyState & { keyLoadError: string | null } {
  let persisted: Partial<PersistedKeyBundle> = {};
  let keysCorrupt = false;
  let keyLoadError: string | null = null;
  if (fs.existsSync(KEYS_FILE)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(KEYS_FILE, 'utf8')) as Partial<PersistedKeyBundle>;
      if (parsed && typeof parsed === 'object') {
        persisted = parsed;
      } else {
        keysCorrupt = true;
      }
    } catch (err) {
      keysCorrupt = true;
      const backupPath = backupCorruptFile(KEYS_FILE);
      keyLoadError = backupPath
        ? 'Persisted key file was unreadable and was backed up before recovery.'
        : 'Persisted key file was unreadable.';
      console.error('[vault] Corrupt persisted key bundle:', err instanceof Error ? err.message : err);
      persisted = {};
    }
  }

  const envSession = process.env.PATCHPULSE_SESSION_SECRET?.trim();
  const envConnector = process.env.PATCHPULSE_CONNECTOR_SECRET?.trim();
  const envVault = process.env.PATCHPULSE_VAULT_KEY?.trim();

  if (envSession && envSession.length < MIN_SECRET_LENGTH) {
    throw new Error(`PATCHPULSE_SESSION_SECRET must be at least ${MIN_SECRET_LENGTH} characters long.`);
  }
  if (envConnector && envConnector.length < MIN_SECRET_LENGTH) {
    throw new Error(`PATCHPULSE_CONNECTOR_SECRET must be at least ${MIN_SECRET_LENGTH} characters long.`);
  }
  if (envVault && envVault.length < MIN_SECRET_LENGTH) {
    throw new Error(`PATCHPULSE_VAULT_KEY must be at least ${MIN_SECRET_LENGTH} characters long.`);
  }

  const sessionFromEnv = Boolean(envSession && envSession.length >= MIN_SECRET_LENGTH);
  const connectorFromEnv = Boolean(envConnector && envConnector.length >= MIN_SECRET_LENGTH);
  const vaultFromEnv = Boolean(envVault && envVault.length >= MIN_SECRET_LENGTH);

  if (
    process.env.NODE_ENV === 'production' &&
    process.env.PATCHPULSE_ALLOW_DISK_KEYS !== 'true' &&
    (!sessionFromEnv || !connectorFromEnv || !vaultFromEnv)
  ) {
    const missing: string[] = [];
    if (!sessionFromEnv) missing.push('PATCHPULSE_SESSION_SECRET');
    if (!connectorFromEnv) missing.push('PATCHPULSE_CONNECTOR_SECRET');
    if (!vaultFromEnv) missing.push('PATCHPULSE_VAULT_KEY');
    throw new Error(
      `Production startup requires env secrets (${missing.join(', ')}, each >= ${MIN_SECRET_LENGTH} chars). Set PATCHPULSE_ALLOW_DISK_KEYS=true only for single-node appliances.`
    );
  }

  if (fs.existsSync(KEYS_FILE)) {
    try {
      const mode = fs.statSync(KEYS_FILE).mode & 0o777;
      if ((mode & 0o077) !== 0) {
        fs.chmodSync(KEYS_FILE, 0o600);
      }
    } catch {
      // Windows filesystems ignore POSIX chmod
    }
  }

  let changed = false;
  const sessionSecret =
    sessionFromEnv && envSession
      ? envSession
      : persisted.sessionSecret && persisted.sessionSecret.length >= MIN_SECRET_LENGTH
        ? persisted.sessionSecret
        : (() => {
            changed = true;
            return crypto.randomBytes(32).toString('hex');
          })();

  const connectorSecret =
    connectorFromEnv && envConnector
      ? envConnector
      : persisted.connectorSecret && persisted.connectorSecret.length >= MIN_SECRET_LENGTH
        ? persisted.connectorSecret
        : (() => {
            changed = true;
            return crypto.randomBytes(32).toString('hex');
          })();

  const vaultKey =
    vaultFromEnv && envVault
      ? envVault
      : persisted.vaultKey && persisted.vaultKey.length >= MIN_SECRET_LENGTH
        ? persisted.vaultKey
        : (() => {
            changed = true;
            return crypto.randomBytes(32).toString('hex');
          })();

  // Refuse to silently overwrite a corrupt key file when an existing vault store depends on it.
  const refuseOverwriteForExistingVault = keysCorrupt && !vaultFromEnv && hasExistingEncryptedVault();
  let persistentKeysActive = !refuseOverwriteForExistingVault;
  if (refuseOverwriteForExistingVault) {
    keyLoadError =
      'Persisted key file was unreadable while an existing encrypted vault is present. Restore the key file backup instead of rotating keys.';
    console.error('[vault] Refusing to overwrite corrupt key file because encrypted vault data exists.');
  } else if (changed && (!sessionFromEnv || !connectorFromEnv || !vaultFromEnv)) {
    try {
      atomicWriteJsonRestricted(KEYS_FILE, {
        sessionSecret: sessionFromEnv ? persisted.sessionSecret || '' : sessionSecret,
        connectorSecret: connectorFromEnv ? persisted.connectorSecret || '' : connectorSecret,
        vaultKey: vaultFromEnv ? persisted.vaultKey || '' : vaultKey,
        createdAt: persisted.createdAt || new Date().toISOString(),
      });
    } catch (err) {
      persistentKeysActive = false;
      console.error('[vault] Failed to persist server key bundle:', err);
    }
  }

  return { sessionSecret, connectorSecret, vaultKey, persistentKeysActive, keyLoadError };
}

export function readKeysCreatedAt(fallbackIso: string): string {
  try {
    if (fs.existsSync(KEYS_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(KEYS_FILE, 'utf8')) as Partial<PersistedKeyBundle>;
      if (typeof parsed.createdAt === 'string' && parsed.createdAt) {
        return parsed.createdAt;
      }
    }
  } catch {
    // Fall back to caller-supplied timestamp
  }
  return fallbackIso;
}

export function snapshotKeysFile(label: 'pre-restore' | 'pre-rotate', timestampIso?: string): string | null {
  if (!fs.existsSync(KEYS_FILE)) return null;
  try {
    const stamp = (timestampIso || new Date().toISOString()).replace(/[:.]/g, '-');
    const backupPath = `${KEYS_FILE}.${label}.${stamp}.bak`;
    fs.copyFileSync(KEYS_FILE, backupPath);
    try {
      fs.chmodSync(backupPath, 0o600);
    } catch {
      // Windows filesystems ignore POSIX chmod
    }
    return backupPath;
  } catch {
    return null;
  }
}

export function restoreKeysBackupFile(backupPath: string | null): void {
  if (!backupPath || !fs.existsSync(backupPath)) return;
  fs.copyFileSync(backupPath, KEYS_FILE);
  try {
    fs.chmodSync(KEYS_FILE, 0o600);
  } catch {
    // Windows filesystems ignore POSIX chmod
  }
}

export function archiveMigratedLegacyVaultFile(): void {
  try {
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const migratedPath = `${VAULT_FILE}.migrated.${stamp}.bak`;
    try {
      fs.renameSync(VAULT_FILE, migratedPath);
    } catch {
      fs.copyFileSync(VAULT_FILE, migratedPath);
      fs.rmSync(VAULT_FILE, { force: true });
    }
    try {
      fs.chmodSync(migratedPath, 0o600);
    } catch {
      // Windows filesystems ignore POSIX chmod
    }
  } catch (err) {
    console.error(
      '[vault] Migrated legacy vault-store.json into SQLite, but could not archive old file:',
      err instanceof Error ? err.message : err
    );
  }
}

export function isKeyFilePermissionsRestricted(): boolean {
  if (!fs.existsSync(KEYS_FILE)) return true;
  try {
    return (fs.statSync(KEYS_FILE).mode & 0o077) === 0;
  } catch {
    return true;
  }
}

export function getEnvSecretsConfigured() {
  return {
    sessionSecret: Boolean(
      process.env.PATCHPULSE_SESSION_SECRET &&
        process.env.PATCHPULSE_SESSION_SECRET.trim().length >= MIN_SECRET_LENGTH
    ),
    connectorSecret: Boolean(
      process.env.PATCHPULSE_CONNECTOR_SECRET &&
        process.env.PATCHPULSE_CONNECTOR_SECRET.trim().length >= MIN_SECRET_LENGTH
    ),
    vaultKey: Boolean(
      process.env.PATCHPULSE_VAULT_KEY &&
        process.env.PATCHPULSE_VAULT_KEY.trim().length >= MIN_SECRET_LENGTH
    ),
    adminPasscode: Boolean(
      process.env.PATCHPULSE_ADMIN_PASSCODE && process.env.PATCHPULSE_ADMIN_PASSCODE.trim().length > 0
    ),
  };
}
