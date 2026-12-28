import crypto from 'node:crypto';
import fs from 'node:fs';
import {
  deleteVaultEntryInSqlite,
  loadVaultEntriesFromSqlite,
  upsertVaultEntriesBatchInSqlite,
  upsertVaultEntryInSqlite,
  type VaultEntryRecord,
} from '../storage/sqlite/db.ts';
import {
  DATA_DIR,
  KEYS_FILE,
  MIN_SECRET_LENGTH,
  VAULT_FILE,
  archiveMigratedLegacyVaultFile,
  atomicWriteJsonRestricted,
  backupCorruptFile,
  getEnvSecretsConfigured,
  isKeyFilePermissionsRestricted,
  loadOrCreatePersistedKeys,
  readKeysCreatedAt,
  restoreKeysBackupFile,
  snapshotKeysFile,
  type MasterKeyBundle,
  type ResolvedKeyState,
} from './keyStore.ts';
import {
  decryptAesGcmWithAad,
  deriveConnectorHmacKeyWithSecret,
  encryptAesGcmWithAad,
  hashOpaqueToken,
  hashPassword,
  issueConnectorTokenWithSecret,
  signSessionTokenWithSecret,
  verifyConnectorTokenWithSecret,
  verifyPassword,
  verifySessionTokenWithSecret,
  type ConnectorTokenClaims,
  type SessionClaims,
} from './tokensAndCrypto.ts';

export { hashOpaqueToken, hashPassword, verifyPassword };
export type { MasterKeyBundle };

interface VaultEntry {
  encryptedPayload: string;
  iv: string;
  tag: string;
  tenantId: string;
  keyVersion: number;
  updatedAt: string;
}

const initialKeys = loadOrCreatePersistedKeys();
let keyLoadError: string | null = initialKeys.keyLoadError;
let vaultLoadError: string | null = null;
let resolvedKeys: ResolvedKeyState = {
  sessionSecret: initialKeys.sessionSecret,
  connectorSecret: initialKeys.connectorSecret,
  vaultKey: initialKeys.vaultKey,
  persistentKeysActive: initialKeys.persistentKeysActive,
};
let SESSION_SECRET = resolvedKeys.sessionSecret;
let CONNECTOR_SIGNING_SECRET = resolvedKeys.connectorSecret;
let vaultMasterKey = crypto.createHash('sha256').update(resolvedKeys.vaultKey).digest();

// Persistent encrypted secret vault map (never serialized to client responses).
const serverVault = new Map<string, VaultEntry>();

export function getMasterKeyBundle(): MasterKeyBundle {
  return {
    sessionSecret: SESSION_SECRET,
    connectorSecret: CONNECTOR_SIGNING_SECRET,
    vaultKey: resolvedKeys.vaultKey,
    createdAt: readKeysCreatedAt(new Date().toISOString()),
  };
}

export function restoreMasterKeyBundle(bundle: MasterKeyBundle): {
  sessionSecretChanged: boolean;
  keysBackupPath: string | null;
} {
  if (
    !bundle ||
    typeof bundle.sessionSecret !== 'string' ||
    bundle.sessionSecret.length < MIN_SECRET_LENGTH ||
    typeof bundle.connectorSecret !== 'string' ||
    bundle.connectorSecret.length < MIN_SECRET_LENGTH ||
    typeof bundle.vaultKey !== 'string' ||
    bundle.vaultKey.length < MIN_SECRET_LENGTH
  ) {
    throw new Error(
      `Backup key bundle is missing valid master key material (minimum ${MIN_SECRET_LENGTH} characters each).`
    );
  }
  const envConflicts: string[] = [];
  const envSession = process.env.PATCHPULSE_SESSION_SECRET?.trim();
  const envConnector = process.env.PATCHPULSE_CONNECTOR_SECRET?.trim();
  const envVault = process.env.PATCHPULSE_VAULT_KEY?.trim();
  if (envSession && envSession !== bundle.sessionSecret) envConflicts.push('PATCHPULSE_SESSION_SECRET');
  if (envConnector && envConnector !== bundle.connectorSecret) envConflicts.push('PATCHPULSE_CONNECTOR_SECRET');
  if (envVault && envVault !== bundle.vaultKey) envConflicts.push('PATCHPULSE_VAULT_KEY');
  if (envConflicts.length > 0) {
    throw new Error(
      `Cannot restore backup master keys while differing environment variable(s) are set (${envConflicts.join(', ')}). Update or unset them first so the next restart stays aligned with the restored vault.`
    );
  }
  const sessionSecretChanged = bundle.sessionSecret !== SESSION_SECRET;
  const keysBackupPath = snapshotKeysFile('pre-restore');

  atomicWriteJsonRestricted(KEYS_FILE, {
    sessionSecret: bundle.sessionSecret,
    connectorSecret: bundle.connectorSecret,
    vaultKey: bundle.vaultKey,
    createdAt:
      typeof bundle.createdAt === 'string' && bundle.createdAt
        ? bundle.createdAt
        : new Date().toISOString(),
  });

  resolvedKeys = {
    sessionSecret: bundle.sessionSecret,
    connectorSecret: bundle.connectorSecret,
    vaultKey: bundle.vaultKey,
    persistentKeysActive: true,
  };
  SESSION_SECRET = bundle.sessionSecret;
  CONNECTOR_SIGNING_SECRET = bundle.connectorSecret;
  vaultMasterKey = crypto.createHash('sha256').update(bundle.vaultKey).digest();
  keyLoadError = null;
  return { sessionSecretChanged, keysBackupPath };
}

export function rotateVaultMasterKey(options?: {
  newVaultKey?: string;
  rotateSessionSecret?: boolean;
  rotateConnectorSecret?: boolean;
}): {
  rotatedCount: number;
  rotatedAt: string;
  keysBackupPath: string | null;
  sessionSecretRotated: boolean;
  connectorSecretRotated: boolean;
} {
  const envSession = process.env.PATCHPULSE_SESSION_SECRET?.trim();
  const envConnector = process.env.PATCHPULSE_CONNECTOR_SECRET?.trim();
  const envVault = process.env.PATCHPULSE_VAULT_KEY?.trim();
  if (envVault) {
    throw new Error(
      'Cannot rotate vault master key while PATCHPULSE_VAULT_KEY is pinned by environment variable.'
    );
  }
  const rotateSessionSecret = Boolean(options?.rotateSessionSecret);
  const rotateConnectorSecret = Boolean(options?.rotateConnectorSecret);
  if (rotateSessionSecret && envSession) {
    throw new Error(
      'Cannot rotate session secret while PATCHPULSE_SESSION_SECRET is pinned by environment variable.'
    );
  }
  if (rotateConnectorSecret && envConnector) {
    throw new Error(
      'Cannot rotate connector secret while PATCHPULSE_CONNECTOR_SECRET is pinned by environment variable.'
    );
  }

  const nextVaultKey = options?.newVaultKey?.trim() || crypto.randomBytes(32).toString('hex');
  if (nextVaultKey.length < MIN_SECRET_LENGTH) {
    throw new Error(`New vault master key must be at least ${MIN_SECRET_LENGTH} characters long.`);
  }
  const nextSessionSecret = rotateSessionSecret
    ? crypto.randomBytes(32).toString('hex')
    : SESSION_SECRET;
  const nextConnectorSecret = rotateConnectorSecret
    ? crypto.randomBytes(32).toString('hex')
    : CONNECTOR_SIGNING_SECRET;
  const nextMasterKeyBuf = crypto.createHash('sha256').update(nextVaultKey).digest();
  const rotatedAt = new Date().toISOString();

  // Phase 1: decrypt every entry under the current key before mutating storage or keys
  const previousRecords: VaultEntryRecord[] = [];
  const reEncryptedRecords: VaultEntryRecord[] = [];
  for (const [vaultKeyId, entry] of serverVault.entries()) {
    const aad = `${entry.tenantId}:${vaultKeyId}`;
    const plaintext = decryptAesGcmWithAad(vaultMasterKey, entry, aad);
    previousRecords.push({
      vaultKeyId,
      tenantId: entry.tenantId,
      encryptedPayload: entry.encryptedPayload,
      iv: entry.iv,
      tag: entry.tag,
      keyVersion: entry.keyVersion,
      updatedAt: entry.updatedAt,
    });
    const encrypted = encryptAesGcmWithAad(nextMasterKeyBuf, plaintext, aad);
    reEncryptedRecords.push({
      vaultKeyId,
      tenantId: entry.tenantId,
      ...encrypted,
      keyVersion: entry.keyVersion + 1,
      updatedAt: rotatedAt,
    });
  }

  // Phase 2: snapshot existing keys file with restricted mode
  const prevKeys = { ...resolvedKeys };
  const prevSession = SESSION_SECRET;
  const prevConnector = CONNECTOR_SIGNING_SECRET;
  const prevMasterKeyBuf = vaultMasterKey;
  const createdAt = readKeysCreatedAt(rotatedAt);
  const keysBackupPath = snapshotKeysFile('pre-rotate', rotatedAt);

  // Phase 3: persist re-encrypted vault entries and updated key bundle with rollback on error
  try {
    if (reEncryptedRecords.length > 0) {
      upsertVaultEntriesBatchInSqlite(DATA_DIR, reEncryptedRecords);
    }
    atomicWriteJsonRestricted(KEYS_FILE, {
      sessionSecret: envSession ? '' : nextSessionSecret,
      connectorSecret: envConnector ? '' : nextConnectorSecret,
      vaultKey: nextVaultKey,
      createdAt,
      rotatedAt,
    });
  } catch (err) {
    try {
      if (previousRecords.length > 0) {
        upsertVaultEntriesBatchInSqlite(DATA_DIR, previousRecords);
      }
      restoreKeysBackupFile(keysBackupPath);
    } catch {
      // Preserve original error
    }
    resolvedKeys = prevKeys;
    SESSION_SECRET = prevSession;
    CONNECTOR_SIGNING_SECRET = prevConnector;
    vaultMasterKey = prevMasterKeyBuf;
    throw err;
  }

  for (const rec of reEncryptedRecords) {
    serverVault.set(rec.vaultKeyId, {
      encryptedPayload: rec.encryptedPayload,
      iv: rec.iv,
      tag: rec.tag,
      tenantId: rec.tenantId,
      keyVersion: rec.keyVersion,
      updatedAt: rec.updatedAt,
    });
  }
  resolvedKeys = {
    sessionSecret: nextSessionSecret,
    connectorSecret: nextConnectorSecret,
    vaultKey: nextVaultKey,
    persistentKeysActive: true,
  };
  SESSION_SECRET = nextSessionSecret;
  CONNECTOR_SIGNING_SECRET = nextConnectorSecret;
  vaultMasterKey = nextMasterKeyBuf;
  keyLoadError = null;
  vaultLoadError = null;

  return {
    rotatedCount: reEncryptedRecords.length,
    rotatedAt,
    keysBackupPath,
    sessionSecretRotated: rotateSessionSecret,
    connectorSecretRotated: rotateConnectorSecret,
  };
}

export function encryptAutoBackupPassphrase(passphrase: string): {
  encrypted: string;
  iv: string;
  tag: string;
} {
  const key = crypto
    .createHmac('sha256', vaultMasterKey)
    .update('patchpulse-auto-backup-passphrase')
    .digest();
  const blob = encryptAesGcmWithAad(key, passphrase, 'patchpulse:backup-passphrase:v1');
  return {
    encrypted: blob.encryptedPayload,
    iv: blob.iv,
    tag: blob.tag,
  };
}

export function decryptAutoBackupPassphrase(blob: {
  encrypted: string;
  iv: string;
  tag: string;
}): string | null {
  try {
    const key = crypto
      .createHmac('sha256', vaultMasterKey)
      .update('patchpulse-auto-backup-passphrase')
      .digest();
    return decryptAesGcmWithAad(
      key,
      { encryptedPayload: blob.encrypted, iv: blob.iv, tag: blob.tag },
      'patchpulse:backup-passphrase:v1'
    );
  } catch {
    return null;
  }
}

export function reloadVaultFromStorage(): void {
  serverVault.clear();
  try {
    const rows = loadVaultEntriesFromSqlite(DATA_DIR);
    for (const row of rows) {
      serverVault.set(row.vaultKeyId, {
        encryptedPayload: row.encryptedPayload,
        iv: row.iv,
        tag: row.tag,
        tenantId: row.tenantId,
        keyVersion: row.keyVersion,
        updatedAt: row.updatedAt,
      });
    }
    vaultLoadError = null;
  } catch (err) {
    vaultLoadError = 'Encrypted vault table in SQLite could not be loaded.';
    console.error(
      '[vault] Unable to load vault entries from SQLite:',
      err instanceof Error ? err.message : err
    );
    return;
  }

  // One-time automatic migration of legacy data/vault-store.json into SQLite vault_entries
  if (!fs.existsSync(VAULT_FILE)) return;
  try {
    const raw = JSON.parse(fs.readFileSync(VAULT_FILE, 'utf8')) as Record<string, VaultEntry>;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new Error('Vault file root is not an object.');
    }
    const toMigrate: VaultEntryRecord[] = [];
    for (const [k, v] of Object.entries(raw)) {
      if (v && typeof v.encryptedPayload === 'string' && v.iv && v.tag && !serverVault.has(k)) {
        toMigrate.push({
          vaultKeyId: k,
          tenantId: typeof v.tenantId === 'string' && v.tenantId ? v.tenantId : 'tenant-default',
          encryptedPayload: v.encryptedPayload,
          iv: v.iv,
          tag: v.tag,
          keyVersion: Number(v.keyVersion) > 0 ? Math.trunc(Number(v.keyVersion)) : 1,
          updatedAt:
            typeof v.updatedAt === 'string' && v.updatedAt
              ? v.updatedAt
              : new Date().toISOString(),
        });
      }
    }
    if (toMigrate.length > 0) {
      upsertVaultEntriesBatchInSqlite(DATA_DIR, toMigrate);
      for (const rec of toMigrate) {
        serverVault.set(rec.vaultKeyId, {
          encryptedPayload: rec.encryptedPayload,
          iv: rec.iv,
          tag: rec.tag,
          tenantId: rec.tenantId,
          keyVersion: rec.keyVersion,
          updatedAt: rec.updatedAt,
        });
      }
      console.info(`[vault] Migrated ${toMigrate.length} encrypted vault secret(s) into SQLite.`);
    }
    archiveMigratedLegacyVaultFile();
    vaultLoadError = null;
  } catch (err) {
    const backupPath = backupCorruptFile(VAULT_FILE);
    vaultLoadError = backupPath
      ? 'Encrypted vault file was unreadable and was backed up before continuing.'
      : 'Encrypted vault file was unreadable.';
    console.error('[vault] Unable to load persisted vault file:', err instanceof Error ? err.message : err);
  }
}

reloadVaultFromStorage();

export function getVaultDiagnostics(): {
  vaultEntries: number;
  storageBackend: 'sqlite';
  legacyVaultFilePresent: boolean;
  persistentKeysActive: boolean;
  vaultLoadError: string | null;
  keyLoadError: string | null;
  keyRotationSupported: boolean;
  keyFilePermissionsRestricted: boolean;
  envSecretsConfigured: {
    sessionSecret: boolean;
    connectorSecret: boolean;
    vaultKey: boolean;
    adminPasscode: boolean;
  };
} {
  return {
    vaultEntries: serverVault.size,
    storageBackend: 'sqlite',
    legacyVaultFilePresent: fs.existsSync(VAULT_FILE),
    persistentKeysActive: resolvedKeys.persistentKeysActive,
    vaultLoadError,
    keyLoadError,
    keyRotationSupported: !process.env.PATCHPULSE_VAULT_KEY?.trim(),
    keyFilePermissionsRestricted: isKeyFilePermissionsRestricted(),
    envSecretsConfigured: getEnvSecretsConfigured(),
  };
}

export function storeVaultSecret(
  vaultKeyId: string,
  secretMaterial: string,
  tenantId = 'tenant-default'
): { keyVersion: number } {
  if (!vaultKeyId || typeof vaultKeyId !== 'string') {
    throw new Error('Invalid vault key identifier.');
  }
  const existing = serverVault.get(vaultKeyId);
  const keyVersion = (existing?.keyVersion || 0) + 1;
  const encrypted = encryptAesGcmWithAad(vaultMasterKey, secretMaterial, `${tenantId}:${vaultKeyId}`);

  const nextEntry: VaultEntry = {
    ...encrypted,
    tenantId,
    keyVersion,
    updatedAt: new Date().toISOString(),
  };

  serverVault.set(vaultKeyId, nextEntry);
  try {
    upsertVaultEntryInSqlite(DATA_DIR, {
      vaultKeyId,
      ...nextEntry,
    });
  } catch (err) {
    if (existing) serverVault.set(vaultKeyId, existing);
    else serverVault.delete(vaultKeyId);
    throw err;
  }
  return { keyVersion };
}

export function getVaultSecret(vaultKeyId: string, tenantId: string): string | null {
  const entry = serverVault.get(vaultKeyId);
  if (!entry || entry.tenantId !== tenantId) return null;
  return decryptAesGcmWithAad(vaultMasterKey, entry, `${tenantId}:${vaultKeyId}`);
}

export function hasVaultSecret(vaultKeyId: string, tenantId?: string): boolean {
  const entry = serverVault.get(vaultKeyId);
  if (!entry) return false;
  if (tenantId && entry.tenantId !== tenantId) return false;
  return true;
}

export function deleteVaultSecret(vaultKeyId: string, tenantId: string): boolean {
  const entry = serverVault.get(vaultKeyId);
  if (!entry || entry.tenantId !== tenantId) return false;
  serverVault.delete(vaultKeyId);
  try {
    deleteVaultEntryInSqlite(DATA_DIR, vaultKeyId, tenantId);
  } catch (err) {
    serverVault.set(vaultKeyId, entry);
    throw err;
  }
  return true;
}

export function signSessionToken(
  claims: Omit<SessionClaims, 'exp' | 'jti'>,
  ttlMinutes = 480
): { token: string; jti: string; expiresAt: string } {
  return signSessionTokenWithSecret(SESSION_SECRET, claims, ttlMinutes);
}

export function verifySessionToken(token: string | undefined | null): SessionClaims | null {
  return verifySessionTokenWithSecret(SESSION_SECRET, token);
}

export function deriveConnectorHmacKey(
  connectorId: string,
  tenantId = 'tenant-default',
  tokenVersion = 1
): string {
  return deriveConnectorHmacKeyWithSecret(
    CONNECTOR_SIGNING_SECRET,
    connectorId,
    tenantId,
    tokenVersion
  );
}

export function issueConnectorToken(
  connectorId: string,
  site: string,
  ttlMinutes = 60,
  tenantId = 'tenant-default',
  tokenVersion = 1
): {
  token: string;
  expiresAt: string;
} {
  return issueConnectorTokenWithSecret(
    CONNECTOR_SIGNING_SECRET,
    connectorId,
    site,
    ttlMinutes,
    tenantId,
    tokenVersion
  );
}

export function verifyConnectorToken(token: string | undefined | null): ConnectorTokenClaims | null {
  return verifyConnectorTokenWithSecret(CONNECTOR_SIGNING_SECRET, token);
}
