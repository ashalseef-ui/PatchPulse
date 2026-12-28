import crypto from 'node:crypto';
import type { UserRole } from '../../shared/types/index.ts';

// ============================================================================
// Password Hashing (scrypt + random salt + timing-safe compare)
// ============================================================================
export function hashPassword(plain: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(plain, salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

export function verifyPassword(plain: string, storedHash: string | undefined | null): boolean {
  if (!plain || !storedHash || !storedHash.startsWith('scrypt$')) return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3) return false;
  const [, salt, hexDigest] = parts;
  if (!salt || !hexDigest) return false;
  try {
    const derived = crypto.scryptSync(plain, salt, 64);
    const expected = Buffer.from(hexDigest, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export function hashOpaqueToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

// ============================================================================
// AES-256-GCM Helpers with Explicit AAD
// ============================================================================
export function encryptAesGcmWithAad(
  key: Buffer,
  plaintext: string,
  aad: string
): { encryptedPayload: string; iv: string; tag: string } {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return {
    encryptedPayload: encrypted.toString('base64'),
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
  };
}

export function decryptAesGcmWithAad(
  key: Buffer,
  blob: { encryptedPayload: string; iv: string; tag: string },
  aad: string
): string {
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(blob.iv, 'base64'));
  decipher.setAAD(Buffer.from(aad, 'utf8'));
  decipher.setAuthTag(Buffer.from(blob.tag, 'base64'));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(blob.encryptedPayload, 'base64')),
    decipher.final(),
  ]);
  return decrypted.toString('utf8');
}

// ============================================================================
// Session Tokens (HMAC-SHA256 with jti, tenantId, and tokenVersion)
// ============================================================================
export interface SessionClaims {
  jti: string;
  tenantId: string;
  userId: string;
  role: UserRole;
  name: string;
  email: string;
  tokenVersion: number;
  exp: number;
}

export function signSessionTokenWithSecret(
  secret: string,
  claims: Omit<SessionClaims, 'exp' | 'jti'>,
  ttlMinutes = 480
): { token: string; jti: string; expiresAt: string } {
  const jti = crypto.randomUUID();
  const exp = Date.now() + ttlMinutes * 60 * 1000;
  const payload: SessionClaims = { ...claims, jti, exp };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(encoded).digest('base64url');
  return {
    token: `${encoded}.${sig}`,
    jti,
    expiresAt: new Date(exp).toISOString(),
  };
}

export function verifySessionTokenWithSecret(
  secret: string,
  token: string | undefined | null
): SessionClaims | null {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', secret)
    .update(encoded)
    .digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const decoded = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as SessionClaims;
    if (!decoded.exp || decoded.exp < Date.now() || !decoded.tenantId || !decoded.userId) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

// ============================================================================
// Connector Tokens (Tenant-bound + versioned for instant revocation)
// ============================================================================
export interface ConnectorTokenClaims {
  connectorId: string;
  tenantId: string;
  site: string;
  tokenVersion: number;
  exp: number;
}

export function deriveConnectorHmacKeyWithSecret(
  secret: string,
  connectorId: string,
  tenantId = 'tenant-default',
  tokenVersion = 1
): string {
  return crypto
    .createHmac('sha256', secret)
    .update(`connector-payload:${tenantId}:${connectorId}:v${tokenVersion}`)
    .digest('hex');
}

export function issueConnectorTokenWithSecret(
  secret: string,
  connectorId: string,
  site: string,
  ttlMinutes = 60,
  tenantId = 'tenant-default',
  tokenVersion = 1
): {
  token: string;
  expiresAt: string;
} {
  const safeTtlMinutes =
    typeof ttlMinutes === 'number' && Number.isFinite(ttlMinutes)
      ? Math.max(5, Math.min(10080, Math.round(ttlMinutes)))
      : 60;
  const exp = Date.now() + safeTtlMinutes * 60 * 1000;
  const payload: ConnectorTokenClaims = { connectorId, tenantId, site, tokenVersion, exp };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', secret)
    .update(encoded)
    .digest('base64url');
  return {
    token: `ppc_${encoded}.${sig}`,
    expiresAt: new Date(exp).toISOString(),
  };
}

export function verifyConnectorTokenWithSecret(
  secret: string,
  token: string | undefined | null
): ConnectorTokenClaims | null {
  if (!token || !token.startsWith('ppc_')) return null;
  const raw = token.slice(4);
  const parts = raw.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', secret)
    .update(encoded)
    .digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const claims = JSON.parse(
      Buffer.from(encoded, 'base64url').toString('utf8')
    ) as ConnectorTokenClaims;
    if (
      !claims.exp ||
      claims.exp < Date.now() ||
      !claims.connectorId ||
      !claims.tenantId ||
      !Number.isInteger(claims.tokenVersion) ||
      claims.tokenVersion < 1
    ) {
      return null;
    }
    return claims;
  } catch {
    return null;
  }
}
