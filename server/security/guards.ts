import crypto from 'node:crypto';
import path from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { getSqliteDatabase } from '../storage/sqlite/db.ts';
import { withSqliteTransaction } from '../storage/sqlite/schema.ts';

const DEFAULT_MAX_RATE_LIMIT_ENTRIES = 10_000;
export const DEFAULT_MAX_CONCURRENT_UPLOADS = 2;
export const DEFAULT_UPLOAD_LEASE_TTL_MS = 5 * 60_000;
const PRUNE_EVERY_N_CHECKS = 50;
const FALLBACK_WARN_INTERVAL_MS = 60_000;

interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number;
  backend: 'sqlite' | 'memory';
}

type UploadLeaseResult =
  | {
      acquired: true;
      leaseId: string;
      activeCount: number;
      backend: 'sqlite' | 'memory';
      release: () => void;
    }
  | {
      acquired: false;
      retryAfterSeconds: number;
      activeCount: number;
      backend: 'sqlite' | 'memory';
    };

interface RuntimeGuardDiagnostics {
  nodeVersion: string;
  nodeMajor: number;
  sqliteStable: boolean;
  sqlitePath: string;
  rateLimitBackend: 'sqlite' | 'memory';
  uploadGuardBackend: 'sqlite' | 'memory';
  activeUploadLeases: number;
  rateLimitBucketCount: number;
}

const memoryRateLimits = new Map<string, { count: number; resetAt: number }>();
const memoryUploadLeases = new Map<string, { scope: string; expiresAt: number }>();
let sqliteOpCount = 0;
let lastFallbackWarnMs = 0;

function resolveGuardDataDir(): string {
  const configured = process.env.PATCHPILOT_DATA_DIR?.trim();
  return path.resolve(process.cwd(), configured || 'data');
}

function openGuardDb(): DatabaseSync {
  return getSqliteDatabase(resolveGuardDataDir());
}

function warnFallbackOnce(context: string, err: unknown): void {
  const now = Date.now();
  if (now - lastFallbackWarnMs < FALLBACK_WARN_INTERVAL_MS) return;
  lastFallbackWarnMs = now;
  const reason = err instanceof Error ? err.message : String(err);
  console.warn(`[guards] SQLite ${context} unavailable; using in-memory fallback: ${reason}`);
}

function checkMemoryRateLimit(
  key: string,
  maxAttempts: number,
  windowMs: number,
  now: number
): RateLimitResult {
  if (memoryRateLimits.size > 1000) {
    for (const [k, v] of memoryRateLimits.entries()) {
      if (v.resetAt <= now) memoryRateLimits.delete(k);
    }
  }
  const existing = memoryRateLimits.get(key);
  if (!existing || existing.resetAt <= now) {
    if (!existing && memoryRateLimits.size >= DEFAULT_MAX_RATE_LIMIT_ENTRIES) {
      const oldestKey = memoryRateLimits.keys().next().value;
      if (oldestKey !== undefined) memoryRateLimits.delete(oldestKey);
    }
    memoryRateLimits.set(key, { count: 1, resetAt: now + windowMs });
    return {
      allowed: true,
      remaining: Math.max(0, maxAttempts - 1),
      retryAfterSeconds: 0,
      backend: 'memory',
    };
  }
  if (existing.count >= maxAttempts) {
    return {
      allowed: false,
      remaining: 0,
      retryAfterSeconds: Math.max(1, Math.ceil((existing.resetAt - now) / 1000)),
      backend: 'memory',
    };
  }
  existing.count += 1;
  return {
    allowed: true,
    remaining: Math.max(0, maxAttempts - existing.count),
    retryAfterSeconds: 0,
    backend: 'memory',
  };
}

/**
 * Atomic, restart-safe, and multi-worker-safe rate limiter backed by SQLite WAL.
 * Shares counters across any Node.js workers using the same database file and falls
 * back to bounded in-memory throttling only if SQLite cannot be reached.
 */
export function checkSharedRateLimit(
  key: string,
  maxAttempts = 10,
  windowMs = 15 * 60_000,
  options?: { maxEntries?: number }
): RateLimitResult {
  const safeMax = Math.max(1, Math.floor(maxAttempts));
  const safeWindow = Math.max(100, Math.floor(windowMs));
  const maxEntries = Math.max(100, Math.floor(options?.maxEntries ?? DEFAULT_MAX_RATE_LIMIT_ENTRIES));
  const now = Date.now();
  const safeKey = String(key || 'unknown').slice(0, 256);

  try {
    const db = openGuardDb();
    sqliteOpCount += 1;
    const shouldPrune = sqliteOpCount % PRUNE_EVERY_N_CHECKS === 0;

    return withSqliteTransaction(db, () => {
      if (shouldPrune) {
        db.prepare('DELETE FROM rate_limit_buckets WHERE expires_at_ms <= ?').run(now);
      }

      const row = db
        .prepare('SELECT hit_count, expires_at_ms FROM rate_limit_buckets WHERE bucket_key = ?')
        .get(safeKey) as { hit_count: number; expires_at_ms: number } | undefined;

      if (!row || Number(row.expires_at_ms) <= now) {
        if (!row) {
          const countRow = db
            .prepare('SELECT COUNT(*) AS cnt FROM rate_limit_buckets')
            .get() as { cnt: number } | undefined;
          const total = Number(countRow?.cnt || 0);
          if (total >= maxEntries) {
            db.prepare('DELETE FROM rate_limit_buckets WHERE expires_at_ms <= ?').run(now);
            const afterPrune = db
              .prepare('SELECT COUNT(*) AS cnt FROM rate_limit_buckets')
              .get() as { cnt: number } | undefined;
            const overflow = Number(afterPrune?.cnt || 0) - maxEntries + 1;
            if (overflow > 0) {
              db.prepare(
                `DELETE FROM rate_limit_buckets
                 WHERE bucket_key IN (
                   SELECT bucket_key FROM rate_limit_buckets
                   ORDER BY updated_at_ms ASC
                   LIMIT ?
                 )`
              ).run(overflow);
            }
          }
        }
        db.prepare(
          `INSERT INTO rate_limit_buckets (bucket_key, hit_count, expires_at_ms, updated_at_ms)
           VALUES (?, 1, ?, ?)
           ON CONFLICT(bucket_key) DO UPDATE SET
             hit_count = 1,
             expires_at_ms = excluded.expires_at_ms,
             updated_at_ms = excluded.updated_at_ms`
        ).run(safeKey, now + safeWindow, now);

        return {
          allowed: true,
          remaining: Math.max(0, safeMax - 1),
          retryAfterSeconds: 0,
          backend: 'sqlite',
        };
      }

      const currentHits = Number(row.hit_count);
      const expiresAtMs = Number(row.expires_at_ms);
      if (currentHits >= safeMax) {
        return {
          allowed: false,
          remaining: 0,
          retryAfterSeconds: Math.max(1, Math.ceil((expiresAtMs - now) / 1000)),
          backend: 'sqlite',
        };
      }

      const nextHits = currentHits + 1;
      db.prepare(
        'UPDATE rate_limit_buckets SET hit_count = ?, updated_at_ms = ? WHERE bucket_key = ?'
      ).run(nextHits, now, safeKey);

      return {
        allowed: true,
        remaining: Math.max(0, safeMax - nextHits),
        retryAfterSeconds: 0,
        backend: 'sqlite',
      };
    });
  } catch (err) {
    warnFallbackOnce('rate limiter', err);
    return checkMemoryRateLimit(safeKey, safeMax, safeWindow, now);
  }
}

export function clearSharedRateLimit(key: string): void {
  const safeKey = String(key || '').slice(0, 256);
  if (!safeKey) return;
  memoryRateLimits.delete(safeKey);
  try {
    const db = openGuardDb();
    db.prepare('DELETE FROM rate_limit_buckets WHERE bucket_key = ?').run(safeKey);
  } catch (err) {
    warnFallbackOnce('rate limit clear', err);
  }
}

function acquireMemoryUploadLease(
  scope: string,
  maxConcurrent: number,
  ttlMs: number,
  now: number
): UploadLeaseResult {
  for (const [id, lease] of memoryUploadLeases.entries()) {
    if (lease.expiresAt <= now) memoryUploadLeases.delete(id);
  }
  let active = 0;
  for (const lease of memoryUploadLeases.values()) {
    if (lease.scope === scope) active += 1;
  }
  if (active >= maxConcurrent) {
    return { acquired: false, retryAfterSeconds: 10, activeCount: active, backend: 'memory' };
  }
  const leaseId = crypto.randomUUID();
  memoryUploadLeases.set(leaseId, { scope, expiresAt: now + ttlMs });
  let released = false;
  return {
    acquired: true,
    leaseId,
    activeCount: active + 1,
    backend: 'memory',
    release: () => {
      if (released) return;
      released = true;
      memoryUploadLeases.delete(leaseId);
    },
  };
}

/**
 * Acquires a shared, TTL-bounded concurrency lease for large uploads across
 * Node.js worker processes sharing the SQLite WAL database. Expired leases from
 * crashed workers are automatically reclaimed before checking capacity.
 */
export function acquireUploadLease(
  scope = 'large-upload',
  maxConcurrent = DEFAULT_MAX_CONCURRENT_UPLOADS,
  ttlMs = DEFAULT_UPLOAD_LEASE_TTL_MS
): UploadLeaseResult {
  const safeScope = String(scope || 'large-upload').slice(0, 128);
  const safeMax = Math.max(1, Math.floor(maxConcurrent));
  const safeTtl = Math.max(1_000, Math.floor(ttlMs));
  const now = Date.now();

  try {
    const db = openGuardDb();
    return withSqliteTransaction(db, () => {
      db.prepare('DELETE FROM upload_concurrency_leases WHERE expires_at_ms <= ?').run(now);
      const countRow = db
        .prepare(
          'SELECT COUNT(*) AS cnt FROM upload_concurrency_leases WHERE scope = ? AND expires_at_ms > ?'
        )
        .get(safeScope, now) as { cnt: number } | undefined;
      const active = Number(countRow?.cnt || 0);
      if (active >= safeMax) {
        return { acquired: false, retryAfterSeconds: 10, activeCount: active, backend: 'sqlite' };
      }

      const leaseId = crypto.randomUUID();
      db.prepare(
        `INSERT INTO upload_concurrency_leases (lease_id, scope, owner_pid, expires_at_ms, created_at_ms)
         VALUES (?, ?, ?, ?, ?)`
      ).run(leaseId, safeScope, process.pid, now + safeTtl, now);

      let released = false;
      const release = () => {
        if (released) return;
        released = true;
        try {
          const releaseDb = openGuardDb();
          releaseDb.prepare('DELETE FROM upload_concurrency_leases WHERE lease_id = ?').run(leaseId);
        } catch {
          // Expired lease will be reclaimed automatically on next acquire
        }
      };

      return {
        acquired: true,
        leaseId,
        activeCount: active + 1,
        backend: 'sqlite',
        release,
      };
    });
  } catch (err) {
    warnFallbackOnce('upload lease guard', err);
    return acquireMemoryUploadLease(safeScope, safeMax, safeTtl, now);
  }
}

export function releaseUploadLeasesForPid(pid = process.pid): number {
  try {
    const db = openGuardDb();
    const res = db
      .prepare('DELETE FROM upload_concurrency_leases WHERE owner_pid = ?')
      .run(pid);
    return Number(res.changes || 0);
  } catch {
    return 0;
  }
}

export function getRuntimeGuardDiagnostics(): RuntimeGuardDiagnostics {
  const nodeVersion = process.versions.node;
  const nodeMajor = Number.parseInt(nodeVersion.split('.')[0] || '0', 10) || 0;
  const sqliteStable = nodeMajor >= 24;
  const sqlitePath = process.env.PATCHPILOT_SQLITE_FILE?.trim()
    ? path.resolve(process.cwd(), process.env.PATCHPILOT_SQLITE_FILE.trim())
    : path.join(resolveGuardDataDir(), 'patchpulse.sqlite');

  try {
    const db = openGuardDb();
    const now = Date.now();
    const leaseRow = db
      .prepare('SELECT COUNT(*) AS cnt FROM upload_concurrency_leases WHERE expires_at_ms > ?')
      .get(now) as { cnt: number } | undefined;
    const bucketRow = db
      .prepare('SELECT COUNT(*) AS cnt FROM rate_limit_buckets WHERE expires_at_ms > ?')
      .get(now) as { cnt: number } | undefined;
    return {
      nodeVersion,
      nodeMajor,
      sqliteStable,
      sqlitePath,
      rateLimitBackend: 'sqlite',
      uploadGuardBackend: 'sqlite',
      activeUploadLeases: Number(leaseRow?.cnt || 0),
      rateLimitBucketCount: Number(bucketRow?.cnt || 0),
    };
  } catch {
    const now = Date.now();
    let activeMemoryLeases = 0;
    for (const l of memoryUploadLeases.values()) {
      if (l.expiresAt > now) activeMemoryLeases += 1;
    }
    return {
      nodeVersion,
      nodeMajor,
      sqliteStable,
      sqlitePath,
      rateLimitBackend: 'memory',
      uploadGuardBackend: 'memory',
      activeUploadLeases: activeMemoryLeases,
      rateLimitBucketCount: memoryRateLimits.size,
    };
  }
}
