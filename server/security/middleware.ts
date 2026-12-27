import type { NextFunction, Request, RequestHandler, Response } from 'express';
import type {
  AssetType,
  Criticality,
  EnvironmentType,
  UserAccount,
  UserRole,
} from '../../shared/types/index.ts';
import {
  getPlatformState,
  getTenantDatabase,
  runInTenantContext,
  verifyConnectorRegistration,
} from '../storage/index.ts';
import { verifyConnectorToken } from './vault.ts';
import { checkSharedRateLimit, clearSharedRateLimit } from './guards.ts';

export function asyncHandler(
  fn: (req: AuthedRequest, res: Response, next: NextFunction) => unknown
): RequestHandler {
  return (req, res, next) => {
    Promise.resolve(fn(req as AuthedRequest, res, next)).catch(next);
  };
}

export interface AuthedRequest extends Request {
  user?: UserAccount;
  tenantId?: string;
}

interface ConnectorClaims {
  connectorId: string;
  tenantId: string;
  site: string;
  tokenVersion: number;
}

export interface ConnectorAuthedRequest extends Request {
  connectorClaims?: ConnectorClaims;
}

export const VALID_USER_ROLES: UserRole[] = [
  'Administrator',
  'Operator',
  'Approver',
  'Auditor',
  'Read-only user',
];

export const VALID_ASSET_TYPES: AssetType[] = [
  'Linux Server',
  'Windows Server',
  'Windows Desktop',
  'Windows Laptop',
  'macOS Laptop',
  'macOS Desktop',
  'Virtual Machine',
  'Mobile Device',
  'Network Switch',
  'Firewall',
  'Router',
  'Wireless AP',
  'Storage Array',
  'Hypervisor',
  'UPS',
  'Backup Appliance',
];

export const VALID_ENVIRONMENTS: EnvironmentType[] = ['Production', 'Staging', 'Lab', 'Corporate'];
export const VALID_CRITICALITIES: Criticality[] = ['Critical', 'High', 'Medium', 'Low'];
export const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// Shared SQLite-backed throttle (used for backup preview/restore rate limiting)
export function checkAuthRateLimit(key: string, maxAttempts = 10, windowMs = 15 * 60_000): boolean {
  return checkSharedRateLimit(`auth:${key}`, maxAttempts, windowMs).allowed;
}

export function clearAuthRateLimit(key: string): void {
  clearSharedRateLimit(`auth:${key}`);
}

export function isAuthBypassed(): boolean {
  return true;
}

function attachDefaultWorkspaceAdmin(req: AuthedRequest, res: Response, next: NextFunction): void {
  const p = getPlatformState();
  const tenant = p.tenants[0];
  if (!tenant) {
    res.status(500).json({ error: 'Default workspace not initialized.' });
    return;
  }
  runInTenantContext(tenant.id, () => {
    const db = getTenantDatabase(tenant.id);
    const adminUser =
      db.users.find((u) => u.role === 'Administrator' && u.active) ||
      db.users.find((u) => u.active) ||
      db.users[0];
    if (!adminUser) {
      res.status(500).json({ error: 'Default workspace user missing.' });
      return;
    }
    req.user = adminUser;
    req.tenantId = tenant.id;
    next();
  });
}

export function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (req.user && req.tenantId) {
    next();
    return;
  }
  attachDefaultWorkspaceAdmin(req, res, next);
}

export function requireRole(_allowedRoles: UserRole[]) {
  return (_req: AuthedRequest, _res: Response, next: NextFunction): void => {
    next();
  };
}

export function requireConnectorAuth(
  req: ConnectorAuthedRequest,
  res: Response,
  next: NextFunction
): void {
  const token = req.headers['x-connector-token'];
  if (typeof token !== 'string') {
    res.status(401).json({ error: 'Missing X-Connector-Token header.' });
    return;
  }
  const claims = verifyConnectorToken(token);
  if (!claims) {
    res.status(401).json({ error: 'Connector token invalid or expired.' });
    return;
  }
  const headerId = req.headers['x-connector-id'];
  if (typeof headerId === 'string' && headerId !== claims.connectorId) {
    res.status(403).json({ error: 'Connector ID mismatch.' });
    return;
  }
  if (!verifyConnectorRegistration(claims.connectorId, claims.tenantId, claims.tokenVersion)) {
    res.status(401).json({ error: 'Connector token revoked or connector removed.' });
    return;
  }
  req.connectorClaims = claims;
  runInTenantContext(claims.tenantId, next);
}

export const activeDomainScanControllers = new Map<string, AbortController>();

export function abortTenantDomainScans(tenantId: string): void {
  for (const [scanKey, ctrl] of activeDomainScanControllers.entries()) {
    if (scanKey.startsWith(`${tenantId}:`)) {
      ctrl.abort();
      activeDomainScanControllers.delete(scanKey);
    }
  }
}
