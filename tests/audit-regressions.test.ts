import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { doesAssetMatchAffectedProduct, extractVersionAfterProduct } from '../server/adapters/versions.ts';
import { buildRemoteWindowsDeployPsScript } from '../server/remote-scan/windowsDeploy.ts';
import { buildStandaloneAgentScript } from '../server/services/agentScript.ts';
import { decryptEnvelope, encryptBackupPayload, parseEnvelope } from '../server/services/backup/crypto.ts';
import { buildAutoGroupPreview } from '../src/utils/assetGrouping.ts';
import { makeAsset } from './helpers/testFixtures.ts';



function runIsolated(code: string, env: Record<string, string | undefined>) {
  const merged: Record<string, string | undefined> = { ...process.env, ...env };
  for (const [k, v] of Object.entries(merged)) if (v === undefined) delete merged[k];
  return spawnSync(process.execPath, ['--input-type=module', '-e', code], {
    cwd: process.cwd(),
    env: merged as NodeJS.ProcessEnv,
    encoding: 'utf8',
    timeout: 20000,
  });
}

describe('Audit Regression & Hardening Coverage (P0–P2)', () => {
  it('validates /api/wizard-progress, /api/admin/sqlite-backup, and /api/patch-repo/quarantine access in single-workspace mode', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-audit-routes-'));
    try {
      const res = runIsolated(
        `
        import assert from 'node:assert/strict';
        import { createApiApp } from './server.ts';

        const app = createApiApp();
        const server = app.listen(0, '127.0.0.1');
        await new Promise((r) => server.once('listening', r));
        const base = 'http://127.0.0.1:' + server.address().port;
        try {
          // 1. SQLite backup endpoint succeeds
          const bakRes = await fetch(base + '/api/admin/sqlite-backup', { method: 'POST' });
          assert.equal(bakRes.status, 201);

          // 2. Wizard progress persists valid step IDs and ignores invalid ones
          const wizOk = await fetch(base + '/api/wizard-progress', {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ lastStepId: 'discover', skippedStepIds: ['credentials', 'bogus'] }),
          });
          assert.equal(wizOk.status, 200);
          const wizJson = await wizOk.json();
          assert.equal(wizJson.wizardProgress.lastStepId, 'discover');
          assert.deepEqual(wizJson.wizardProgress.skippedStepIds, ['credentials']);

          // 3. Quarantine list accessible and missing delete returns 404
          const qRead = await fetch(base + '/api/patch-repo/quarantine');
          assert.equal(qRead.status, 200);
          const qDel = await fetch(base + '/api/patch-repo/quarantine/fake-id', { method: 'DELETE' });
          assert.equal(qDel.status, 404);

          console.log('AUDIT_ROUTES_OK');
        } finally {
          await new Promise((r) => server.close(r));
        }
        `,
        {
          NODE_ENV: 'test',
          PATCHPULSE_REQUIRE_AUTH: 'true',
          PATCHPULSE_DATA_DIR: tmpDir,
          PATCHPULSE_SQLITE_FILE: path.join(tmpDir, 'audit.sqlite'),
          PATCHPULSE_KEYS_FILE: path.join(tmpDir, '.keys.json'),
          PATCHPULSE_SESSION_SECRET: crypto.randomBytes(24).toString('hex'),
          PATCHPULSE_CONNECTOR_SECRET: crypto.randomBytes(24).toString('hex'),
          PATCHPULSE_VAULT_KEY: crypto.randomBytes(24).toString('hex'),
        }
      );
      assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`);
      assert.match(res.stdout, /AUDIT_ROUTES_OK/);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('rejects short env secrets, guards env-pinned key restores, and preserves corrupt backup configs', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-audit-vault-'));
    try {
      // Short env secret fails fast instead of silently generating disk keys
      const shortRes = runIsolated(
        `import './server/security/vault.ts';`,
        {
          NODE_ENV: 'production',
          PATCHPULSE_DATA_DIR: tmpDir,
          PATCHPULSE_SQLITE_FILE: path.join(tmpDir, 'v.sqlite'),
          PATCHPULSE_KEYS_FILE: path.join(tmpDir, '.k.json'),
          PATCHPULSE_VAULT_KEY: 'too-short-secret',
        }
      );
      assert.notEqual(shortRes.status, 0);
      assert.match(shortRes.stderr, /PATCHPULSE_VAULT_KEY must be at least 32/);

      // Env-pinned key conflict throws cleanly
      const conflictRes = runIsolated(
        `
        import assert from 'node:assert/strict';
        import crypto from 'node:crypto';
        import { restoreMasterKeyBundle } from './server/security/vault.ts';
        assert.throws(() => restoreMasterKeyBundle({
          sessionSecret: crypto.randomBytes(24).toString('hex'),
          connectorSecret: crypto.randomBytes(24).toString('hex'),
          vaultKey: crypto.randomBytes(24).toString('hex'),
          createdAt: new Date().toISOString(),
        }), /differing environment variable/);
        console.log('CONFLICT_GUARD_OK');
        `,
        {
          NODE_ENV: 'test',
          PATCHPULSE_DATA_DIR: tmpDir,
          PATCHPULSE_SQLITE_FILE: path.join(tmpDir, 'v2.sqlite'),
          PATCHPULSE_KEYS_FILE: path.join(tmpDir, '.k2.json'),
          PATCHPULSE_VAULT_KEY: crypto.randomBytes(24).toString('hex'),
        }
      );
      assert.equal(conflictRes.status, 0, `${conflictRes.stdout}\n${conflictRes.stderr}`);
      assert.match(conflictRes.stdout, /CONFLICT_GUARD_OK/);

      // Corrupt backup config preserved and surfaced as failed
      const cfgDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-audit-cfg-'));
      fs.writeFileSync(path.join(cfgDir, '.patchpulse-backup-config.json'), '{not-valid-json', 'utf8');
      const cfgRes = runIsolated(
        `
        import assert from 'node:assert/strict';
        import fs from 'node:fs';
        import path from 'node:path';
        import { readBackupConfig } from './server/services/backup/config.ts';
        const cfg = readBackupConfig();
        assert.equal(cfg.lastStatus, 'failed');
        assert.match(cfg.lastError || '', /corrupt/i);
        const files = fs.readdirSync(process.env.PATCHPULSE_DATA_DIR);
        assert.ok(files.some((f) => f.includes('.corrupt.') && f.endsWith('.bak')));
        console.log('CORRUPT_CFG_OK');
        `,
        {
          PATCHPULSE_DATA_DIR: cfgDir,
          PATCHPULSE_SQLITE_FILE: path.join(cfgDir, 'c.sqlite'),
          PATCHPULSE_KEYS_FILE: path.join(cfgDir, '.ck.json'),
        }
      );
      assert.equal(cfgRes.status, 0, `${cfgRes.stdout}\n${cfgRes.stderr}`);
      assert.match(cfgRes.stdout, /CORRUPT_CFG_OK/);
      fs.rmSync(cfgDir, { recursive: true, force: true });
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('rejects oversized connector summaries before HMAC check', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-audit-api-'));
    try {
      const res = runIsolated(
        `
        import assert from 'node:assert/strict';
        import { createApiApp } from './server.ts';
        import { DEFAULT_TENANT_ID, getPlatformState, getTenantDatabase, persistPlatformState, persistTenantDatabase } from './server/storage/store.ts';
        import { issueConnectorToken } from './server/security/vault.ts';

        const p = getPlatformState();
        const db = getTenantDatabase(DEFAULT_TENANT_ID);
        db.connectors.push({ id: 'conn-sum-1', name: 'C1', site: 'HQ', version: '1.0.0', status: 'Online', lastHeartbeat: new Date().toISOString(), capabilities: [], allowedCidrs: ['10.0.0.0/8'], tokenVersion: 1 });
        p.connectorRegistry['conn-sum-1'] = { tenantId: DEFAULT_TENANT_ID, tokenVersion: 1, site: 'HQ' };
        db.jobs.push({ id: 'job-sum-1', jobType: 'Deployment', connectorId: 'conn-sum-1', state: 'Queued', createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(), targetAssetIds: ['ast-1'], summary: 'Queued' });
        persistTenantDatabase(DEFAULT_TENANT_ID);
        persistPlatformState();

        const connTok = issueConnectorToken('conn-sum-1', 'HQ', 60, DEFAULT_TENANT_ID, 1).token;

        const app = createApiApp();
        const server = app.listen(0, '127.0.0.1');
        await new Promise((r) => server.once('listening', r));
        const base = 'http://127.0.0.1:' + server.address().port;
        try {
          const longRes = await fetch(base + '/api/connector/jobs/job-sum-1/result', {
            method: 'POST',
            headers: { 'X-Connector-Token': connTok, 'Content-Type': 'application/json' },
            body: JSON.stringify({ status: 'Completed', completedAt: new Date().toISOString(), summary: 'x'.repeat(2005), signature: 'a'.repeat(64) }),
          });
          assert.equal(longRes.status, 400);

          console.log('AUDIT_API_OK');
        } finally {
          await new Promise((r) => server.close(r));
        }
        `,
        {
          NODE_ENV: 'test',
          PATCHPULSE_REQUIRE_AUTH: 'true',
          PATCHPULSE_DATA_DIR: tmpDir,
          PATCHPULSE_SQLITE_FILE: path.join(tmpDir, 'api.sqlite'),
          PATCHPULSE_KEYS_FILE: path.join(tmpDir, '.ak.json'),
          PATCHPULSE_SESSION_SECRET: crypto.randomBytes(24).toString('hex'),
          PATCHPULSE_CONNECTOR_SECRET: crypto.randomBytes(24).toString('hex'),
          PATCHPULSE_VAULT_KEY: crypto.randomBytes(24).toString('hex'),
        }
      );
      assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`);
      assert.match(res.stdout, /AUDIT_API_OK/);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('hardens agentScript, windowsDeploy WUA timeout buffer, assetGrouping regex guard, versions matching, and backupCrypto tamper check', () => {
    // agentScript checks
    const agent = buildStandaloneAgentScript();
    assert.match(agent, /Refusing to send connector credentials over plaintext HTTP/);
    assert.match(agent, /Passing --token or --signing-key via CLI arguments/);
    assert.match(agent, /if \(err\)/);
    assert.match(agent, /clearInterval\(timer\)/);

    // windowsDeploy WUA timeout buffer (< 300s WinRM OperationTimeout)
    const ps = buildRemoteWindowsDeployPsScript();
    assert.match(ps, /for\(\$i=0;\$i -lt 120;\$i\+\+\)/);

    // assetGrouping nested quantifier ReDoS guard
    const assets = [makeAsset({ id: 'a1', hostname: 'aaaaaaaaaaaaaaaaaaaa!' })];
    const dangerous = buildAutoGroupPreview({
      assets,
      strategy: 'customRule',
      onlyUngrouped: false,
      customField: 'hostname',
      customOp: 'regex',
      customPattern: '(a+)+$',
      customGroupName: 'ReDoS',
    });
    assert.equal(dangerous.length, 0);

    // versions matching
    const winAsset = makeAsset({ id: 'a2', hostname: 'WIN-11-1', osOrFirmwareVersion: 'Microsoft Windows 11 Pro 23H2 (Build 10.0.22631.4317)' });
    assert.equal(doesAssetMatchAffectedProduct(winAsset, 'Windows 11 Version 23H2'), true);
    assert.equal(extractVersionAfterProduct(winAsset.osOrFirmwareVersion, 'Windows 11'), '10.0.22631.4317');

    // backupCrypto round-trip + tamper rejection
    const rawSqlite = Buffer.from('sqlite');
    const { content } = encryptBackupPayload(
      {
        manifest: {
          formatVersion: 1,
          appVersion: '1.0.0',
          createdAt: new Date().toISOString(),
          reason: 'manual',
          dbSha256: crypto.createHash('sha256').update(rawSqlite).digest('hex'),
          sqliteBytes: rawSqlite.byteLength,
          counts: {
            tenants: 1,
            assets: 0,
            software: 0,
            updates: 0,
            deployments: 0,
            credentials: 0,
            users: 1,
            auditEvents: 0,
            vaultEntries: 0,
          },
          excludedPatchBinaries: 0,
        },
        sqliteBase64: Buffer.from('sqlite').toString('base64'),
        keys: null,
      },
      'CorrectHorseBatteryStaple!',
      { createdAt: new Date().toISOString(), reason: 'manual', includesKeys: false }
    );
    const env = parseEnvelope(content);
    const dec = decryptEnvelope(env, 'CorrectHorseBatteryStaple!');
    assert.equal(dec.sqliteBase64, Buffer.from('sqlite').toString('base64'));
    assert.throws(() => decryptEnvelope(env, 'WrongPassphrase!'));
  });
});
