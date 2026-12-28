import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { makeAsset, makeDomainHost, makeJob } from './helpers/testFixtures.ts';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'patchpulse-sec-test-'));
const savedEnv = {
  PATCHPULSE_DATA_DIR: process.env.PATCHPULSE_DATA_DIR,
  PATCHPULSE_KEYS_FILE: process.env.PATCHPULSE_KEYS_FILE,
  PATCHPULSE_REQUIRE_AUTH: process.env.PATCHPULSE_REQUIRE_AUTH,
  PATCHPULSE_ADMIN_PASSCODE: process.env.PATCHPULSE_ADMIN_PASSCODE,
  PATCHPULSE_ALLOW_SIGNUP: process.env.PATCHPULSE_ALLOW_SIGNUP,
  NODE_ENV: process.env.NODE_ENV,
};

process.env.PATCHPULSE_DATA_DIR = path.join(tmpRoot, 'data');
process.env.PATCHPULSE_KEYS_FILE = path.join(tmpRoot, 'keys', '.patchpulse-keys.json');
delete process.env.PATCHPULSE_REQUIRE_AUTH;
delete process.env.PATCHPULSE_ADMIN_PASSCODE;
process.env.PATCHPULSE_ALLOW_SIGNUP = 'true';
process.env.NODE_ENV = 'test';

let server: http.Server;
let baseUrl = '';
const tenantAId = 'tenant-default';
const tenantBId = 't-secondary-isolation';

let storageMod: typeof import('../server/storage/index.ts');
let vaultMod: typeof import('../server/security/vault.ts');
let middlewareMod: typeof import('../server/security/middleware.ts');
let patchRepoMod: typeof import('../server/patch-repo/index.ts');
let safeHttpsMod: typeof import('../server/security/safeHttps.ts');
let workspaceMod: typeof import('../server/routes/workspace.ts');
let contextMod: typeof import('../server/engine/context.ts');

async function reqApi(
  urlPath: string,
  opts: { method?: string; token?: string; body?: unknown; rawBody?: string; headers?: Record<string, string> } = {}
) {
  const headers: Record<string, string> = { ...(opts.headers || {}) };
  if (opts.token) headers.Authorization = `Bearer ${opts.token}`;
  if ((opts.body !== undefined || opts.rawBody !== undefined) && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  return fetch(`${baseUrl}${urlPath}`, {
    method: opts.method || 'GET',
    headers,
    body: opts.rawBody !== undefined ? opts.rawBody : opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
}

before(async () => {
  [storageMod, vaultMod, middlewareMod, patchRepoMod, safeHttpsMod, workspaceMod, contextMod] = await Promise.all([
    import('../server/storage/index.ts'),
    import('../server/security/vault.ts'),
    import('../server/security/middleware.ts'),
    import('../server/patch-repo/index.ts'),
    import('../server/security/safeHttps.ts'),
    import('../server/routes/workspace.ts'),
    import('../server/engine/context.ts'),
  ]);
  const { createApiApp } = await import('../server.ts');

  const app = createApiApp();
  await new Promise<void>((resolve) => { server = app.listen(0, '127.0.0.1', () => resolve()); });
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

after(async () => {
  if (server) await new Promise<void>((resolve) => server.close(() => resolve()));
  for (const dir of [tenantBId ? path.resolve(process.cwd(), 'patch-repository', tenantBId) : null].filter((p): p is string => Boolean(p))) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  fs.rmSync(tmpRoot, { recursive: true, force: true });
  for (const [k, v] of Object.entries(savedEnv)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
});

describe('Security, Isolation, Vault, Discovery, and HTTP APIs', () => {
  it('opens directly into the single workspace without login locks', async () => {
    assert.equal(middlewareMod.isAuthBypassed(), true);
    const res = await reqApi('/api/workspace');
    assert.equal(res.status, 200);
    const ws = (await res.json()) as { currentUser: { role: string }; tenant: { id: string } };
    assert.equal(ws.currentUser.role, 'Administrator');
    assert.equal(ws.tenant.id, tenantAId);
  });

  it('confines patch repository directories per tenant and serves verified artifacts safely', async () => {
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      if (db.credentialRefs.length === 0) {
        vaultMod.storeVaultSecret('vk-suite-seed-1', JSON.stringify({ password: 'SuiteVaultPassword!1' }), tenantAId);
        db.credentialRefs.push({
          id: 'cred-suite-seed-1',
          name: 'Suite Seed Credential',
          protocol: 'Domain User / Password',
          username: 'svc-suite',
          domain: 'CORP',
          scope: 'All Assets',
          vaultKeyId: 'vk-suite-seed-1',
          secretPresent: true,
          rotatedAt: new Date().toISOString(),
        });
        contextMod.persistDatabase();
      }
    });
    const tenantARepo = path.join(tmpRoot, 'tenant-a-repo');
    assert.equal((await reqApi('/api/patch-repo/config', { method: 'PUT', body: { localPatchRepoPath: tenantARepo, requireStagedPackageChecksum: true } })).status, 200);

    // Block internal workspace dirs & enforce tenant confinement
    assert.throws(() => patchRepoMod.resolvePatchRepoDir(process.env.PATCHPULSE_DATA_DIR!));
    assert.throws(() => patchRepoMod.resolvePatchRepoDir('./.git'));
    assert.throws(() => patchRepoMod.resolvePatchRepoDir('./node_modules'));

    const tenantBDefault = patchRepoMod.resolvePatchRepoDir('./patch-repository', tenantBId);
    assert.equal(tenantBDefault, path.resolve(process.cwd(), 'patch-repository', tenantBId));
    assert.throws(() => patchRepoMod.resolvePatchRepoDir('/srv/shared', tenantBId));
    assert.throws(() => patchRepoMod.resolvePatchRepoDir('../tenant-default', tenantBId));
    assert.throws(() => patchRepoMod.resolvePatchRepoDir(`./patch-repository/${tenantBId}`, tenantAId));

    const samplePayload = Buffer.from('verified-patch-binary-content-123456');
    const stageRes = await reqApi('/api/patch-repo/stage-file', {
      method: 'POST',
      body: { filename: 'security-fix-1.0.deb', contentBase64: samplePayload.toString('base64') },
    });
    assert.equal(stageRes.status, 201);
    const stageJson = (await stageRes.json()) as { staged: { filename: string; sha256: string } };

    const okDownload = await reqApi('/api/patch-repo/files/security-fix-1.0.deb');
    assert.equal(okDownload.status, 200);
    assert.equal(okDownload.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(okDownload.headers.get('x-patch-sha256'), stageJson.staged.sha256);
    assert.match(okDownload.headers.get('content-disposition') || '', /^attachment; filename="/);
    assert.deepEqual(Buffer.from(await okDownload.arrayBuffer()), samplePayload);

    // Enable Local Shared Folder mode (auto-enables per-update folder organization)
    const sharedCfgRes = await reqApi('/api/patch-repo/config', {
      method: 'PUT',
      body: { patchRepoMode: 'shared', sharedPatchFolderPath: '\\\\FILESERVER\\PatchShare', localPatchRepoPath: tenantARepo },
    });
    assert.equal(sharedCfgRes.status, 200);
    const sharedCfgJson = (await sharedCfgRes.json()) as { settings: { patchRepoMode: string; sharedPatchFolderPath: string; organizeByUpdateFolders: boolean } };
    assert.equal(sharedCfgJson.settings.patchRepoMode, 'shared');
    assert.equal(sharedCfgJson.settings.organizeByUpdateFolders, true);
    assert.equal(sharedCfgJson.settings.sharedPatchFolderPath, '\\\\FILESERVER\\PatchShare');

    const rejectedAppRes = await reqApi('/api/updates/import', {
      method: 'POST',
      body: { externalId: 'CVE-2026-APP', title: 'Blocked App Update', updateType: 'Application Update', vendor: 'VendorX', severity: 'Important' },
    });
    assert.equal(rejectedAppRes.status, 400);

    const impRes = await reqApi('/api/updates/import', {
      method: 'POST',
      body: { externalId: 'KB5048654', title: 'Shared Folder OS Update', updateType: 'OS Patch', vendor: 'Microsoft', severity: 'Important' },
    });
    assert.equal(impRes.status, 201);
    const impJson = (await impRes.json()) as { update: { id: string } };

    const nestedPayload = Buffer.from('shared-folder-installer-bytes');
    const nestedStageRes = await reqApi('/api/patch-repo/stage-file', {
      method: 'POST',
      body: { filename: 'windows11-kb5048654.msu', updateId: impJson.update.id, contentBase64: nestedPayload.toString('base64') },
    });
    assert.equal(nestedStageRes.status, 201);
    const nestedStageJson = (await nestedStageRes.json()) as { staged: { relativePath?: string; folderName?: string } };
    assert.equal(nestedStageJson.staged.folderName, 'OS_Patches/KB5048654');
    assert.equal(nestedStageJson.staged.relativePath, 'OS_Patches/KB5048654/windows11-kb5048654.msu');

    const nestedDownload = await reqApi('/api/patch-repo/files/OS_Patches/KB5048654/windows11-kb5048654.msu');
    assert.equal(nestedDownload.status, 200);
    assert.deepEqual(Buffer.from(await nestedDownload.arrayBuffer()), nestedPayload);
    assert.equal((await reqApi('/api/patch-repo/files/..%2F..%2Fetc%2Fpasswd')).status, 400);
  });

  it('uses dedicated derived HMAC key (not raw connector bearer token) for connector job results', async () => {
    const regRes = await reqApi('/api/connectors', { method: 'POST', body: { name: 'Site A Collector', site: 'HQ' } });
    assert.equal(regRes.status, 201);
    const regJson = (await regRes.json()) as { connector: { id: string }; token: string; payloadSigningKey: string };
    assert.ok(regJson.token.startsWith('ppc_'));
    assert.match(regJson.payloadSigningKey, /^[a-f0-9]{64}$/);
    assert.notEqual(regJson.payloadSigningKey, regJson.token);

    const jobId = 'job-hmac-test-1';
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      db.jobs.unshift(makeJob({ id: jobId, connectorId: regJson.connector.id, state: 'Queued', idempotencyKey: 'idem-hmac-1' }));
      contextMod.persistDatabase();
    });

    const completedAt = new Date().toISOString();
    const summary = 'Inventory check completed safely';
    const signPayload = (ts: string, key: string) =>
      crypto.createHmac('sha256', key).update(JSON.stringify({ jobId, connectorId: regJson.connector.id, status: 'Completed', completedAt: ts, summary })).digest('hex');
    const connHeaders = { 'X-Connector-Token': regJson.token, 'X-Connector-Id': regJson.connector.id };

    assert.equal((await reqApi(`/api/connector/jobs/${jobId}/result`, { method: 'POST', headers: connHeaders, body: { status: 'Completed', completedAt, summary, signature: signPayload(completedAt, regJson.token) } })).status, 401);
    const staleAt = new Date(Date.now() - 25 * 60 * 60_000).toISOString();
    assert.equal((await reqApi(`/api/connector/jobs/${jobId}/result`, { method: 'POST', headers: connHeaders, body: { status: 'Completed', completedAt: staleAt, summary, signature: signPayload(staleAt, regJson.payloadSigningKey) } })).status, 400);
    assert.equal((await reqApi(`/api/connector/jobs/${jobId}/result`, { method: 'POST', headers: connHeaders, body: { status: 'Completed', completedAt, summary, signature: signPayload(completedAt, regJson.payloadSigningKey) } })).status, 200);
  });

  it('enforces scoped route body size limits', async () => {
    assert.equal((await reqApi('/api/settings', { method: 'PUT', rawBody: JSON.stringify({ orgName: 'x'.repeat(2_500_000) }) })).status, 413);
    assert.equal(
      (await reqApi('/api/patch-repo/stage-file', { method: 'POST', body: { filename: 'chunked-test.bin', contentBase64: Buffer.alloc(2_200_000, 65).toString('base64') } })).status,
      201
    );
  });

  it('verifies vault encryption tenant isolation, async chunked SHA-256 caching, URL validation, and audit filtering', async () => {
    const pwHash = vaultMod.hashPassword('SecretPassphrase#99');
    assert.equal(vaultMod.verifyPassword('SecretPassphrase#99', pwHash), true);
    assert.equal(vaultMod.verifyPassword('wrong-password', pwHash), false);

    vaultMod.storeVaultSecret('vk-test-1', 'ad-bind-secret-value', tenantAId);
    assert.equal(vaultMod.getVaultSecret('vk-test-1', tenantAId), 'ad-bind-secret-value');
    assert.equal(vaultMod.getVaultSecret('vk-test-1', tenantBId), null);

    const bigFile = path.join(tmpRoot, 'multi-chunk-patch.bin');
    fs.writeFileSync(bigFile, crypto.randomBytes(150 * 1024));
    assert.equal(await patchRepoMod.computeFileSha256Async(bigFile), patchRepoMod.computeFileSha256(bigFile));

    for (const badUrl of [
      'http://example.com/patch.bin', 'https://user:pass@example.com/patch.bin',
      'https://169.254.169.254/latest/meta-data/', 'https://127.0.0.1/admin',
      'https://10.20.30.40/secret', 'https://[::1]/local', 'https://localhost/test',
    ]) {
      await assert.rejects(() => safeHttpsMod.validateAndResolveSafeHttpsUrl(badUrl, 'Test URL'));
    }

    const filtered = workspaceMod.filterAuditEvents(
      [
        { id: 'ev-1', timestamp: '2026-06-10T10:00:00.000Z', actorUserId: 'u-1', actorName: 'Alice Admin', actorRole: 'Administrator', action: 'PATCH_REPO_SCANNED', targetType: 'PatchRepository', targetId: 'repo', targetLabel: 'Central Repo', previousValue: '', newValue: '2 files', reason: 'Routine check', correlationId: 'corr-111' },
        { id: 'ev-2', timestamp: '2026-06-01T10:00:00.000Z', actorUserId: 'u-2', actorName: 'Bob Operator', actorRole: 'Operator', action: 'DEPLOYMENT_CREATED', targetType: 'Deployment', targetId: 'dep-1', targetLabel: 'Rollout', previousValue: '', newValue: 'Queued', reason: 'Monthly cycle', correlationId: 'corr-222' },
      ],
      { action: 'PATCH_REPO_SCANNED', search: 'alice', dateFrom: '2026-06-05' }
    );
    assert.equal(filtered.length, 1);
    assert.equal(filtered[0].id, 'ev-1');

    const isoFiltered = workspaceMod.filterAuditEvents(
      [
        { id: 'ev-iso-1', timestamp: '2026-12-15T10:00:00.000Z', actorUserId: 'u-1', actorName: 'Alice', actorRole: 'Administrator', action: 'TEST', targetType: 'Asset', targetId: 'a-1', targetLabel: 'HOST-1', previousValue: '', newValue: '', reason: '', correlationId: 'c-1' },
        { id: 'ev-iso-2', timestamp: '2026-12-15T18:00:00.000Z', actorUserId: 'u-1', actorName: 'Alice', actorRole: 'Administrator', action: 'TEST', targetType: 'Asset', targetId: 'a-2', targetLabel: 'HOST-2', previousValue: '', newValue: '', reason: '', correlationId: 'c-2' },
      ],
      { dateFrom: '2026-12-15T00:00:00.000Z', dateTo: '2026-12-15T12:00:00.000Z' }
    );
    assert.deepEqual(isoFiltered.map((e) => e.id), ['ev-iso-1']);
  });

  it('manages multi-protocol vaulted credentials, blocks secret disclosure, probes endpoints safely, and unlinks on delete', async () => {
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      if (!db.assets.some((a) => a.id === 'asset-cred-bind-1')) {
        db.assets.push(makeAsset({ id: 'asset-cred-bind-1', hostname: 'CRIT-HOST-01', ipAddresses: ['10.20.0.10'], assetType: 'Windows Server', model: 'PowerEdge', osOrFirmwareVersion: 'Windows Server 2022', criticality: 'Critical' }));
        contextMod.persistDatabase();
      }
    });

    const protoRes = await reqApi('/api/credentials/protocols');
    assert.equal(protoRes.status, 200);
    const protoJson = (await protoRes.json()) as { protocols: Array<{ protocol: string }> };
    assert.equal(protoJson.protocols.length, 8);
    assert.ok(protoJson.protocols.some((p) => p.protocol === 'Domain User / Password'));

    const secretPrivateKey = '-----BEGIN OPENSSH PRIVATE KEY-----\nTOP_SECRET_SSH_KEY_MATERIAL_987\n-----END OPENSSH PRIVATE KEY-----';
    const secretSudoPass = 'TOP_SECRET_SUDO_PASS_654';

    const createSshRes = await reqApi('/api/credentials', {
      method: 'POST',
      body: {
        name: 'Prod Linux Root Key', protocol: 'SSH Ed25519', username: 'patchpulse', port: 22,
        privilegeEscalation: 'sudo', scope: 'Production Linux Fleet', rotationIntervalDays: 90,
        secrets: { privateKeyPem: secretPrivateKey, escalationPassword: secretSudoPass },
      },
    });
    assert.equal(createSshRes.status, 201);
    const sshJson = (await createSshRes.json()) as {
      credentialRef: { id: string; fingerprint?: string; keyVersion?: number; secretPresent?: boolean; privilegeEscalation?: string };
    };
    const sshId = sshJson.credentialRef.id;
    assert.ok(sshJson.credentialRef.fingerprint?.startsWith('sha256:'));
    assert.equal(sshJson.credentialRef.secretPresent, true);
    assert.equal(sshJson.credentialRef.privilegeEscalation, 'sudo');

    assert.equal((await reqApi('/api/credentials', {
      method: 'POST',
      body: { name: 'Core Switch SNMP', protocol: 'SNMPv3', username: 'snmp-ops', snmpConfig: { securityLevel: 'authPriv', authProtocol: 'SHA-256', privProtocol: 'AES-128' }, secrets: { authPassphrase: 'auth-only-missing-priv' } },
    })).status, 400);

    for (const ep of ['/api/credentials', '/api/workspace']) {
      const text = await (await reqApi(ep)).text();
      assert.equal(text.includes('TOP_SECRET_SSH_KEY_MATERIAL_987'), false);
      assert.equal(text.includes('TOP_SECRET_SUDO_PASS_654'), false);
    }

    const tcpServer = net.createServer((sock) => sock.end());
    await new Promise<void>((resolve) => tcpServer.listen(0, '127.0.0.1', () => resolve()));
    const tcpAddr = tcpServer.address();
    assert.ok(tcpAddr && typeof tcpAddr === 'object');

    try {
      assert.equal((await reqApi(`/api/credentials/${sshId}/test`, { method: 'POST', body: { targetHost: '169.254.169.254', port: 80 } })).status, 400);
      const liveProbe = await reqApi(`/api/credentials/${sshId}/test`, { method: 'POST', body: { targetHost: '127.0.0.1', port: tcpAddr.port } });
      assert.equal(liveProbe.status, 200);
      const probeJson = (await liveProbe.json()) as { ok: boolean; transportProbe: { tested: boolean; reachable: boolean; port: number } };
      assert.equal(probeJson.ok, true);
      assert.equal(probeJson.transportProbe.tested, true);
      assert.equal(probeJson.transportProbe.reachable, true);
      assert.equal(probeJson.transportProbe.port, tcpAddr.port);
    } finally {
      await new Promise<void>((resolve) => tcpServer.close(() => resolve()));
    }

    const rotateRes = await reqApi(`/api/credentials/${sshId}/rotate`, {
      method: 'POST',
      body: { secrets: { privateKeyPem: '-----BEGIN OPENSSH PRIVATE KEY-----\nROTATED_KEY_V2\n-----END OPENSSH PRIVATE KEY-----' }, reason: 'Quarterly key rotation' },
    });
    assert.equal(rotateRes.status, 200);
    const rotateJson = (await rotateRes.json()) as { credentialRef: { keyVersion: number; fingerprint: string } };
    assert.equal(rotateJson.credentialRef.keyVersion, 2);
    assert.notEqual(rotateJson.credentialRef.fingerprint, sshJson.credentialRef.fingerprint);

    const assignRes = await reqApi(`/api/credentials/${sshId}/assign`, { method: 'POST', body: { assetIds: ['asset-cred-bind-1'], mode: 'replace' } });
    assert.equal(assignRes.status, 200);
    assert.equal(((await assignRes.json()) as { totalBound: number }).totalBound, 1);

    const delRes = await reqApi(`/api/credentials/${sshId}`, { method: 'DELETE' });
    assert.equal(delRes.status, 200);
    const delJson = (await delRes.json()) as { ok: boolean; clearedAssets: number };
    assert.equal(delJson.ok, true);
    assert.equal(delJson.clearedAssets, 1);

    storageMod.runInTenantContext(tenantAId, () => {
      assert.equal(contextMod.getDatabase().assets.find((a) => a.id === 'asset-cred-bind-1')?.credentialRefId, null);
    });
  });

  it('uses vaulted credentials for remote & AD scans while keeping basic CIDR scan uncredentialed', async () => {
    const validToken = 'ULTRA_SECRET_SCAN_TOKEN_555';
    const seenAuthHeaders: string[] = [];

    const apiServer = http.createServer((req, res) => {
      const auth = String(req.headers.authorization || '');
      seenAuthHeaders.push(auth);
      res.writeHead(auth === `Bearer ${validToken}` ? 200 : 401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(auth === `Bearer ${validToken}` ? { FirmwareVersion: 'FW 9.4.2-Enterprise' } : { error: 'Invalid token' }));
    });
    await new Promise<void>((resolve) => apiServer.listen(0, '127.0.0.1', () => resolve()));
    const apiAddr = apiServer.address();
    assert.ok(apiAddr && typeof apiAddr === 'object');

    let credId = '';
    let adCredId = '';
    let testAssetId = '';
    let profileId = '';

    try {
      const createCredRes = await reqApi('/api/credentials', {
        method: 'POST', 
        body: { name: 'Edge Firewall API Token', protocol: 'Vendor API Token', useTls: false, port: apiAddr.port, endpointUrl: `http://127.0.0.1:${apiAddr.port}/api/v2/status`, scope: 'Network Infrastructure', secrets: { apiToken: validToken } },
      });
      assert.equal(createCredRes.status, 201);
      credId = ((await createCredRes.json()) as { credentialRef: { id: string } }).credentialRef.id;

      const createAssetRes = await reqApi('/api/assets', {
        method: 'POST', 
        body: { hostname: `fw-edge-test:${apiAddr.port}`, ipAddresses: ['127.0.0.1'], assetType: 'Firewall', connectionMethod: 'Vendor REST API', site: 'HQ', department: 'NetOps', environment: 'Production', criticality: 'High', credentialRefId: credId },
      });
      assert.equal(createAssetRes.status, 201);
      testAssetId = ((await createAssetRes.json()) as { asset: { id: string } }).asset.id;

      const scanRes = await reqApi('/api/assets/discover', { method: 'POST',  body: { assetIds: [testAssetId] } });
      assert.equal(scanRes.status, 200);
      const scanJson = (await scanRes.json()) as { discoveredCount: number; credentialedCount: number; authFailedCount: number };
      assert.equal(scanJson.discoveredCount, 1);
      assert.equal(scanJson.credentialedCount, 1);
      assert.equal(scanJson.authFailedCount, 0);
      assert.equal(seenAuthHeaders[0], `Bearer ${validToken}`);

      storageMod.runInTenantContext(tenantAId, () => {
        const db = contextMod.getDatabase();
        const scannedAsset = db.assets.find((a) => a.id === testAssetId)!;
        assert.equal(scannedAsset.connectorHealth, 'Healthy');
        assert.equal(scannedAsset.osOrFirmwareVersion, 'FW 9.4.2-Enterprise');
        assert.equal(db.credentialRefs.find((c) => c.id === credId)!.lastVerifiedStatus, 'Verified');
      });

      await reqApi(`/api/credentials/${credId}/rotate`, { method: 'POST',  body: { secrets: { apiToken: 'WRONG_SECRET_999' } } });
      const badScanRes = await reqApi('/api/assets/discover', { method: 'POST',  body: { assetIds: [testAssetId] } });
      assert.equal(badScanRes.status, 200);
      const badScanJson = (await badScanRes.json()) as { discoveredCount: number; unreachableCount: number; authFailedCount: number };
      assert.equal(badScanJson.discoveredCount, 0);
      assert.equal(badScanJson.unreachableCount, 1);
      assert.equal(badScanJson.authFailedCount, 1);

      storageMod.runInTenantContext(tenantAId, () => {
        const db = contextMod.getDatabase();
        const failedAsset = db.assets.find((a) => a.id === testAssetId)!;
        assert.equal(failedAsset.connectorHealth, 'Unreachable');
        assert.match(failedAsset.discoveryError || '', /401/);
        assert.equal(failedAsset.discoveryError?.includes('WRONG_SECRET_999'), false);
        assert.equal(db.credentialRefs.find((c) => c.id === credId)!.lastVerifiedStatus, 'Failed');
      });

      assert.equal((await reqApi('/api/assets/domain-scan', { method: 'POST',  body: { mode: 'ad', domain: 'corp.example.com', adCredentialRefId: 'cred-does-not-exist' } })).status, 400);

      const createAdCredRes = await reqApi('/api/credentials', {
        method: 'POST', 
        body: { name: 'AD ReadOnly Bind', protocol: 'AD / LDAP Bind', username: 'CN=svc-ldap,DC=corp,DC=example,DC=com', domain: 'corp.example.com', useTls: true, port: 636, scope: 'AD Directory', secrets: { password: 'AD_SECRET_DO_NOT_LEAK_777' } },
      });
      assert.equal(createAdCredRes.status, 201);
      adCredId = ((await createAdCredRes.json()) as { credentialRef: { id: string } }).credentialRef.id;

      const profRes = await reqApi('/api/discovery-profiles', { method: 'POST',  body: { name: 'Corp AD Profile', request: { mode: 'ad', domain: 'corp.example.com', adCredentialRefId: adCredId } } });
      assert.equal(profRes.status, 201);
      const profJson = (await profRes.json()) as { profile: { id: string; request: { adCredentialRefId?: string } } };
      profileId = profJson.profile.id;
      assert.equal(profJson.profile.request.adCredentialRefId, adCredId);

      const cidrRes = await reqApi('/api/assets/domain-scan', { method: 'POST',  body: { mode: 'subnet', cidr: '127.0.0.1/32', ports: [apiAddr.port], timeoutMs: 250, adCredentialRefId: adCredId } });
      assert.equal(cidrRes.status, 200);
      const cidrJson = (await cidrRes.json()) as { mode: string; cidrScanned: string };
      assert.equal(cidrJson.mode, 'subnet');
      assert.equal(cidrJson.cidrScanned, '127.0.0.1/32');
    } finally {
      if (profileId) await reqApi(`/api/discovery-profiles/${profileId}`, { method: 'DELETE'});
      if (credId) await reqApi(`/api/credentials/${credId}`, { method: 'DELETE'});
      if (adCredId) await reqApi(`/api/credentials/${adCredId}`, { method: 'DELETE'});
      await new Promise<void>((resolve) => apiServer.close(() => resolve()));
    }
  });

  it('supports laptops, VMs, mobile endpoints, and auto-discovery sweeps', async () => {
    const createdLaptopRes = await reqApi('/api/assets', {
      method: 'POST',
      body: { hostname: 'macbook-qa-01', ipAddresses: ['10.99.1.44'], assetType: 'macOS Laptop', osOrFirmwareVersion: 'macOS 15.2 Sequoia', department: 'QA Engineering', environment: 'Lab', criticality: 'Low' },
    });
    assert.equal(createdLaptopRes.status, 201);
    const createdLaptopJson = (await createdLaptopRes.json()) as { asset: { assetType: string } };
    assert.equal(createdLaptopJson.asset.assetType, 'macOS Laptop');

    const settingsRes = await reqApi('/api/settings', {
      method: 'PUT',
      body: { autoDiscoveryIntervalHours: 12, autoDiscoveryCidrs: '127.0.0.1/32', autoImportDiscoveredHosts: false, lastAutoDiscoveryAt: '1999-01-01T00:00:00.000Z' },
    });
    assert.equal(settingsRes.status, 200);
    const settingsJson = (await settingsRes.json()) as { settings: { autoDiscoveryIntervalHours?: number; autoDiscoveryCidrs?: string; lastAutoDiscoveryAt?: string | null } };
    assert.equal(settingsJson.settings.autoDiscoveryIntervalHours, 12);
    assert.equal(settingsJson.settings.autoDiscoveryCidrs, '127.0.0.1/32');
    assert.notEqual(settingsJson.settings.lastAutoDiscoveryAt, '1999-01-01T00:00:00.000Z');

    const sweepRes = await reqApi('/api/assets/auto-discovery/run', { method: 'POST', body: { cidrOverride: '127.0.0.1/32', autoEnroll: false } });
    assert.equal(sweepRes.status, 200);
    const sweepJson = (await sweepRes.json()) as { result: { cidrsScanned: string[]; totalFound: number; summary: string }; settings: { lastAutoDiscoveryAt: string | null } };
    assert.deepEqual(sweepJson.result.cidrsScanned, ['127.0.0.1/32']);
    assert.equal(typeof sweepJson.result.totalFound, 'number');
    assert.match(sweepJson.result.summary, /Scanned 127\.0\.0\.1\/32:/);
    assert.ok(sweepJson.settings.lastAutoDiscoveryAt);
  });

  it('persists Active Directory sub-groups while skipping AD OU paths, security groups, and manufacturer on domain-import', async () => {
    const importRes = await reqApi('/api/assets/domain-import', {
      method: 'POST', 
      body: {
        hosts: [makeDomainHost({
          id: 'ad-host-1', hostname: 'FIN-PC-101', fqdn: 'fin-pc-101.corp.local', ip: '10.40.1.101',
          osHint: 'Windows 11 Enterprise', osVersion: '10.0 (22631)', suggestedAssetType: 'Windows Desktop',
          ouGroup: 'Workstations', subGroup: 'Finance', ouPath: 'Workstations / Finance',
          distinguishedName: 'CN=FIN-PC-101,OU=Finance,OU=Workstations,DC=corp,DC=local',
          adSite: 'HQ-Floor3', adDepartment: 'Finance', adDescription: 'Accounting Workstation',
          adManagedBy: 'CFO IT Lead', adGroups: ['Win11-Workstations', 'Finance-Dept'],
          lastLogon: '2026-10-01T10:00:00.000Z', openPorts: [445, 5985], reachable: true,
        })],
      },
    });
    assert.equal(importRes.status, 201);
    assert.equal(((await importRes.json()) as { createdCount: number }).createdCount, 1);

    const listRes = await reqApi('/api/assets?search=FIN-PC-101');
    assert.equal(listRes.status, 200);
    const listJson = (await listRes.json()) as {
      items: Array<{ id: string; hostname: string; groupTag?: string; subGroupTag?: string; site: string; department: string; owner: string; manufacturer?: string; adMetadata?: { ouPath?: string | null; securityGroups?: string[] } | null }>;
    };
    const imported = listJson.items.find((a) => a.hostname === 'FIN-PC-101');
    assert.ok(imported);
    assert.equal(imported.groupTag, 'Workstations');
    assert.equal(imported.subGroupTag, 'Finance');
    assert.equal(imported.site, 'HQ-Floor3');
    assert.equal(imported.department, 'Finance');
    assert.equal(imported.owner, 'CFO IT Lead');
    assert.equal(imported.manufacturer, '');
    assert.equal(imported.adMetadata?.ouPath, undefined);
    assert.equal(imported.adMetadata?.securityGroups, undefined);

    const patchRes = await reqApi(`/api/assets/${imported.id}`, { method: 'PATCH',  body: { subGroupTag: 'Finance / Win11-Pilot' } });
    assert.equal(patchRes.status, 200);
    assert.equal(((await patchRes.json()) as { asset: { subGroupTag?: string } }).asset.subGroupTag, 'Finance / Win11-Pilot');
  });

  it('POST /api/assets/discover validates inline domain credentials and never persists or logs secrets', async () => {
    const assetsRes = await reqApi('/api/assets?search=FIN-PC-101');
    assert.equal(assetsRes.status, 200);
    const targetAsset = ((await assetsRes.json()) as { items: Array<{ id: string }> }).items[0];
    assert.ok(targetAsset);

    const noSelectionOmitted = await reqApi('/api/assets/discover', { method: 'POST',  body: {} });
    assert.equal(noSelectionOmitted.status, 400);
    assert.equal(((await noSelectionOmitted.json()) as { code?: string }).code, 'NO_ASSETS_SELECTED');

    const noSelectionEmpty = await reqApi('/api/assets/discover', { method: 'POST',  body: { assetIds: [] } });
    assert.equal(noSelectionEmpty.status, 400);
    const noSelJson = (await noSelectionEmpty.json()) as { code?: string; error?: string };
    assert.equal(noSelJson.code, 'NO_ASSETS_SELECTED');
    assert.match(noSelJson.error || '', /No devices selected/i);

    assert.equal((await reqApi('/api/assets/discover', { method: 'POST',  body: { assetIds: [targetAsset.id], domainUsername: 'CORP\\svc-scan' } })).status, 400);
    assert.equal((await reqApi('/api/assets/discover', { method: 'POST',  body: { assetIds: [targetAsset.id], domainUsername: 'CORP\\admin;whoami', domainPassword: 'SuperSecretValue!99' } })).status, 400);

    const sentinelSecret = 'EphemeralTestSecret!42';
    const okRes = await reqApi('/api/assets/discover', { method: 'POST',  body: { assetIds: [targetAsset.id], domainUsername: 'CORP\\svc-scan', domainPassword: sentinelSecret } });
    assert.equal(okRes.status, 200);
    assert.equal(((await okRes.json()) as { credentialedCount?: number }).credentialedCount, 1);

    const wsText = await (await reqApi('/api/workspace')).text();
    assert.ok(!wsText.includes(sentinelSecret), 'Plaintext domain password leaked into workspace');
    assert.ok(!wsText.includes('ephemeral-domain'), 'Ephemeral credential ID persisted into workspace');
  });

  it('does not import manufacturer via CSV import or manual asset create, and exposes activity stop endpoints', async () => {
    assert.equal(
      (await reqApi('/api/assets/import-csv', { method: 'POST',  body: { rows: [{ hostname: 'CSV-NO-MFG-01', ip: '10.90.1.50', assetType: 'Windows Desktop', manufacturer: 'ShouldNotImport' }] } })).status,
      201
    );

    const listRes = await reqApi('/api/assets?search=CSV-NO-MFG-01');
    assert.equal(listRes.status, 200);
    const row = ((await listRes.json()) as { items: Array<{ hostname: string; manufacturer: string }> }).items.find((a) => a.hostname === 'CSV-NO-MFG-01');
    assert.ok(row);
    assert.equal(row.manufacturer, '');

    assert.equal((await reqApi('/api/activity/nonexistent-id/stop', { method: 'POST'})).status, 404);
    const stopAll = await reqApi('/api/activity/stop-all', { method: 'POST'});
    assert.equal(stopAll.status, 200);
    assert.equal(((await stopAll.json()) as { ok: boolean }).ok, true);
  });

  it('runs end-to-end flow: auto-binds default credential on manual asset create and exposes live pendingUpdates in patch-repo status', async () => {
    // 1. Create a vaulted credential in tenant A
    const credRes = await reqApi('/api/credentials', {
      method: 'POST', 
      body: {
        name: 'E2E Default WinRM Cred',
        protocol: 'Domain User / Password',
        username: 'svc-e2e',
        scope: 'All Managed Endpoints',
        secrets: { password: 'E2eVaultPassword!99' },
      },
    });
    assert.equal(credRes.status, 201);
    const defaultCredId = ((await credRes.json()) as { credentialRef: { id: string } }).credentialRef.id;

    // 2. Manual asset with omitted credentialRefId should auto-bind to the tenant default credential
    const manualRes = await reqApi('/api/assets', {
      method: 'POST', 
      body: { hostname: 'E2E-AUTO-CRED-01', ipAddresses: ['10.200.1.15'], assetType: 'Windows Desktop' },
    });
    assert.equal(manualRes.status, 201);
    const createdAuto = ((await manualRes.json()) as { asset: { id: string; credentialRefId: string | null } }).asset;
    assert.ok(createdAuto.credentialRefId, 'Expected manual asset to auto-bind a vaulted credential');

    // Explicit null opts out cleanly
    const optOutRes = await reqApi('/api/assets', {
      method: 'POST', 
      body: { hostname: 'E2E-NO-CRED-01', ipAddresses: ['10.200.1.16'], assetType: 'Windows Desktop', credentialRefId: null },
    });
    assert.equal(optOutRes.status, 201);
    const createdOptOut = ((await optOutRes.json()) as { asset: { id: string; credentialRefId: string | null } }).asset;
    assert.equal(createdOptOut.credentialRefId, null);

    // 3. Seed live Windows Update finding on the asset & verify /api/patch-repo/status auto-promotes it
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      const target = db.assets.find((a) => a.id === createdAuto.id);
      assert.ok(target);
      target.pendingUpdatesScannedAt = new Date().toISOString();
      target.pendingUpdates = [
        {
          id: 'pu-e2e-kb',
          category: 'OS Patch',
          title: '2026-12 Cumulative Update for Windows (KB5099999)',
          kbId: 'KB5099999',
          source: 'Windows Update',
          rebootRequired: true,
        },
      ];
      contextMod.persistDatabase();
    });

    const repoStatusRes = await reqApi('/api/patch-repo/status');
    assert.equal(repoStatusRes.status, 200);
    const repoStatus = (await repoStatusRes.json()) as {
      requiredPatchManifest: Array<{ externalId: string; updateId: string; affectedAssets: number }>;
    };
    assert.ok(
      repoStatus.requiredPatchManifest.some((m) => m.externalId === 'KB5099999' && m.affectedAssets >= 1),
      'Expected GET /api/patch-repo/status to include promoted live Windows Update KB'
    );

    const wsRes = await reqApi('/api/workspace');
    assert.equal(wsRes.status, 200);
    const ws = (await wsRes.json()) as {
      updates: Array<{ id: string; externalId: string }>;
      assetUpdates: Array<{ assetId: string; updateId: string; status: string }>;
    };
    const kbUpd = ws.updates.find((u) => u.externalId === 'KB5099999');
    assert.ok(kbUpd);
    const kbAu = ws.assetUpdates.find((au) => au.assetId === createdAuto.id && au.updateId === kbUpd.id);
    assert.equal(kbAu?.status, 'Pending');
    assert.ok(defaultCredId);
  });

  it('queues deployments directly without dual-control locks and validates malformed JSON + asyncHandler errors', async () => {
    let targetAssetId = '';
    let targetUpdateId = '';
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      const asset = db.assets[0];
      assert.ok(asset);
      asset.criticality = 'Critical';
      asset.environment = 'Production';
      targetAssetId = asset.id;

      const nonFwUpdate = db.updates.find((u) => u.updateType !== 'Firmware') || db.updates[0];
      assert.ok(nonFwUpdate);
      nonFwUpdate.severity = 'Critical';
      nonFwUpdate.knownExploited = true;
      targetUpdateId = nonFwUpdate.id;

      db.settings.requireCentralRepoOnly = false;
      contextMod.persistDatabase();
    });
    assert.ok(targetAssetId && targetUpdateId);

    const missingReasonRes = await reqApi('/api/deployments', {
      method: 'POST',
      body: {
        name: 'Override Without Justification',
        updateId: targetUpdateId,
        targetAssetIds: [targetAssetId],
        outsideWindowOverride: true,
        overrideReason: 'no',
      },
    });
    assert.equal(missingReasonRes.status, 400);

    const critDeployRes = await reqApi('/api/deployments', {
      method: 'POST',
      body: {
        name: 'Direct Single-Workspace Rollout',
        updateId: targetUpdateId,
        targetAssetIds: [targetAssetId],
        outsideWindowOverride: true,
        overrideReason: 'Emergency out-of-band security mitigation',
      },
    });
    assert.equal(critDeployRes.status, 201);
    const critJson = (await critDeployRes.json()) as {
      deployment: { id: string; status: string };
      approval: { requiredApprovals: number; status: string };
    };
    assert.equal(critJson.deployment.status, 'Queued');
    assert.equal(critJson.approval.requiredApprovals, 1);
    assert.equal(critJson.approval.status, 'Approved');

    // Malformed JSON hits Express error handler inside createApiApp and returns JSON rather than HTML
    const badJsonRes = await reqApi('/api/settings', {
      method: 'PUT',
      rawBody: '{"brokenJson": ',
    });
    assert.equal(badJsonRes.status, 400);
    assert.match(badJsonRes.headers.get('content-type') || '', /application\/json/i);
    const badJsonBody = (await badJsonRes.json()) as { error?: string };
    assert.ok(badJsonBody.error);

    // asyncHandler forwards rejected promises from async handlers directly to Express next(err)
    let forwardedErr: unknown = null;
    const wrapped = middlewareMod.asyncHandler(async () => {
      throw new Error('async-boom');
    });
    wrapped(
      {} as Parameters<typeof wrapped>[0],
      {} as Parameters<typeof wrapped>[1],
      (err?: unknown) => {
        forwardedErr = err;
      }
    );
    await new Promise((r) => setTimeout(r, 10));
    assert.ok(forwardedErr instanceof Error);
    assert.equal((forwardedErr as Error).message, 'async-boom');
  });

  it('validates deployment execute credentials and never leaks inline domain secrets to workspace or audit logs', async () => {
    let depId = '';
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      const dep = db.deployments[0];
      assert.ok(dep);
      dep.status = 'Queued';
      dep.outsideWindowOverride = true;
      dep.overrideReason = 'Test execution credential validation';
      const appr = db.approvals.find((a) => a.deploymentId === dep.id);
      if (appr) appr.status = 'Approved';
      depId = dep.id;
      contextMod.persistDatabase();
    });
    assert.ok(depId);

    const badCredRes = await reqApi(`/api/deployments/${depId}/execute`, {
      method: 'POST', 
      body: { credentialRefId: 'cred-nonexistent' },
    });
    assert.equal(badCredRes.status, 400);
    assert.match(((await badCredRes.json()) as { error?: string }).error || '', /credential/i);

    const halfDomainRes = await reqApi(`/api/deployments/${depId}/execute`, {
      method: 'POST', 
      body: { domainUsername: 'CORP\\deployadmin' },
    });
    assert.equal(halfDomainRes.status, 400);
    assert.match(((await halfDomainRes.json()) as { error?: string }).error || '', /both a domain username and password/i);

    const unsafeUserRes = await reqApi(`/api/deployments/${depId}/execute`, {
      method: 'POST', 
      body: { domainUsername: 'admin;calc.exe', domainPassword: 'ValidPassword#1' },
    });
    assert.equal(unsafeUserRes.status, 400);
    assert.match(((await unsafeUserRes.json()) as { error?: string }).error || '', /Invalid domain username/i);

    const execSecret = 'EphemeralDeploySecret#9988';
    const validExecRes = await reqApi(`/api/deployments/${depId}/execute`, {
      method: 'POST', 
      body: { domainUsername: 'CORP\\deployadmin', domainPassword: execSecret },
    });
    // In Linux container test, target execution proceeds past credential validation (either dispatches/succeeds or reports target/connector status, never 400 on cred validation)
    const validExecText = await validExecRes.text();
    assert.doesNotMatch(validExecText, /Provide both a domain username and password|Invalid domain username|Selected credential profile was not found/i);
    assert.equal(validExecText.includes(execSecret), false, 'Execution response must never echo ephemeral password');

    const wsText = await (await reqApi('/api/workspace')).text();
    assert.equal(wsText.includes(execSecret), false, 'Workspace payload must never contain ephemeral password');
    assert.equal(wsText.includes('ephemeral-domain'), false, 'Workspace must never persist synthetic ephemeral credential ids');
  });

  it('blocks all scanning and task endpoints with HTTP 400 CREDENTIALS_REQUIRED when credentials are empty', async () => {
    let emptyAssetId = '';
    let savedCreds: ReturnType<typeof contextMod.getDatabase>['credentialRefs'] = [];
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      savedCreds = db.credentialRefs;
      db.credentialRefs = [];
      const existing = db.assets[0];
      if (existing) {
        emptyAssetId = existing.id;
      } else {
        emptyAssetId = 'ast-empty-cred-1';
        db.assets.push(makeAsset({ id: emptyAssetId, hostname: 'EMPTY-CRED-HOST', ipAddresses: ['10.90.0.10'] }));
      }
      contextMod.persistDatabase();
    });

    try {
      const checks: Array<[string, string, unknown]> = [
        ['POST', '/api/assets/discover-local', {}],
        ['POST', '/api/assets/discover', { assetIds: [emptyAssetId] }],
        ['POST', '/api/assets/domain-scan', { mode: 'subnet', cidr: '127.0.0.1/32' }],
        ['POST', '/api/assets/domain-scan/jobs', { mode: 'subnet', cidr: '127.0.0.1/32' }],
        ['POST', '/api/assets/auto-discovery/run', { cidrOverride: '127.0.0.1/32' }],
        ['POST', '/api/patch-repo/scan', {}],
        ['POST', '/api/patch-repo/collect', {}],
        ['POST', '/api/patch-repo/stage-file', { filename: 'x.msu', contentBase64: Buffer.from('abc').toString('base64') }],
        ['POST', '/api/patch-repo/collect-url', { url: 'https://example.com/p.msu' }],
        ['POST', '/api/backups/capture', { assetIds: [emptyAssetId] }],
        ['POST', '/api/deployments/dep-any/execute', {}],
        ['POST', '/api/deployments/dep-any/reboot-verify', {}],
        ['POST', '/api/deployments/dep-any/rollback', {}],
      ];

      for (const [method, url, body] of checks) {
        const res = await reqApi(url, { method, body });
        assert.equal(res.status, 400, `${method} ${url} should return 400 when credentials are empty`);
        const json = (await res.json()) as { code?: string; error?: string };
        assert.equal(json.code, 'CREDENTIALS_REQUIRED', `${method} ${url} should return CREDENTIALS_REQUIRED`);
        assert.match(json.error || '', /No credentials are configured/i);
      }

      // Threat Check feed sync must work without endpoint credentials.
      const syncRes = await reqApi('/api/updates/sync-feeds', { method: 'POST', body: {} });
      assert.equal(syncRes.status, 200, 'POST /api/updates/sync-feeds should succeed without vault credentials');

      // Credentialed scan scopes still require credentials when vault is empty
      for (const scope of ['all', 'hardware', 'software', 'pending_updates']) {
        const gatedRes = await reqApi('/api/assets/discover', {
          method: 'POST',
          body: { assetIds: [emptyAssetId], scanScope: scope },
        });
        assert.equal(gatedRes.status, 400, `scanScope=${scope} should require credentials`);
        const gatedJson = (await gatedRes.json()) as { code?: string };
        assert.equal(gatedJson.code, 'CREDENTIALS_REQUIRED');
      }

      // Credential-free scan scopes (compliance, reachability) succeed without credentials
      const compRes = await reqApi('/api/assets/discover', {
        method: 'POST',
        body: { assetIds: [emptyAssetId], scanScope: 'compliance' },
      });
      assert.equal(compRes.status, 200);
      const compJson = (await compRes.json()) as { discoveredCount: number; unreachableCount: number; matchedPairs: number };
      assert.equal(compJson.discoveredCount, 1);
      assert.equal(compJson.unreachableCount, 0);
      assert.equal(typeof compJson.matchedPairs, 'number');

      const reachRes = await reqApi('/api/assets/discover', {
        method: 'POST',
        body: { assetIds: [emptyAssetId], scanScope: 'reachability' },
      });
      assert.equal(reachRes.status, 200);
      const reachJson = (await reachRes.json()) as { discoveredCount: number; unreachableCount: number; stopped: boolean };
      assert.equal(reachJson.stopped, false);
      assert.equal(reachJson.discoveredCount + reachJson.unreachableCount, 1);
    } finally {
      storageMod.runInTenantContext(tenantAId, () => {
        contextMod.getDatabase().credentialRefs = savedCreds;
        contextMod.persistDatabase();
      });
    }
  });

  it('validates asset enums, caps CSV import batches, and enforces rate limiter', async () => {

    // Invalid assetType, environment, and criticality rejected with 400
    assert.equal(
      (await reqApi('/api/assets', {
        method: 'POST', 
        body: { hostname: 'BAD-ENUM-1', ipAddresses: ['10.50.0.1'], assetType: 'Quantum Toaster' },
      })).status,
      400
    );
    assert.equal(
      (await reqApi('/api/assets', {
        method: 'POST', 
        body: { hostname: 'BAD-ENUM-2', ipAddresses: ['10.50.0.2'], assetType: 'Windows Desktop', environment: 'Mars' },
      })).status,
      400
    );
    assert.equal(
      (await reqApi('/api/assets', {
        method: 'POST', 
        body: { hostname: 'BAD-ENUM-3', ipAddresses: ['10.50.0.3'], assetType: 'Windows Desktop', criticality: 'Extreme' },
      })).status,
      400
    );

    // Oversized CSV import batch (> 5000 rows) rejected with 400
    const oversizedRows = Array.from({ length: 5001 }, (_, i) => ({
      hostname: `HOST-${i}`,
      ip: `10.99.${Math.floor(i / 250)}.${(i % 250) + 1}`,
      assetType: 'Windows Desktop',
    }));
    const csvRes = await reqApi('/api/assets/import-csv', {
      method: 'POST', 
      body: { rows: oversizedRows },
    });
    assert.equal(csvRes.status, 400);
    assert.match(((await csvRes.json()) as { error?: string }).error || '', /5,000/);

    // Verify backup preview rate limiter caps brute-force attempts at 20 per window
    const rateKey = `backup-preview-test-${Date.now()}`;
    let allowed = 0;
    for (let i = 0; i < 25; i++) {
      if (middlewareMod.checkAuthRateLimit(rateKey, 20, 15 * 60_000)) allowed++;
    }
    assert.equal(allowed, 20, 'Backup preview rate limiter must block attempts past 20');
  });

  it('blocks cloud metadata SSRF, IPv6 SSRF variants, invalid update enums, and handles quarantine deletion', async () => {
    // 1. Quarantine deletion routes properly to DELETE /api/patch-repo/quarantine/:id
    let qId = '';
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      const repoDir = patchRepoMod.ensurePatchRepoDir(db.settings.localPatchRepoPath, tenantAId);
      const qSrc = path.join(repoDir, 'corrupt-audit-patch.msu');
      fs.writeFileSync(qSrc, Buffer.from('bad-bytes'));
      const entry = patchRepoMod.quarantinePatchFile(db, repoDir, qSrc, {
        updateId: null,
        externalId: 'KB-AUDIT-Q1',
        filename: 'corrupt-audit-patch.msu',
        expectedSha256: '0'.repeat(64),
        actualSha256: '1'.repeat(64),
        reason: 'Audit route verification',
        attempts: 1,
        terminalFailure: true,
      });
      qId = entry.id;
      contextMod.persistDatabase();
    });
    assert.ok(qId);
    const delQuarRes = await reqApi(`/api/patch-repo/quarantine/${encodeURIComponent(qId)}`, {
      method: 'DELETE', 
    });
    assert.equal(delQuarRes.status, 200);
    assert.equal(((await delQuarRes.json()) as { ok: boolean }).ok, true);

    // 2. Metadata SSRF blocked across asset create, CSV import, credential test (by assetId), and NetworkProbeAdapter.captureBackup
    for (const badHost of ['169.254.169.254', 'metadata.google.internal', 'fd00:ec2::254', '[::ffff:169.254.169.254]']) {
      assert.equal(
        (await reqApi('/api/assets', {
          method: 'POST', 
          body: { hostname: `ssrf-test`, ipAddresses: [badHost], assetType: 'Firewall' },
        })).status,
        400,
        `POST /api/assets must block ${badHost}`
      );
      assert.equal(
        (await reqApi('/api/assets/import-csv', {
          method: 'POST', 
          body: { rows: [{ hostname: badHost, ip: '10.1.2.3', assetType: 'Firewall' }] },
        })).status,
        400,
        `POST /api/assets/import-csv must block ${badHost}`
      );
    }

    let ssrfCredId = '';
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      ssrfCredId = db.credentialRefs[0]?.id || '';
      db.assets.push(
        makeAsset({
          id: 'ast-ssrf-meta-1',
          hostname: 'legacy-meta',
          ipAddresses: ['169.254.169.254'],
          connectionMethod: 'Vendor REST API',
        })
      );
      contextMod.persistDatabase();
    });
    assert.ok(ssrfCredId);
    assert.equal(
      (await reqApi(`/api/credentials/${encodeURIComponent(ssrfCredId)}/test`, {
        method: 'POST', 
        body: { assetId: 'ast-ssrf-meta-1', port: 80 },
      })).status,
      400
    );

    const { NetworkProbeAdapter } = await import('../server/adapters/networkProbe.ts');
    const netAdapter = new NetworkProbeAdapter();
    // Even if a mock asset points at metadata.google.internal, captureBackup fails host check cleanly
    const capRes = await netAdapter.captureBackup(
      makeAsset({ id: 'ast-cap-meta', hostname: 'metadata.google.internal', ipAddresses: ['169.254.169.254'], connectionMethod: 'Vendor REST API' }),
      'audit'
    );
    assert.equal(capRes.success, false);

    // 3. Expanded IPv6 SSRF variants rejected by validateAndResolveSafeHttpsUrl
    for (const badV6 of [
      'https://[::ffff:a9fe:a9fe]/latest/meta-data/',
      'https://[::ffff:7f00:1]/admin',
      'https://[fe90::1]/',
      'https://[2001:db8::1]/',
      'https://[100::1]/',
      'https://[64:ff9b::169.254.169.254]/',
    ]) {
      await assert.rejects(() => safeHttpsMod.validateAndResolveSafeHttpsUrl(badV6, 'IPv6 SSRF Test'), badV6);
    }

    assert.equal(
      (await reqApi('/api/updates/import', {
        method: 'POST',
        body: { externalId: 'CVE-2026-BADTYPE', title: 'Bad Type', updateType: 'InvalidType' },
      })).status,
      400
    );
    assert.equal(
      (await reqApi('/api/updates/import', {
        method: 'POST',
        body: { externalId: 'CVE-2026-BADSEV', title: 'Bad Sev', updateType: 'OS Patch', severity: 'Mega' },
      })).status,
      400
    );
    assert.equal(
      (await reqApi('/api/updates/import', {
        method: 'POST',
        body: { externalId: 'CVE-2026-BADCVSS', title: 'Bad CVSS', updateType: 'OS Patch', cvssScore: 'NaN' },
      })).status,
      400
    );
  });

  it('persists rate limits and upload concurrency leases across separate Node worker processes via SQLite WAL', async () => {
    const { execFileSync } = await import('node:child_process');
    const guards = await import('../server/security/guards.ts');
    const tsxCli = path.resolve(process.cwd(), 'node_modules', 'tsx', 'dist', 'cli.mjs');
    const sharedDataDir = process.env.PATCHPULSE_DATA_DIR!;

    const runInWorker = (script: string): unknown => {
      const stdout = execFileSync(process.execPath, [tsxCli, '-e', script], {
        cwd: process.cwd(),
        env: { ...process.env, PATCHPULSE_DATA_DIR: sharedDataDir },
        encoding: 'utf8',
      });
      return JSON.parse(stdout.trim());
    };

    const rlKey = `cross-proc-rl-${Date.now()}`;
    const first = guards.checkSharedRateLimit(rlKey, 3, 60_000);
    const second = guards.checkSharedRateLimit(rlKey, 3, 60_000);
    assert.equal(first.backend, 'sqlite');
    assert.equal(first.allowed, true);
    assert.equal(first.remaining, 2);
    assert.equal(second.allowed, true);
    assert.equal(second.remaining, 1);

    // Separate Node process shares the exact same SQLite bucket
    const workerRl = runInWorker(
      `import { checkSharedRateLimit } from './server/security/guards.ts';
       const r3 = checkSharedRateLimit(${JSON.stringify(rlKey)}, 3, 60000);
       const r4 = checkSharedRateLimit(${JSON.stringify(rlKey)}, 3, 60000);
       console.log(JSON.stringify({ r3, r4 }));`
    ) as {
      r3: { allowed: boolean; remaining: number; backend: string };
      r4: { allowed: boolean; retryAfterSeconds: number; backend: string };
    };
    assert.equal(workerRl.r3.backend, 'sqlite');
    assert.equal(workerRl.r3.allowed, true);
    assert.equal(workerRl.r3.remaining, 0);
    assert.equal(workerRl.r4.allowed, false);
    assert.ok(workerRl.r4.retryAfterSeconds >= 1);

    guards.clearSharedRateLimit(rlKey);
    const afterClear = runInWorker(
      `import { checkSharedRateLimit } from './server/security/guards.ts';
       console.log(JSON.stringify(checkSharedRateLimit(${JSON.stringify(rlKey)}, 3, 60000)));`
    ) as { allowed: boolean; remaining: number };
    assert.equal(afterClear.allowed, true);
    assert.equal(afterClear.remaining, 2);
    guards.clearSharedRateLimit(rlKey);

    // Upload concurrency leases are enforced atomically across separate processes
    const scope = `upload-scope-${Date.now()}`;
    const leaseA = guards.acquireUploadLease(scope, 2, 60_000);
    assert.equal(leaseA.acquired, true);
    assert.equal(leaseA.backend, 'sqlite');

    const workerLease = runInWorker(
      `import { acquireUploadLease } from './server/security/guards.ts';
       const l2 = acquireUploadLease(${JSON.stringify(scope)}, 2, 60000);
       const l3 = acquireUploadLease(${JSON.stringify(scope)}, 2, 60000);
       const out = { l2Acquired: l2.acquired, l2Active: l2.activeCount, l3Acquired: l3.acquired, l3Retry: l3.acquired ? 0 : l3.retryAfterSeconds };
       if (l2.acquired) l2.release();
       console.log(JSON.stringify(out));`
    ) as { l2Acquired: boolean; l2Active: number; l3Acquired: boolean; l3Retry: number };
    assert.equal(workerLease.l2Acquired, true);
    assert.equal(workerLease.l2Active, 2);
    assert.equal(workerLease.l3Acquired, false);
    assert.equal(workerLease.l3Retry, 10);

    if (leaseA.acquired) leaseA.release();

    // Expired leases from crashed workers are reclaimed automatically
    const expiredScope = `expired-scope-${Date.now()}`;
    const stale = guards.acquireUploadLease(expiredScope, 1, 1_000);
    assert.equal(stale.acquired, true);
    // Simulate a crashed process whose TTL already passed by inserting an expired timestamp directly
    const { getSqliteDatabase } = await import('../server/storage/sqlite/db.ts');
    const sqliteDb = getSqliteDatabase(sharedDataDir);
    if (stale.acquired) {
      sqliteDb
        .prepare('UPDATE upload_concurrency_leases SET expires_at_ms = ? WHERE lease_id = ?')
        .run(Date.now() - 5_000, stale.leaseId);
    }
    const reclaimed = guards.acquireUploadLease(expiredScope, 1, 60_000);
    assert.equal(reclaimed.acquired, true, 'Expired lease must be reclaimed automatically');
    if (reclaimed.acquired) reclaimed.release();

    // Graceful shutdown cleanup helper removes only the specified PID's leases
    const pidLease = guards.acquireUploadLease(`pid-scope-${Date.now()}`, 2, 60_000);
    assert.equal(pidLease.acquired, true);
    const removed = guards.releaseUploadLeasesForPid(process.pid);
    assert.ok(removed >= 1);

    const diag = guards.getRuntimeGuardDiagnostics();
    assert.equal(diag.rateLimitBackend, 'sqlite');
    assert.equal(diag.uploadGuardBackend, 'sqlite');
    assert.equal(diag.nodeVersion, process.versions.node);
    assert.equal(diag.sqliteStable, diag.nodeMajor >= 24);
  });

  it('enforces production audit hardening across backups, credential URLs, AD OU inputs, SQLite snapshots, and Windows firewall profiles', async () => {
    // 1. Backup endpoints return structured 400/404 instead of 500 on validation/not-found errors & honor enabled toggle
    const badCfgRes = await reqApi('/api/admin/backups/config', {
      method: 'PUT',
      body: { enabled: true, passphrase: 'short' },
    });
    assert.equal(badCfgRes.status, 400);

    const enableCfgRes = await reqApi('/api/admin/backups/config', {
      method: 'PUT',
      body: { enabled: true, passphrase: 'ValidAuditPassphrase!2026', retentionCount: 5 },
    });
    assert.equal(enableCfgRes.status, 200);
    assert.equal(((await enableCfgRes.json()) as { config: { enabled: boolean } }).config.enabled, true);

    const disableCfgRes = await reqApi('/api/admin/backups/config', {
      method: 'PUT',
      body: { enabled: false },
    });
    assert.equal(disableCfgRes.status, 200);
    assert.equal(((await disableCfgRes.json()) as { config: { enabled: boolean } }).config.enabled, false);

    assert.equal((await reqApi('/api/admin/backups/bad..id/download')).status, 400);
    assert.equal((await reqApi('/api/admin/backups/nonexistent-audit.ppbackup/download')).status, 404);
    assert.equal((await reqApi('/api/admin/backups/nonexistent-audit.ppbackup', { method: 'DELETE' })).status, 404);

    // 2. Credential endpoint URL validation blocks embedded userinfo and metadata hosts
    const credHelpers = await import('../server/routes/credentials/helpers.ts');
    assert.throws(() => credHelpers.validateEndpointUrl('https://admin:secret@10.0.0.20/redfish'), /embed credentials/i);
    assert.throws(() => credHelpers.validateEndpointUrl('http://169.254.169.254/latest/meta-data/'), /metadata/i);
    assert.equal(
      (await reqApi('/api/credentials', {
        method: 'POST',
        body: {
          name: 'Bad Embedded Cred URL',
          protocol: 'Vendor REST API',
          endpointUrl: 'https://user:pass@switch.corp.local/api',
          secrets: { bearerToken: 'tok-1234567890' },
        },
      })).status,
      400
    );

    // 3. Asset create & CSV import enforce strict hostname character/SSRF checks
    for (const badHostname of ['evil host', 'bad;whoami', 'bad/path']) {
      assert.equal(
        (await reqApi('/api/assets', {
          method: 'POST',
          body: { hostname: badHostname, ipAddresses: ['10.20.30.40'], assetType: 'Windows Server' },
        })).status,
        400
      );
      assert.equal(
        (await reqApi('/api/assets/import-csv', {
          method: 'POST',
          body: { rows: [{ hostname: badHostname, ip: '10.20.30.40', assetType: 'Windows Server' }] },
        })).status,
        400
      );
    }

    // 4. AD LDAP query blocks unsafe OU filter characters
    const { queryActiveDirectoryComputers } = await import('../server/domain-scan/adLdap.ts');
    for (const badOu of ['OU=Servers;whoami', '-bOU=Evil', 'OU=Bad/Path']) {
      await assert.rejects(
        () => queryActiveDirectoryComputers('corp.example.com', badOu, 10, false),
        /OU filter contains invalid/i
      );
    }

    // 5. SQLite snapshot helper blocks null bytes & symlink destinations
    const { createSqliteSnapshotFile } = await import('../server/storage/sqlite/db.ts');
    assert.throws(() => createSqliteSnapshotFile(process.env.PATCHPULSE_DATA_DIR!, 'bad\0.sqlite'), /Invalid SQLite snapshot/);
    const symSnap = path.join(os.tmpdir(), `pp-snap-sym-${Date.now()}.sqlite`);
    try {
      fs.symlinkSync(path.join(os.tmpdir(), 'nonexistent-target.sqlite'), symSnap);
      assert.throws(() => createSqliteSnapshotFile(process.env.PATCHPULSE_DATA_DIR!, symSnap), /symlink/i);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'EPERM') throw err;
    } finally {
      try { fs.rmSync(symSnap, { force: true }); } catch {}
    }

    // 6. Windows firewall rules restrict TCP 3000 to Domain & Private profiles
    const repoRoot = path.resolve(import.meta.dirname, '..');
    assert.ok(fs.readFileSync(path.join(repoRoot, 'install.bat'), 'utf8').includes('profile=domain,private'));
    assert.ok(fs.readFileSync(path.join(repoRoot, 'scripts', 'windows-service.ps1'), 'utf8').includes('profile=domain,private'));
  });
});


