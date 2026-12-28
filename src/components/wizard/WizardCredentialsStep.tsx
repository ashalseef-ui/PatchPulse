import { AlertCircle, CheckCircle2, KeyRound, PlugZap } from 'lucide-react';
import { useMemo, useState } from 'react';
import { getProtocolDefinition } from '../../../shared/credentials.ts';
import type { CredentialProtocol } from '../../../shared/types/index.ts';
import { api, type WorkspacePayload } from '../../api.ts';
import { WIZARD_PROTOCOLS } from './wizardStepsMeta.ts';

export function WizardCredentialsStep({
  workspace,
  isAdmin,
  canOperate,
  onRefreshWorkspace,
  onNotify,
  onInlineError,
}: {
  workspace: WorkspacePayload;
  isAdmin: boolean;
  canOperate: boolean;
  onRefreshWorkspace: () => Promise<void>;
  onNotify: (message: string, isError?: boolean) => void;
  onInlineError: (err: string | null) => void;
}) {
  const [credName, setCredName] = useState('');
  const credProtocol: CredentialProtocol = WIZARD_PROTOCOLS[0];
  const [credUsername, setCredUsername] = useState('');
  const [credPassword, setCredPassword] = useState('');
  const [savingCred, setSavingCred] = useState(false);
  const [credSavedMsg, setCredSavedMsg] = useState<string | null>(null);
  const [testCredId, setTestCredId] = useState<string>(() => workspace.credentialRefs[0]?.id || '');
  const [testHost, setTestHost] = useState('');
  const [testPort, setTestPort] = useState('');
  const [testingCred, setTestingCred] = useState(false);
  const [credTestResult, setCredTestResult] = useState<{
    ok: boolean;
    headline: string;
    target?: string;
    port?: number;
    transport?: 'TCP' | 'UDP';
    latencyMs?: number;
    detail?: string;
  } | null>(null);

  const protocolDef = useMemo(() => getProtocolDefinition(credProtocol), [credProtocol]);

  const effectiveTestCredId = useMemo(() => {
    if (testCredId && workspace.credentialRefs.some((c) => c.id === testCredId)) return testCredId;
    return workspace.credentialRefs[0]?.id || '';
  }, [testCredId, workspace.credentialRefs]);

  const selectedTestCred = useMemo(
    () => workspace.credentialRefs.find((c) => c.id === effectiveTestCredId) || null,
    [workspace.credentialRefs, effectiveTestCredId]
  );

  const selectedTestPortPlaceholder = useMemo(() => {
    if (!selectedTestCred) return 'Auto';
    const def = getProtocolDefinition(selectedTestCred.protocol);
    const defaultPort =
      selectedTestCred.port ??
      (selectedTestCred.useTls && def.tlsPort ? def.tlsPort : def.defaultPort);
    return defaultPort ? String(defaultPort) : 'Auto';
  }, [selectedTestCred]);

  const handleCreateCredential = async () => {
    onInlineError(null);
    setCredSavedMsg(null);
    if (!credName.trim()) {
      onInlineError('Enter a clear label for this credential (e.g., Corp Domain Scan).');
      return;
    }
    if (!credUsername.trim()) {
      onInlineError('Enter a username for this credential.');
      return;
    }
    if (!credPassword) {
      onInlineError('Enter a password or passphrase to vault.');
      return;
    }
    setSavingCred(true);
    try {
      const isSnmp = credProtocol === 'SNMPv3';
      const created = await api.createCredentialRef({
        name: credName.trim(),
        protocol: credProtocol,
        username: credUsername.trim(),
        scope: 'All Managed Endpoints',
        rotationIntervalDays: 90,
        secrets: isSnmp
          ? { authPassphrase: credPassword, privPassphrase: credPassword }
          : { password: credPassword },
        ...(isSnmp
          ? { snmpConfig: { securityLevel: 'authPriv', authProtocol: 'SHA-256', privProtocol: 'AES-128' } }
          : {}),
      });
      setCredName('');
      setCredUsername('');
      setCredPassword('');
      setTestCredId(created.credentialRef.id);
      setCredTestResult(null);
      await onRefreshWorkspace();
      setCredSavedMsg(
        'Credential encrypted and saved. It will be used automatically for scans and rollouts.'
      );
      onNotify('Saved encrypted credential for scans and rollouts.');
    } catch (err) {
      onInlineError(err instanceof Error ? err.message : 'Failed to store credential.');
    } finally {
      setSavingCred(false);
    }
  };

  const handleTestCredential = async () => {
    onInlineError(null);
    setCredTestResult(null);
    if (!effectiveTestCredId) {
      onInlineError('Save or select a vaulted credential before testing a target host.');
      return;
    }
    const trimmedHost = testHost.trim();
    if (!trimmedHost) {
      onInlineError('Enter a target IP address or PC name to test connectivity.');
      return;
    }
    let parsedPort: number | undefined;
    const trimmedPort = testPort.trim();
    if (trimmedPort) {
      const n = Number(trimmedPort);
      if (!Number.isInteger(n) || n < 1 || n > 65535) {
        onInlineError('Port must be a whole number between 1 and 65535.');
        return;
      }
      parsedPort = n;
    }
    setTestingCred(true);
    try {
      const res = await api.testCredentialRef(effectiveTestCredId, {
        targetHost: trimmedHost,
        ...(parsedPort !== undefined ? { port: parsedPort } : {}),
      });
      const probe = res.transportProbe;
      if (probe?.tested) {
        const reachable = Boolean(probe.reachable);
        setCredTestResult({
          ok: res.ok && reachable,
          headline: reachable
            ? `Vault verified and ${probe.target} is reachable`
            : `Vault verified, but ${probe.target} did not respond`,
          target: probe.target,
          port: probe.port,
          transport: probe.transport,
          latencyMs: probe.latencyMs,
          detail: probe.detail,
        });
        onNotify(
          reachable
            ? `Target ${probe.target}:${probe.port} reachable (${probe.latencyMs ?? 0}ms).`
            : `Target ${probe.target}:${probe.port} unreachable.`,
          !reachable
        );
      } else {
        setCredTestResult({
          ok: res.ok,
          headline: res.ok
            ? `Vault secret verified (${res.byteLength} bytes, key v${res.keyVersion})`
            : 'Credential verification failed',
        });
      }
      await onRefreshWorkspace();
    } catch (err) {
      setCredTestResult({
        ok: false,
        headline: 'Credential test failed',
        detail: err instanceof Error ? err.message : 'Credential test failed.',
      });
    } finally {
      setTestingCred(false);
    }
  };

  return (
    <div className="space-y-2.5">
      {/* Compact status header */}
      <div className="flex items-center gap-2 text-xs text-slate-700">
        <KeyRound className="w-3.5 h-3.5 text-blue-700 shrink-0" />
        <span className="font-semibold tabular-nums">
          {workspace.credentialRefs.length} saved
        </span>
        <span className="text-[11px] text-slate-500">· Encrypted at rest</span>
      </div>

      {credSavedMsg && (
        <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-[11px] text-emerald-900 flex items-center gap-2">
          <CheckCircle2 className="w-3.5 h-3.5 shrink-0 text-emerald-700" />
          <span>{credSavedMsg}</span>
        </div>
      )}

      {/* Compact saved credentials list */}
      {workspace.credentialRefs.length > 0 && (
        <div className="rounded-lg border border-slate-200 divide-y divide-slate-100 max-h-24 overflow-y-auto bg-white">
          {workspace.credentialRefs.map((c) => (
            <div
              key={c.id}
              className="px-3 py-1.5 flex flex-wrap sm:flex-nowrap items-center justify-between gap-x-3 gap-y-0.5 text-[11px]"
            >
              <div className="min-w-0 truncate">
                <span className="font-medium text-slate-900">{c.name}</span>
                <span className="text-slate-400 mx-1.5">·</span>
                <span className="text-slate-500">{c.protocol}</span>
              </div>
              <div className="flex items-center gap-2.5 shrink-0 text-slate-500">
                <span className="text-emerald-700 font-medium">Auto-applied</span>
                <span className="font-mono truncate max-w-[140px]">{c.username || c.scope}</span>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Systematic Add Credential form */}
      {isAdmin ? (
        <div className="rounded-lg border border-slate-200 bg-slate-50/60 p-3 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-semibold text-slate-800">
              Add scanning credential
            </span>
            <span className="text-[10px] text-slate-500">AES-256-GCM encrypted</span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <div>
              <label className="block text-[10px] font-medium text-slate-600 mb-0.5">Label</label>
              <input
                type="text"
                value={credName}
                onChange={(e) => setCredName(e.target.value)}
                placeholder="e.g. Corp Windows Scan"
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
              />
            </div>
            <div>
              <label className="block text-[10px] font-medium text-slate-600 mb-0.5">
                Connection Type
              </label>
              <div className="w-full rounded border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-medium text-slate-800">
                {credProtocol}
              </div>
            </div>
            <div>
              <label className="block text-[10px] font-medium text-slate-600 mb-0.5">
                {protocolDef.usernameLabel || 'Username'}
              </label>
              <input
                type="text"
                value={credUsername}
                onChange={(e) => setCredUsername(e.target.value)}
                placeholder={protocolDef.usernamePlaceholder || 'svc-patch'}
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono"
              />
            </div>
            <div>
              <label className="block text-[10px] font-medium text-slate-600 mb-0.5">
                Password / Passphrase
              </label>
              <input
                type="password"
                value={credPassword}
                onChange={(e) => setCredPassword(e.target.value)}
                placeholder="Vaulted secret"
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-slate-200/70">
            <span className="text-[11px] text-slate-500">
              Saved credentials are used automatically for matching scans and rollouts.
            </span>
            <button
              type="button"
              disabled={savingCred}
              onClick={handleCreateCredential}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-slate-900 text-white text-xs font-medium hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap ml-auto"
            >
              <KeyRound className="w-3.5 h-3.5" />
              <span>{savingCred ? 'Vaulting…' : 'Save to Vault'}</span>
            </button>
          </div>
        </div>
      ) : (
        <p className="text-[11px] text-slate-600 bg-slate-50 border border-slate-200 rounded-lg px-3 py-2">
          Administrator access is required to add credentials. You can test saved credentials below or click Continue.
        </p>
      )}

      {/* Compact target test panel */}
      {canOperate && workspace.credentialRefs.length > 0 && (
        <div className="rounded-lg border border-slate-200 bg-white p-3 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <div className="text-[11px] font-semibold text-slate-800 flex items-center gap-1.5">
              <PlugZap className="w-3.5 h-3.5 text-blue-700" />
              <span>Test against IP / PC name</span>
            </div>
            {selectedTestCred && (
              <span className="text-[10px] text-slate-500 truncate">{selectedTestCred.protocol}</span>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-12 gap-2 items-center">
            <select
              id="wizard-test-cred"
              aria-label="Credential to test"
              value={effectiveTestCredId}
              onChange={(e) => {
                setTestCredId(e.target.value);
                setCredTestResult(null);
              }}
              className="sm:col-span-4 rounded border border-slate-300 bg-white px-2 py-1.5 text-xs"
            >
              {workspace.credentialRefs.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.protocol})
                </option>
              ))}
            </select>
            <input
              id="wizard-test-host"
              aria-label="Target IP address or PC name"
              type="text"
              value={testHost}
              onChange={(e) => setTestHost(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !testingCred) {
                  e.preventDefault();
                  void handleTestCredential();
                }
              }}
              placeholder="192.168.1.20 or WS-FIN-01"
              className="sm:col-span-4 rounded border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
            />
            <input
              id="wizard-test-port"
              aria-label="Optional port"
              type="text"
              inputMode="numeric"
              value={testPort}
              onChange={(e) => setTestPort(e.target.value.replace(/[^\d]/g, ''))}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !testingCred) {
                  e.preventDefault();
                  void handleTestCredential();
                }
              }}
              placeholder={`Port (${selectedTestPortPlaceholder})`}
              className="sm:col-span-2 rounded border border-slate-300 px-2 py-1.5 text-xs font-mono tabular-nums"
            />
            <button
              type="button"
              disabled={testingCred || !testHost.trim()}
              onClick={() => void handleTestCredential()}
              className="sm:col-span-2 inline-flex items-center justify-center gap-1 px-3 py-1.5 rounded bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
            >
              <PlugZap className="w-3 h-3 shrink-0" />
              <span>{testingCred ? 'Testing…' : 'Test'}</span>
            </button>
          </div>

          {credTestResult && (
            <div
              role="status"
              className={`rounded border px-3 py-2 flex items-start gap-2 text-[11px] ${
                credTestResult.ok
                  ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
                  : 'border-red-200 bg-red-50 text-red-900'
              }`}
            >
              {credTestResult.ok ? (
                <CheckCircle2 className="w-3.5 h-3.5 shrink-0 mt-0.5 text-emerald-700" />
              ) : (
                <AlertCircle className="w-3.5 h-3.5 shrink-0 mt-0.5 text-red-700" />
              )}
              <div className="min-w-0 flex-1 space-y-0.5">
                <div className="font-medium">{credTestResult.headline}</div>
                {(credTestResult.transport || credTestResult.latencyMs !== undefined || credTestResult.detail) && (
                  <div className="opacity-90 flex flex-wrap items-center gap-x-2 gap-y-0.5">
                    {credTestResult.transport && credTestResult.port && (
                      <span className="font-mono tabular-nums">
                        {credTestResult.transport}/{credTestResult.port}
                      </span>
                    )}
                    {credTestResult.latencyMs !== undefined && (
                      <span className="font-mono tabular-nums">{credTestResult.latencyMs}ms</span>
                    )}
                    {credTestResult.detail && <span>{credTestResult.detail}</span>}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
