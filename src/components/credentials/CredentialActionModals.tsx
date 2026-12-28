import { CheckCircle2 } from 'lucide-react';
import { useState } from 'react';
import {
  type CredentialSecretFieldKey,
  getProtocolDefinition,
} from '../../../shared/credentials.ts';
import { translateErrorMessage } from '../../../shared/errorHints.ts';
import type { CredentialRef } from '../../../shared/types/index.ts';
import { api, type WorkspacePayload } from '../../api.ts';
import { formatShortDate } from '../ui/StatusBadge.tsx';
import { ModalShell } from '../ui/ModalShell.tsx';

export function RotateCredentialModal({
  target,
  onClose,
  onRefreshWorkspace,
  onNotify,
}: {
  target: CredentialRef;
  onClose: () => void;
  onRefreshWorkspace: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
}) {
  const [secrets, setSecrets] = useState<Partial<Record<CredentialSecretFieldKey, string>>>({});
  const [reason, setReason] = useState('');
  const [rotating, setRotating] = useState(false);

  return (
    <ModalShell
      titleId="rotate-cred-title"
      title={`Rotate Vaulted Secret · ${target.name}`}
      subtitle={`${target.protocol} · Current version v${target.keyVersion ?? 1}`}
      onClose={onClose}
      footer={
        <>
          <button
            type="button"
            onClick={onClose}
            className="px-3.5 py-2 rounded-lg border border-slate-300 bg-white text-slate-700"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={rotating}
            onClick={async () => {
              setRotating(true);
              try {
                const res = await api.rotateCredentialRef(target.id, {
                  secrets,
                  reason: reason.trim() || undefined,
                });
                onClose();
                await onRefreshWorkspace();
                onNotify(
                  `Rotated secret for ${target.name} cleanly (now vault v${res.credentialRef.keyVersion}).`
                );
              } catch (err) {
                onNotify(err instanceof Error ? err.message : 'Secret rotation failed', true);
              } finally {
                setRotating(false);
              }
            }}
            className="px-4 py-2 rounded-lg bg-blue-700 text-white font-semibold hover:bg-blue-800 disabled:opacity-50"
          >
            {rotating ? 'Rotating…' : 'Rotate Vault Secret'}
          </button>
        </>
      }
    >
      {getProtocolDefinition(target.protocol).secretFields.map((field) => (
        <div key={field.key}>
          <label className="block font-medium text-slate-700 mb-1">
            New {field.label} {field.required ? '*' : ''}
          </label>
          {field.multiline ? (
            <textarea
              rows={4}
              autoComplete="off"
              value={secrets[field.key] || ''}
              onChange={(e) => setSecrets((prev) => ({ ...prev, [field.key]: e.target.value }))}
              placeholder={field.placeholder}
              className="w-full rounded-lg border border-slate-300 p-2.5 font-mono text-[11px]"
            />
          ) : (
            <input
              type="password"
              autoComplete="new-password"
              value={secrets[field.key] || ''}
              onChange={(e) => setSecrets((prev) => ({ ...prev, [field.key]: e.target.value }))}
              placeholder={field.placeholder}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
            />
          )}
        </div>
      ))}

      <div>
        <label className="block font-medium text-slate-700 mb-1">Rotation Reason (Audit Log)</label>
        <input
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          placeholder="Scheduled 90-day credential rotation"
          className="w-full rounded-lg border border-slate-300 px-3 py-2"
        />
      </div>
    </ModalShell>
  );
}

export function TestCredentialModal({
  target,
  assets,
  initialAssetId,
  initialPort,
  onClose,
  onRefreshWorkspace,
}: {
  target: CredentialRef;
  assets: WorkspacePayload['assets'];
  initialAssetId: string;
  initialPort: string;
  onClose: () => void;
  onRefreshWorkspace: () => Promise<void>;
}) {
  const [assetId, setAssetId] = useState(initialAssetId);
  const [customHost, setCustomHost] = useState('');
  const [port, setPort] = useState(initialPort);
  const [testing, setTesting] = useState(false);
  const [result, setResult] = useState<{
    ok: boolean;
    message: string;
    detail?: string;
    keyVersion?: number;
    byteLength?: number;
    verifiedAt?: string;
  } | null>(null);

  return (
    <ModalShell
      titleId="test-cred-title"
      title={`Verify & Probe · ${target.name}`}
      subtitle={`Tests server-side AES-256-GCM decryption and optional live ${target.protocol} port handshake.`}
      onClose={onClose}
      footer={
        <>
          <button
            type="button"
            onClick={onClose}
            className="px-3.5 py-2 rounded-lg border border-slate-300 bg-white text-slate-700"
          >
            Close
          </button>
          <button
            type="button"
            disabled={testing}
            onClick={async () => {
              setTesting(true);
              try {
                const res = await api.testCredentialRef(target.id, {
                  assetId: assetId || undefined,
                  targetHost: !assetId && customHost.trim() ? customHost.trim() : undefined,
                  port: port ? Number(port) : undefined,
                });
                setResult({
                  ok: res.ok,
                  message: res.transportProbe?.tested
                    ? res.ok
                      ? 'Vault decrypted and endpoint handshake succeeded'
                      : 'Vault decrypted, but endpoint probe failed'
                    : 'Vault AES-256-GCM integrity verified',
                  detail: res.transportProbe?.detail,
                  keyVersion: res.keyVersion,
                  byteLength: res.byteLength,
                  verifiedAt: res.verifiedAt,
                });
                await onRefreshWorkspace();
              } catch (err) {
                setResult({
                  ok: false,
                  message: err instanceof Error ? err.message : 'Verification failed',
                });
              } finally {
                setTesting(false);
              }
            }}
            className="px-4 py-2 rounded-lg bg-emerald-700 text-white font-semibold hover:bg-emerald-800 disabled:opacity-50"
          >
            {testing ? 'Testing…' : 'Run Verification'}
          </button>
        </>
      }
    >
      <div>
        <label className="block font-medium text-slate-700 mb-1">
          Target Fleet Asset (Optional)
        </label>
        <select
          value={assetId}
          onChange={(e) => setAssetId(e.target.value)}
          className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2"
        >
          <option value="">Vault integrity check only (no network probe)</option>
          {assets.map((a) => (
            <option key={a.id} value={a.id}>
              {a.hostname} ({a.ipAddresses[0] || a.assetType})
            </option>
          ))}
        </select>
      </div>

      {!assetId && (
        <div>
          <label className="block font-medium text-slate-700 mb-1">
            Or Custom Target Host / IP (Optional)
          </label>
          <input
            value={customHost}
            onChange={(e) => setCustomHost(e.target.value)}
            placeholder="e.g. 10.20.1.15 or dc01.corp.local"
            className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
          />
        </div>
      )}

      <div>
        <label className="block font-medium text-slate-700 mb-1">Protocol Port Override</label>
        <input
          type="number"
          min={1}
          max={65535}
          value={port}
          onChange={(e) => setPort(e.target.value)}
          className="w-32 rounded-lg border border-slate-300 px-3 py-2 font-mono tabular-nums"
        />
      </div>

      {result && (() => {
        const hint = !result.ok ? translateErrorMessage(result.detail || result.message) : null;
        return (
          <div
            className={`rounded-lg border p-3 space-y-1 ${
              result.ok
                ? 'border-emerald-200 bg-emerald-50 text-emerald-950'
                : 'border-red-200 bg-red-50 text-red-950'
            }`}
          >
            <div className="font-semibold flex items-center gap-1.5">
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
              <span>{hint?.matched ? hint.summary : result.message}</span>
            </div>
            {hint?.matched && (
              <div className="text-[11px] text-red-900">{hint.suggestion}</div>
            )}
            {result.detail && <div className="font-mono text-[10px] opacity-80 break-words">{result.detail}</div>}
            {result.verifiedAt && (
              <div className="font-mono text-[10px] opacity-80 tabular-nums">
                Vault v{result.keyVersion} · {result.byteLength} bytes decrypted ·{' '}
                {formatShortDate(result.verifiedAt)}
              </div>
            )}
          </div>
        );
      })()}
    </ModalShell>
  );
}
