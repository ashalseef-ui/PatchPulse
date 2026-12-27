import { Clock, FolderPlus, KeyRound, RefreshCw, ShieldAlert, Square, Trash2 } from 'lucide-react';
import type {
  CredentialRef,
  DiscoveryProfile,
  DomainContextInfo,
  DomainScanJobRecord,
} from '../../../shared/types/index.ts';
import {
  CIDR_SPEED_PRESETS,
  DEFAULT_PORTS_TEXT,
  PORT_PROFILE_PRESETS,
  formatDurationEstimate,
} from './domainScanUtils.ts';
import { useActiveScan } from '../../utils/activityStore.ts';

interface DomainScanConfigPanelProps {
  isDomain: boolean;
  isNonWindows: boolean;
  canOperate: boolean;
  loadingContext: boolean;
  context: DomainContextInfo | null;
  onDetectContext: (notifyOnSuccess: boolean) => void;
  manualDomainOverride: boolean;
  onToggleManualDomain: () => void;
  domainInput: string;
  onDomainInputChange: (v: string) => void;
  ouFilter: string;
  onOuFilterChange: (v: string) => void;
  maxHostsInput: string;
  onMaxHostsInputChange: (v: string) => void;
  adCredentialRefId: string;
  onSelectAdCred: (id: string) => void;
  adCredentials: CredentialRef[];
  selectedAdCred: CredentialRef | null;
  bindUsername: string;
  onBindUsernameChange: (v: string) => void;
  bindPassword: string;
  onBindPasswordChange: (v: string) => void;
  cidrInput: string;
  onCidrInputChange: (v: string) => void;
  portsInput: string;
  onPortsInputChange: (v: string) => void;
  timeoutMs: number;
  onTimeoutMsChange: (v: number) => void;
  concurrency: number;
  onConcurrencyChange: (v: number) => void;
  delayMs: number;
  onDelayMsChange: (v: number) => void;
  portProbeMode: 'parallel' | 'sequential';
  onPortProbeModeChange: (v: 'parallel' | 'sequential') => void;
  probePorts: boolean;
  onProbePortsChange: (v: boolean) => void;
  includeDisabled: boolean;
  onIncludeDisabledChange: (v: boolean) => void;
  windowsOnly: boolean;
  onWindowsOnlyChange: (v: boolean) => void;
  showAdvanced: boolean;
  onToggleAdvanced: () => void;
  activeSpeedPresetId: string | undefined;
  cidrEstimate: { targetCount: number; portCount: number; worstCaseSeconds: number } | null;
  newProfileName: string;
  onNewProfileNameChange: (v: string) => void;
  savingProfile: boolean;
  onSaveProfile: () => void;
  scopedProfiles: DiscoveryProfile[];
  onApplyProfile: (profile: DiscoveryProfile) => void;
  onDeleteProfile: (profile: DiscoveryProfile) => void;
  autoEnrollNewHosts: boolean;
  onAutoEnrollNewHostsChange: (v: boolean) => void;
  scanning: boolean;
  adScanBlocked: boolean;
  onRunScan: () => void;
  onStopScan: () => void;
  activeJobId: string | null;
  activeJobMeta: Omit<DomainScanJobRecord, 'result'> | null;
  elapsedSec: number;
  scanError: string | null;
}

export function DomainScanConfigPanel(p: DomainScanConfigPanelProps) {
  const { activeScan, stoppingScan, stopActiveScan } = useActiveScan();
  const otherScanActive = Boolean(activeScan) && !p.scanning;
  return (
    <section className="rounded-lg border border-slate-200 bg-white p-3 space-y-2 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2 pb-1.5 border-b border-slate-100">
        <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 min-w-0">
          <h3 className="text-xs font-semibold text-slate-900">
            {p.isDomain ? 'Domain Scan Parameters' : 'CIDR Scan Parameters'}
          </h3>
          <span className="text-[11px] text-slate-500">
            {p.isDomain ? 'Blank Max Hosts = all AD computers' : 'Blank Max Hosts = full IP range'}
          </span>
        </div>
        <div className="text-[11px] text-slate-500 font-mono tabular-nums whitespace-nowrap">
          {p.cidrEstimate ? (
            <span className="text-slate-700">
              {p.cidrEstimate.targetCount.toLocaleString()} hosts × {p.cidrEstimate.portCount} ports · ≤{formatDurationEstimate(p.cidrEstimate.worstCaseSeconds)}
            </span>
          ) : (
            <span>
              {p.concurrency}w · {p.timeoutMs}ms · {p.portProbeMode === 'parallel' ? 'par' : 'seq'} · {p.delayMs}ms
            </span>
          )}
        </div>
      </div>

      {p.isDomain ? (
        <div className="space-y-2">
          <div className="grid grid-cols-1 md:grid-cols-12 gap-2 items-end">
            <div className="md:col-span-3">
              <div className="flex items-center justify-between mb-0.5">
                <label className="text-[11px] font-medium text-slate-700">AD Domain</label>
                <div className="flex items-center gap-1.5 text-[10px]">
                  <button
                    type="button"
                    onClick={() => p.onDetectContext(true)}
                    disabled={p.loadingContext}
                    className="text-blue-700 hover:underline disabled:opacity-50"
                  >
                    Re-detect
                  </button>
                  <button
                    type="button"
                    onClick={p.onToggleManualDomain}
                    className="text-slate-500 hover:text-slate-800 hover:underline"
                  >
                    {p.manualDomainOverride ? 'Auto' : 'Custom'}
                  </button>
                </div>
              </div>
              {p.manualDomainOverride ? (
                <input
                  type="text"
                  value={p.domainInput}
                  onChange={(e) => p.onDomainInputChange(e.target.value)}
                  placeholder="corp.example.com"
                  className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
                />
              ) : (
                <div className="w-full rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-mono text-slate-800 truncate">
                  {p.loadingContext
                    ? 'Auto-detecting…'
                    : p.context?.isDomainJoined
                      ? `${p.context.domainOrWorkgroup} (auto)`
                      : 'Auto via RootDSE'}
                </div>
              )}
            </div>

            <div className="md:col-span-3">
              <label className="block text-[11px] font-medium text-slate-700 mb-0.5">
                OU / Base DN Filter
              </label>
              <input
                type="text"
                value={p.ouFilter}
                onChange={(e) => p.onOuFilterChange(e.target.value)}
                placeholder="OU=Workstations (optional)"
                className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              />
            </div>

            <div className="md:col-span-4">
              <div className="flex items-center justify-between gap-2 mb-0.5">
                <label className="text-[11px] font-medium text-slate-700 flex items-center gap-1">
                  <KeyRound className="w-3 h-3 text-blue-700 shrink-0" />
                  <span>Vaulted AD Credential</span>
                </label>
                {p.selectedAdCred && (
                  <span className="text-[10px] font-mono text-slate-500 truncate">
                    {p.selectedAdCred.useTls ? 'LDAPS' : p.selectedAdCred.protocol}
                    {p.selectedAdCred.port ? `:${p.selectedAdCred.port}` : ''}
                  </span>
                )}
              </div>
              <select
                value={p.adCredentialRefId}
                onChange={(e) => p.onSelectAdCred(e.target.value)}
                className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
              >
                <option value="">None — manual bind or Windows session</option>
                {p.adCredentials.map((cred) => (
                  <option key={cred.id} value={cred.id}>
                    {cred.name} ({cred.protocol}
                    {cred.domain ? ` · ${cred.domain}` : ''}
                    {cred.username ? ` · ${cred.username}` : ''}
                    {cred.secretPresent === false ? ' · Missing Secret' : ''})
                  </option>
                ))}
              </select>
            </div>

            <div className="md:col-span-2">
              <label className="block text-[11px] font-medium text-slate-700 mb-0.5">
                Max Hosts
              </label>
              <input
                type="number"
                min={0}
                value={p.maxHostsInput}
                onChange={(e) => p.onMaxHostsInputChange(e.target.value)}
                placeholder="Unlimited"
                className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono tabular-nums"
              />
            </div>
          </div>

          {p.selectedAdCred?.secretPresent === false && (
            <p className="text-[11px] text-amber-700">
              Selected credential has no stored secret. Update or rotate it in Credentials first.
            </p>
          )}
          {p.adCredentials.length === 0 && (
            <p className="text-[11px] text-slate-500">
              No AD / Windows credentials saved yet. Add one under Credentials for vaulted domain scans.
            </p>
          )}

          {!p.isNonWindows && !p.adCredentialRefId && (
            <div className="grid grid-cols-1 md:grid-cols-12 gap-2 pt-1">
              <div className="md:col-span-5">
                <label className="block text-[10px] font-medium text-slate-600 mb-0.5">
                  Ephemeral Bind Username (optional)
                </label>
                <input
                  type="text"
                  autoComplete="off"
                  value={p.bindUsername}
                  onChange={(e) => p.onBindUsernameChange(e.target.value)}
                  placeholder="CORP\readonly-svc (blank = current user)"
                  className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
                />
              </div>
              <div className="md:col-span-7">
                <label className="block text-[10px] font-medium text-slate-600 mb-0.5">
                  Ephemeral Bind Password (memory only, never saved)
                </label>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={p.bindPassword}
                  onChange={(e) => p.onBindPasswordChange(e.target.value)}
                  placeholder="Leave blank for integrated Windows auth"
                  className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
                />
              </div>
            </div>
          )}
        </div>
      ) : (
        <div className="space-y-2">
          <div className="grid grid-cols-1 md:grid-cols-12 gap-2 items-end">
            <div className="md:col-span-4">
              <label className="block text-[11px] font-medium text-slate-700 mb-0.5">
                IPv4 CIDRs / Ranges
              </label>
              <input
                type="text"
                value={p.cidrInput}
                onChange={(e) => p.onCidrInputChange(e.target.value)}
                placeholder="192.168.1.0/24, 10.0.0.1-50"
                className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              />
            </div>

            <div className="md:col-span-3">
              <label className="block text-[11px] font-medium text-slate-700 mb-0.5">
                TCP Ports
              </label>
              <input
                type="text"
                value={p.portsInput}
                onChange={(e) => p.onPortsInputChange(e.target.value)}
                placeholder={DEFAULT_PORTS_TEXT}
                className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              />
            </div>

            <div className="md:col-span-3">
              <label className="text-[11px] font-medium text-slate-700 mb-0.5 flex items-center gap-1">
                <KeyRound className="w-3 h-3 text-blue-700 shrink-0" />
                <span>Assign Credential on Import</span>
              </label>
              <select
                aria-label="Credential to assign on CIDR import"
                value={p.adCredentialRefId}
                onChange={(e) => p.onSelectAdCred(e.target.value)}
                className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
              >
                <option value="">None (leave unassigned)</option>
                {p.adCredentials.map((cred) => (
                  <option key={cred.id} value={cred.id}>
                    {cred.name} ({cred.protocol}
                    {cred.secretPresent === false ? ' · Missing Secret' : ''})
                  </option>
                ))}
              </select>
            </div>

            <div className="md:col-span-2">
              <label className="block text-[11px] font-medium text-slate-700 mb-0.5">
                Max Hosts
              </label>
              <input
                type="number"
                min={0}
                value={p.maxHostsInput}
                onChange={(e) => p.onMaxHostsInputChange(e.target.value)}
                placeholder="Unlimited"
                className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono tabular-nums"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1">
              <span className="text-[10px] font-medium text-slate-500 mr-0.5">Speed:</span>
              {CIDR_SPEED_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  title={preset.hint}
                  onClick={() => {
                    p.onTimeoutMsChange(preset.timeoutMs);
                    p.onConcurrencyChange(preset.concurrency);
                    p.onDelayMsChange(preset.delayMs);
                    p.onPortProbeModeChange(preset.portProbeMode);
                  }}
                  className={`px-2 py-0.5 rounded border text-[11px] font-medium transition-colors ${
                    p.activeSpeedPresetId === preset.id
                      ? 'border-blue-600 bg-blue-50 text-blue-800'
                      : 'border-slate-200 bg-slate-50 text-slate-700 hover:bg-white hover:border-slate-300'
                  }`}
                >
                  {preset.label}
                </button>
              ))}
            </div>
            <div className="flex flex-wrap items-center gap-1">
              <span className="text-[10px] font-medium text-slate-500 mr-0.5">Ports:</span>
              {PORT_PROFILE_PRESETS.map((pp) => (
                <button
                  key={pp.label}
                  type="button"
                  onClick={() => p.onPortsInputChange(pp.ports)}
                  className={`px-2 py-0.5 rounded border text-[11px] transition-colors ${
                    p.portsInput.trim() === pp.ports
                      ? 'border-slate-700 bg-slate-800 text-white'
                      : 'border-slate-200 bg-white text-slate-600 hover:border-slate-400'
                  }`}
                >
                  {pp.label}
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px]">
        <label className="inline-flex items-center gap-1.5 text-slate-800 font-medium cursor-pointer select-none">
          <input
            type="checkbox"
            checked={p.windowsOnly}
            onChange={(e) => p.onWindowsOnlyChange(e.target.checked)}
            className="rounded border-slate-300"
          />
          <span>Windows PCs &amp; Servers only</span>
        </label>
        {p.isDomain ? (
          <>
            <label className="inline-flex items-center gap-1.5 text-slate-700 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={p.includeDisabled}
                onChange={(e) => p.onIncludeDisabledChange(e.target.checked)}
                className="rounded border-slate-300"
              />
              <span>Include disabled AD accounts</span>
            </label>
            <label className="inline-flex items-center gap-1.5 text-slate-700 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={p.probePorts}
                onChange={(e) => p.onProbePortsChange(e.target.checked)}
                className="rounded border-slate-300"
              />
              <span>Verify TCP reachability</span>
            </label>
          </>
        ) : p.canOperate ? (
          <label className="inline-flex items-center gap-1.5 text-slate-700 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={p.autoEnrollNewHosts}
              onChange={(e) => p.onAutoEnrollNewHostsChange(e.target.checked)}
              className="rounded border-slate-300"
            />
            <span>Auto-add new devices</span>
          </label>
        ) : null}
        <button type="button" onClick={p.onToggleAdvanced} className="text-blue-700 hover:underline font-medium">
          {p.showAdvanced
            ? 'Hide Tuning'
            : p.isDomain
              ? 'Ports & Tuning'
              : 'Advanced Tuning'}
        </button>
      </div>

      {p.showAdvanced && (
        <div className="grid grid-cols-2 md:grid-cols-12 gap-2 pt-2 border-t border-slate-100">
          {p.isDomain && (
            <div className="col-span-2 md:col-span-5">
              <label className="block text-[10px] font-medium text-slate-600 mb-0.5">
                TCP Ports (sequential, comma-separated)
              </label>
              <input
                type="text"
                value={p.portsInput}
                onChange={(e) => p.onPortsInputChange(e.target.value)}
                placeholder={DEFAULT_PORTS_TEXT}
                className="w-full rounded-md border border-slate-300 px-2.5 py-1 text-xs font-mono"
              />
            </div>
          )}
          <div className={p.isDomain ? 'md:col-span-2' : 'md:col-span-3'}>
            <label className="block text-[10px] font-medium text-slate-600 mb-0.5">Timeout (ms)</label>
            <input
              type="number"
              min={100}
              max={10000}
              step={50}
              value={p.timeoutMs}
              onChange={(e) =>
                p.onTimeoutMsChange(Math.max(100, Math.min(10000, Number(e.target.value) || (p.isDomain ? 800 : 300))))
              }
              className="w-full rounded-md border border-slate-300 px-2.5 py-1 text-xs font-mono tabular-nums"
            />
          </div>
          <div className={p.isDomain ? 'md:col-span-2' : 'md:col-span-3'}>
            <label className="block text-[10px] font-medium text-slate-600 mb-0.5">Workers (1–64)</label>
            <input
              type="number"
              min={1}
              max={64}
              value={p.concurrency}
              onChange={(e) =>
                p.onConcurrencyChange(Math.max(1, Math.min(64, Number(e.target.value) || (p.isDomain ? 8 : 32))))
              }
              className="w-full rounded-md border border-slate-300 px-2.5 py-1 text-xs font-mono tabular-nums"
            />
          </div>
          <div className="md:col-span-3">
            <label className="block text-[10px] font-medium text-slate-600 mb-0.5">Delay (ms / host)</label>
            <input
              type="number"
              min={0}
              max={5000}
              step={10}
              value={p.delayMs}
              onChange={(e) => p.onDelayMsChange(Math.max(0, Math.min(5000, Number(e.target.value) || 0)))}
              className="w-full rounded-md border border-slate-300 px-2.5 py-1 text-xs font-mono tabular-nums"
            />
          </div>
          {!p.isDomain && (
            <div className="col-span-2 md:col-span-3">
              <label className="block text-[10px] font-medium text-slate-600 mb-0.5">Port Probe Mode</label>
              <select
                value={p.portProbeMode}
                onChange={(e) => p.onPortProbeModeChange(e.target.value === 'sequential' ? 'sequential' : 'parallel')}
                className="w-full rounded-md border border-slate-300 bg-white px-2 py-1 text-xs"
              >
                <option value="parallel">Parallel (fastest)</option>
                <option value="sequential">Sequential (low burst)</option>
              </select>
            </div>
          )}
        </div>
      )}

      <div className="border-t border-slate-100 pt-2 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5 min-w-0">
          {p.canOperate && (
            <>
              <input
                value={p.newProfileName}
                onChange={(e) => p.onNewProfileNameChange(e.target.value)}
                placeholder={p.isDomain ? 'Save domain profile…' : 'Save CIDR profile…'}
                className="rounded-md border border-slate-300 px-2 py-1 text-[11px] w-40"
              />
              <button
                type="button"
                disabled={p.savingProfile || !p.newProfileName.trim()}
                onClick={p.onSaveProfile}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border border-slate-300 bg-white text-slate-700 text-[11px] font-medium hover:bg-slate-50 disabled:opacity-45 whitespace-nowrap"
              >
                <FolderPlus className="w-3 h-3" />
                <span>Save</span>
              </button>
            </>
          )}
          {p.scopedProfiles.map((prof) => (
            <div key={prof.id} className="inline-flex items-center rounded border border-slate-200 bg-slate-50 overflow-hidden text-[11px]">
              <button
                type="button"
                onClick={() => p.onApplyProfile(prof)}
                className="px-2 py-0.5 font-medium text-slate-800 hover:bg-blue-50 hover:text-blue-800 whitespace-nowrap"
                title={
                  p.isDomain
                    ? `Domain: ${prof.request.domain || 'Auto'}${prof.request.ouFilter ? ` · ${prof.request.ouFilter}` : ''}`
                    : `CIDR: ${prof.request.cidr || 'None'}`
                }
              >
                {prof.name}
              </button>
              {p.canOperate && (
                <button
                  type="button"
                  onClick={() => p.onDeleteProfile(prof)}
                  aria-label={`Delete profile ${prof.name}`}
                  className="px-1 py-0.5 text-slate-400 hover:text-red-700 hover:bg-red-50 border-l border-slate-200"
                >
                  <Trash2 className="w-3 h-3" />
                </button>
              )}
            </div>
          ))}
        </div>

        <div className="flex items-center gap-2 ml-auto shrink-0">
          {(p.scanning || otherScanActive) && (
            <button
              type="button"
              disabled={stoppingScan}
              onClick={p.scanning ? p.onStopScan : () => void stopActiveScan()}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-md border border-red-300 bg-red-50 text-red-800 text-xs font-semibold hover:bg-red-100 disabled:opacity-60 whitespace-nowrap"
            >
              <Square className="w-3 h-3 fill-current" />
              <span>{stoppingScan ? 'Stopping…' : 'Stop Scan'}</span>
            </button>
          )}
          <button
            type="button"
            disabled={!p.canOperate || p.scanning || otherScanActive || p.adScanBlocked}
            title={
              otherScanActive && activeScan
                ? `${activeScan.title} is already running. Stop it first or wait for it to finish.`
                : p.adScanBlocked
                  ? p.isNonWindows
                    ? 'Active Directory scanning requires running PatchPulse on a domain-joined Windows host or selecting a vaulted AD credential'
                    : 'Join this host to AD or enter a custom domain name'
                  : undefined
            }
            onClick={p.onRunScan}
            className="inline-flex items-center justify-center gap-1.5 px-3.5 py-1.5 rounded-md bg-blue-700 text-white text-xs font-semibold hover:bg-blue-800 disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${p.scanning || otherScanActive ? 'animate-spin' : ''}`} />
            <span>
              {p.scanning
                ? 'Running…'
                : otherScanActive
                  ? 'Scan Running…'
                  : p.isDomain
                    ? 'Run Domain Scan'
                    : 'Run CIDR Scan'}
            </span>
          </button>
        </div>
      </div>

      {p.scanning && !activeScan && (() => {
        const prog = p.activeJobMeta?.progress;
        const pct = prog && prog.total > 0 ? Math.min(100, Math.round((prog.checked / prog.total) * 100)) : null;
        return (
          <div className="rounded-md border border-blue-200 bg-blue-50 px-3 py-2 text-[11px] text-blue-900 space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <div className="font-semibold flex items-center gap-1.5">
                <RefreshCw className="w-3 h-3 animate-spin text-blue-700" />
                <span>
                  {prog && prog.total > 0
                    ? `${prog.phase === 'ad' ? 'Checking AD hosts' : 'Scanning subnet'}: ${prog.checked.toLocaleString()} / ${prog.total.toLocaleString()} (${pct}%) · ${prog.found.toLocaleString()} found`
                    : p.isDomain
                      ? 'Background domain scan running'
                      : 'Background CIDR scan running'}
                </span>
              </div>
              <span className="font-mono tabular-nums flex items-center gap-1">
                <Clock className="w-3 h-3" />
                {p.elapsedSec}s
              </span>
            </div>
            <div className="h-1.5 w-full rounded bg-blue-100 overflow-hidden">
              {pct !== null ? (
                <div className="h-full bg-blue-600 rounded transition-all duration-300" style={{ width: `${Math.max(2, pct)}%` }} />
              ) : (
                <div className="h-full w-2/5 bg-blue-600 animate-pulse rounded" />
              )}
            </div>
            <div className="text-[10px] text-blue-800">
              Job <span className="font-mono">{p.activeJobId?.slice(0, 12)}</span>
              {p.activeJobMeta?.request.cidr ? <> · <span className="font-mono">{p.activeJobMeta.request.cidr}</span></> : null}
              {' · '}Safe to refresh — results persist automatically.
            </div>
          </div>
        );
      })()}

      {!p.canOperate && (
        <div className="text-[11px] text-amber-800 bg-amber-50 border border-amber-200 rounded px-2.5 py-1.5">
          Administrator or Operator role is required to run discovery scans and import hosts.
        </div>
      )}

      {p.scanError && (
        <div className="text-[11px] text-red-800 bg-red-50 border border-red-200 rounded px-2.5 py-1.5 flex items-start gap-1.5">
          <ShieldAlert className="w-3.5 h-3.5 shrink-0 mt-0.5 text-red-600" />
          <span>{p.scanError}</span>
        </div>
      )}
    </section>
  );
}
