import { Globe, HardDrive, History, Network, ShieldAlert } from 'lucide-react';
import type { CredentialRef, DiscoveryProfile, GovernanceSettings } from '../../../shared/types/index.ts';
import { DomainScanConfigPanel } from './DomainScanConfigPanel.tsx';
import { DomainScanResultsTable } from './DomainScanResultsTable.tsx';
import { useDomainScanController } from './useDomainScanController.ts';

export function DomainScanView({
  kind,
  canOperate,
  initialProfiles = [],
  credentialRefs = [],
  settings,
  refreshKey = 0,
  onImported,
  onRefreshWorkspace,
  onNotify,
  onOpenAssets,
  onSwitchToCidr,
  onPromptAddCredentials,
}: {
  kind: 'ad' | 'subnet';
  canOperate: boolean;
  initialProfiles?: DiscoveryProfile[];
  credentialRefs?: CredentialRef[];
  settings?: GovernanceSettings;
  refreshKey?: number;
  onImported: () => Promise<void>;
  onRefreshWorkspace?: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
  onOpenAssets: () => void;
  onSwitchToCidr?: () => void;
  onPromptAddCredentials?: (actionTitle?: string, targetLabel?: string) => Promise<boolean>;
}) {
  const c = useDomainScanController({
    kind,
    initialProfiles,
    credentialRefs,
    defaultAutoEnrollNewHosts: Boolean(settings?.autoImportDiscoveredHosts),
    refreshKey,
    onImported,
    onRefreshWorkspace,
    onNotify,
    onOpenAssets,
    onPromptAddCredentials,
  });

  return (
    <div className="space-y-2">
      <div className="rounded-lg border border-slate-200 bg-white px-3 py-2 flex flex-col lg:flex-row lg:items-center justify-between gap-2">
        <div className="min-w-0 space-y-0.5">
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
            <h2 className="font-display text-base font-bold text-slate-900 flex items-center gap-1.5 whitespace-nowrap">
              {c.isDomain ? <Globe className="w-4 h-4 text-blue-700 shrink-0" /> : <Network className="w-4 h-4 text-blue-700 shrink-0" />}
              <span>{c.isDomain ? 'Active Directory Domain Scan' : 'CIDR & Network Subnet Scan'}</span>
            </h2>
            <span className="hidden sm:inline text-slate-300" aria-hidden="true">|</span>
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[11px] text-slate-600">
              <span>
                <span className="text-slate-400">Host:</span>{' '}
                <span className="font-mono font-medium text-slate-800">
                  {c.loadingContext ? '…' : c.context?.platform || 'Unknown'}
                </span>
              </span>
              {c.isDomain ? (
                <>
                  <span>
                    <span className="text-slate-400">Domain:</span>{' '}
                    <span className="font-medium text-slate-800">
                      {c.loadingContext ? '…' : c.context?.domainOrWorkgroup || 'Not detected'}
                    </span>
                  </span>
                  <span className={`font-semibold ${c.context?.adAvailable ? 'text-emerald-700' : 'text-amber-700'}`}>
                    {c.loadingContext ? 'Checking…' : c.context?.adAvailable ? 'AD-Joined' : 'Not AD-Joined'}
                  </span>
                </>
              ) : (
                <>
                  <span className="text-slate-400">Subnets:</span>
                  {c.loadingContext ? (
                    <span className="font-mono text-slate-500">Detecting…</span>
                  ) : c.context?.suggestedCidrs?.length ? (
                    c.context.suggestedCidrs.map((cidr) => (
                      <button
                        key={cidr}
                        type="button"
                        onClick={() =>
                          c.setCidrInput((prev) => {
                            const existing = prev.split(',').map((s) => s.trim()).filter(Boolean);
                            return existing.includes(cidr) ? prev : [...existing, cidr].join(', ');
                          })
                        }
                        className="font-mono text-[10px] px-1.5 py-0.5 rounded border border-slate-200 bg-slate-50 text-slate-800 hover:border-blue-400 hover:bg-blue-50 hover:text-blue-800"
                      >
                        + {cidr}
                      </button>
                    ))
                  ) : (
                    <span className="text-slate-500">None detected</span>
                  )}
                  <button
                    type="button"
                    onClick={() => c.detectContext(true)}
                    disabled={c.loadingContext}
                    className="text-blue-700 hover:underline disabled:opacity-50"
                  >
                    Re-detect
                  </button>
                </>
              )}
            </div>
          </div>
          <p className="text-[11px] text-slate-500 truncate">
            {c.isDomain
              ? 'Read-only paged LDAP/RootDSE lookup (no RSAT required). Filter by OU or include disabled accounts.'
              : 'Read-only IPv4 discovery across CIDRs, IP ranges, or host addresses on selected TCP ports.'}
          </p>
        </div>
        <button
          onClick={onOpenAssets}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-slate-300 bg-white text-[11px] font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0 self-start lg:self-center"
        >
          <HardDrive className="w-3.5 h-3.5 text-slate-500" />
          <span>View Assets</span>
        </button>
      </div>

      {c.adUnavailableHere && !c.canQueryWithVaultFromNonWindows && (
        <div className="rounded-lg border border-amber-200 bg-amber-50/70 px-3 py-2 text-[11px] text-amber-950 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-start gap-2 min-w-0">
            <ShieldAlert className="w-3.5 h-3.5 shrink-0 mt-0.5 text-amber-600" />
            <span>
              {c.isNonWindows ? (
                <>Host runs <span className="font-mono">{c.context?.platform}</span> (not AD-joined). Select a vaulted <span className="font-semibold">AD / LDAP Bind</span> credential (requires <span className="font-mono">ldapsearch</span>) or run on a domain-joined Windows host.</>
              ) : (
                <>Not joined to AD. Select a vaulted AD credential or enter a <span className="font-semibold">Custom</span> domain with LDAP access.</>
              )}
            </span>
          </div>
          {onSwitchToCidr && (
            <button type="button" onClick={onSwitchToCidr} className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-amber-300 bg-white text-[11px] font-medium text-amber-900 hover:bg-amber-100 whitespace-nowrap shrink-0 self-start sm:self-center">
              <Network className="w-3 h-3" />
              <span>Switch to CIDR Scan</span>
            </button>
          )}
        </div>
      )}

      <DomainScanConfigPanel
        isDomain={c.isDomain}
        isNonWindows={c.isNonWindows}
        canOperate={canOperate}
        loadingContext={c.loadingContext}
        context={c.context}
        onDetectContext={c.detectContext}
        manualDomainOverride={c.manualDomainOverride}
        onToggleManualDomain={() => {
          c.setManualDomainOverride((v) => !v);
          if (c.manualDomainOverride) c.setDomainInput('');
        }}
        domainInput={c.domainInput}
        onDomainInputChange={c.setDomainInput}
        ouFilter={c.ouFilter}
        onOuFilterChange={c.setOuFilter}
        maxHostsInput={c.maxHostsInput}
        onMaxHostsInputChange={c.setMaxHostsInput}
        adCredentialRefId={c.adCredentialRefId}
        onSelectAdCred={(id) => {
          c.hasManuallyChosenAdCred.current = true;
          c.setAdCredentialRefId(id);
        }}
        adCredentials={c.adCredentials}
        selectedAdCred={c.selectedAdCred}
        bindUsername={c.bindUsername}
        onBindUsernameChange={c.setBindUsername}
        bindPassword={c.bindPassword}
        onBindPasswordChange={c.setBindPassword}
        cidrInput={c.cidrInput}
        onCidrInputChange={c.setCidrInput}
        portsInput={c.portsInput}
        onPortsInputChange={c.setPortsInput}
        timeoutMs={c.timeoutMs}
        onTimeoutMsChange={c.setTimeoutMs}
        concurrency={c.concurrency}
        onConcurrencyChange={c.setConcurrency}
        delayMs={c.delayMs}
        onDelayMsChange={c.setDelayMs}
        portProbeMode={c.portProbeMode}
        onPortProbeModeChange={c.setPortProbeMode}
        probePorts={c.probePorts}
        onProbePortsChange={c.setProbePorts}
        includeDisabled={c.includeDisabled}
        onIncludeDisabledChange={c.setIncludeDisabled}
        windowsOnly={c.windowsOnly}
        onWindowsOnlyChange={c.setWindowsOnly}
        showAdvanced={c.showAdvanced}
        onToggleAdvanced={() => c.setShowAdvanced((v) => !v)}
        activeSpeedPresetId={c.activeSpeedPresetId}
        cidrEstimate={c.cidrEstimate}
        newProfileName={c.newProfileName}
        onNewProfileNameChange={c.setNewProfileName}
        savingProfile={c.savingProfile}
        onSaveProfile={c.handleSaveProfile}
        scopedProfiles={c.scopedProfiles}
        onApplyProfile={c.applyProfile}
        onDeleteProfile={c.handleDeleteProfile}
        autoEnrollNewHosts={c.autoEnrollNewHosts}
        onAutoEnrollNewHostsChange={c.setAutoEnrollNewHosts}
        scanning={c.scanning}
        adScanBlocked={c.adScanBlocked}
        onRunScan={c.handleRunScan}
        onStopScan={c.handleStopScan}
        activeJobId={c.activeJobId}
        activeJobMeta={c.activeJobMeta}
        elapsedSec={c.elapsedSec}
        scanError={c.scanError}
      />

      {c.scopedHistory.length > 0 && (
        <section className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 flex items-center gap-2 overflow-x-auto">
          <div className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-600 whitespace-nowrap shrink-0">
            <History className="w-3.5 h-3.5 text-slate-400" />
            <span>Recent ({c.scopedHistory.length})</span>
          </div>
          <div className="flex items-center gap-1.5 min-w-0">
            {c.scopedHistory.slice(0, 8).map((job) => (
              <button
                key={job.id}
                type="button"
                title={new Date(job.startedAt).toLocaleString()}
                onClick={() => {
                  c.loadJobDetails(job.id);
                  if (job.status === 'Running') c.startPollingJob(job.id, job.startedAt);
                }}
                className={`px-2 py-1 rounded border text-[11px] whitespace-nowrap shrink-0 transition-colors flex items-center gap-1.5 ${
                  c.activeJobId === job.id
                    ? 'border-blue-600 bg-blue-50 text-blue-900'
                    : 'border-slate-200 bg-slate-50 hover:bg-white text-slate-700'
                }`}
              >
                <span className="font-mono font-semibold">
                  {!c.isDomain && job.request.cidr ? job.request.cidr : job.request.domain || (job.request.mode === 'both' ? 'COMBINED' : 'AD')}
                </span>
                <span className={job.status === 'Completed' ? 'text-emerald-700' : job.status === 'Running' ? 'text-blue-700' : 'text-amber-700'}>
                  {job.status}
                </span>
                <span className="font-mono text-[10px] text-slate-500 tabular-nums">
                  {job.totalFound}h
                </span>
              </button>
            ))}
          </div>
        </section>
      )}

      {c.result && c.result.warnings.length > 0 && (
        <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[11px] text-amber-900 space-y-0.5">
          <div className="font-semibold">Discovery Notes</div>
          {c.result.warnings.map((w, i) => <div key={`${w}-${i}`}>{w}</div>)}
        </div>
      )}

      <DomainScanResultsTable
        isDomain={c.isDomain}
        isNonWindows={c.isNonWindows}
        canOperate={canOperate}
        result={c.result}
        filteredHosts={c.filteredHosts}
        searchTerm={c.searchTerm}
        onSearchTermChange={c.setSearchTerm}
        filterScope={c.filterScope}
        onFilterScopeChange={c.setFilterScope}
        selectedIds={c.selectedIds}
        onToggleHost={c.toggleHost}
        onSelectAllNew={() => c.result && c.setSelectedIds(new Set(c.result.hosts.filter((h) => !h.alreadyInInventory).map((h) => h.id)))}
        onSelectAllVisible={() => c.setSelectedIds(new Set(c.filteredHosts.map((h) => h.id)))}
        onClearSelected={() => c.setSelectedIds(new Set())}
        defaultSite={c.defaultSite}
        onDefaultSiteChange={c.setDefaultSite}
        defaultDepartment={c.defaultDepartment}
        onDefaultDepartmentChange={c.setDefaultDepartment}
        importing={c.importing}
        onImport={c.handleImport}
      />
    </div>
  );
}
