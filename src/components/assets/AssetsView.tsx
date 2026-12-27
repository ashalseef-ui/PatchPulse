import {
  ChevronDown,
  ChevronRight,
  ChevronsDownUp,
  ChevronsUpDown,
  Clock,
  Cpu,
  Download,
  Filter,
  Layers,
  MoreHorizontal,
  Package,
  Plus,
  Radio,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  Square,
  Upload,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { SCAN_SCOPES } from '../../../shared/scanScopes.ts';
import type { Asset, AssetType, ScanScope } from '../../../shared/types/index.ts';
import type { WorkspacePayload } from '../../api.ts';
import { useActiveScan } from '../../utils/activityStore.ts';
import {
  buildSoftwareCountMap,
  downloadAssetsCsv,
  filterAssets,
  groupAssets,
  sortAssets,
  type AssetGroupByField,
  type AssetSortField,
} from '../../utils/assetManagement.ts';
import { AssetsTable } from './AssetsTable.tsx';
import { ImportCsvModal } from './ImportCsvModal.tsx';
import { RegisterAssetModal } from './RegisterAssetModal.tsx';
import { ScanOptionsModal } from './ScanOptionsModal.tsx';

interface FilterState {
  search: string;
  assetType: string;
  groupTag: string;
  subGroupTag: string;
  subnet: string;
  site: string;
  department: string;
  environment: string;
  criticality: string;
  health: string;
  support: string;
}

const DEFAULT_FILTERS: FilterState = {
  search: '',
  assetType: 'ALL',
  groupTag: 'ALL',
  subGroupTag: 'ALL',
  subnet: 'ALL',
  site: 'ALL',
  department: 'ALL',
  environment: 'ALL',
  criticality: 'ALL',
  health: 'ALL',
  support: 'ALL',
};

const criteriaToFilterState = (c?: Record<string, string>): FilterState => ({
  search: c?.search || '',
  assetType: c?.assetType || 'ALL',
  groupTag: c?.groupTag || 'ALL',
  subGroupTag: c?.subGroupTag || 'ALL',
  subnet: c?.subnet || 'ALL',
  site: c?.site || 'ALL',
  department: c?.department || 'ALL',
  environment: c?.environment || 'ALL',
  criticality: c?.criticality || 'ALL',
  health: c?.health || 'ALL',
  support: c?.support || 'ALL',
});

const SECONDARY_KEYS: Array<keyof FilterState> = ['subGroupTag', 'subnet', 'site'];

export function AssetsView({
  workspace,
  canOperate,
  initialFilters,
  onClearInitialFilters,
  onSelectAsset,
  onDiscoverLocal,
  onDiscover,
  onCreateAsset,
  onImportCsv,
  onDiscoverAssets,
  onNotify,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  initialFilters?: Record<string, string>;
  onClearInitialFilters?: () => void;
  onSelectAsset: (asset: Asset) => void;
  onDiscoverLocal: () => Promise<void>;
  onDiscover: (assetIds?: string[], scope?: ScanScope, credentialRefId?: string | null) => Promise<boolean>;
  onCreateAsset: (payload: Partial<Asset>) => Promise<void>;
  onImportCsv: (rows: Array<{ hostname: string; ip: string; assetType: AssetType; site?: string; department?: string; osOrFirmwareVersion?: string }>) => Promise<void>;
  onDiscoverAssets?: () => void;
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [filters, setFilters] = useState<FilterState>(() => criteriaToFilterState(initialFilters));
  const [sortBy, setSortBy] = useState<AssetSortField>('hostname');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');
  const [groupBy, setGroupBy] = useState<AssetGroupByField>('none');
  const [collapsedGroups, setCollapsedGroups] = useState<Set<string>>(new Set());
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState<number | 'all'>(50);

  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const { activeScan, stoppingScan, stopActiveScan } = useActiveScan();
  const scanActive = busy || Boolean(activeScan);
  const [showAddModal, setShowAddModal] = useState(false);
  const [showCsvModal, setShowCsvModal] = useState(false);
  const [showMoreFilters, setShowMoreFilters] = useState(false);
  const [moreMenuOpen, setMoreMenuOpen] = useState(false);
  const [showScanModal, setShowScanModal] = useState(false);
  const [scanMenuOpen, setScanMenuOpen] = useState(false);
  const [scanTargetSelection, setScanTargetSelection] = useState<string[] | undefined>(undefined);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const scanMenuRef = useRef<HTMLDivElement | null>(null);

  const updateFilter = <K extends keyof FilterState>(key: K, value: FilterState[K]) => {
    setFilters((prev) => ({ ...prev, [key]: value }));
    setPage(1);
  };

  useEffect(() => {
    const validIds = new Set(workspace.assets.map((a) => a.id));
    setSelectedIds((prev) => {
      const next = prev.filter((id) => validIds.has(id));
      return next.length === prev.length ? prev : next;
    });
  }, [workspace.assets]);

  useEffect(() => {
    if (!initialFilters) return;
    setFilters(criteriaToFilterState(initialFilters));
    setPage(1);
  }, [initialFilters]);

  useEffect(() => {
    if (!moreMenuOpen && !scanMenuOpen) return;
    const onDown = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) setMoreMenuOpen(false);
      if (scanMenuRef.current && !scanMenuRef.current.contains(e.target as Node)) setScanMenuOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setMoreMenuOpen(false);
        setScanMenuOpen(false);
      }
    };
    window.addEventListener('mousedown', onDown);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('mousedown', onDown);
      window.removeEventListener('keydown', onKey);
    };
  }, [moreMenuOpen, scanMenuOpen]);

  const softwareCountMap = useMemo(() => buildSoftwareCountMap(workspace.installedSoftware), [workspace.installedSoftware]);
  const existingGroups = useMemo(() => Array.from(new Set(workspace.assets.map((a) => a.groupTag?.trim()).filter(Boolean) as string[])).sort(), [workspace.assets]);
  const existingSubGroups = useMemo(() => Array.from(new Set(workspace.assets.map((a) => a.subGroupTag?.trim()).filter(Boolean) as string[])).sort(), [workspace.assets]);
  const subnets = useMemo(() => {
    const set = new Set<string>();
    for (const a of workspace.assets) {
      const ip = a.ipAddresses[0];
      if (!ip || !/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) set.add('No IPv4');
      else set.add(`${ip.split('.').slice(0, 3).join('.')}.0/24`);
    }
    return Array.from(set).sort();
  }, [workspace.assets]);
  const sites = useMemo(() => Array.from(new Set(workspace.assets.map((a) => a.site))).sort(), [workspace.assets]);
  const assetTypes = useMemo(() => Array.from(new Set(workspace.assets.map((a) => a.assetType))).sort(), [workspace.assets]);

  const summary = useMemo(() => {
    let grouped = 0;
    let attention = 0;
    for (const a of workspace.assets) {
      if (a.groupTag?.trim()) grouped++;
      if (a.connectorHealth === 'Unreachable' || a.connectorHealth === 'Stale') attention++;
    }
    const total = workspace.assets.length;
    return { total, ungrouped: total - grouped, attention };
  }, [workspace.assets]);

  const activeSecondaryCount = SECONDARY_KEYS.filter((k) => filters[k] !== 'ALL').length;
  const hasFilterCriteria =
    filters.search.length > 0 ||
    (Object.keys(DEFAULT_FILTERS) as Array<keyof FilterState>).some((k) => k !== 'search' && filters[k] !== 'ALL');
  const hasActiveFilters =
    hasFilterCriteria || groupBy !== 'none' || sortBy !== 'hostname' || sortDir !== 'asc';

  const resetAllFilters = () => {
    setFilters(DEFAULT_FILTERS);
    setGroupBy('none');
    setCollapsedGroups(new Set());
    setSortBy('hostname');
    setSortDir('asc');
    setShowMoreFilters(false);
    setPage(1);
    onClearInitialFilters?.();
  };

  const filtered = useMemo(
    () => filterAssets(workspace.assets, workspace.installedSoftware, filters),
    [workspace.assets, workspace.installedSoftware, filters]
  );

  const sorted = useMemo(() => sortAssets(filtered, sortBy, sortDir, softwareCountMap), [filtered, sortBy, sortDir, softwareCountMap]);
  const effectivePageSize = pageSize === 'all' ? Math.max(1, sorted.length) : pageSize;
  const totalPages = pageSize === 'all' ? 1 : Math.max(1, Math.ceil(sorted.length / effectivePageSize));
  const currentPage = Math.min(page, totalPages);
  const visibleAssets =
    groupBy === 'none'
      ? pageSize === 'all'
        ? sorted
        : sorted.slice((currentPage - 1) * effectivePageSize, currentPage * effectivePageSize)
      : sorted;
  const groupedBuckets = useMemo(() => groupAssets(visibleAssets, groupBy), [visibleAssets, groupBy]);

  const toggleSort = (col: AssetSortField) => {
    if (sortBy === col) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    else { setSortBy(col); setSortDir('asc'); }
  };
  const toggleSelect = (id: string) => setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  const toggleSelectMany = (ids: string[]) => {
    const allIn = ids.length > 0 && ids.every((id) => selectedIds.includes(id));
    setSelectedIds((prev) => (allIn ? prev.filter((id) => !ids.includes(id)) : Array.from(new Set([...prev, ...ids]))));
  };
  const toggleGroupCollapse = (key: string) => setCollapsedGroups((prev) => {
    const next = new Set(prev);
    if (next.has(key)) next.delete(key); else next.add(key);
    return next;
  });

  const secondarySelectConfigs: Array<{ key: keyof FilterState; label: string; allLabel: string; extra?: Array<[string, string]>; values: string[]; mono?: boolean }> = [
    { key: 'subGroupTag', label: 'Filter by sub-group', allLabel: 'All Sub-Groups', extra: [['__NONE__', 'No Sub-Group']], values: existingSubGroups },
    { key: 'subnet', label: 'Filter by subnet /24', allLabel: 'All Subnets', values: subnets, mono: true },
    { key: 'site', label: 'Filter by site', allLabel: 'All Sites', values: sites },
  ];

  const runBusy = async (fn: () => Promise<void>) => {
    setBusy(true);
    try { await fn(); } finally { setBusy(false); }
  };

  return (
    <div className="space-y-3">
      {/* Compact Header & Primary Actions */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-600 tabular-nums">
          <span>
            <strong className="font-semibold text-slate-900">{summary.total}</strong> endpoint{summary.total === 1 ? '' : 's'}
            {sorted.length !== summary.total && <span className="text-slate-400"> ({sorted.length} shown)</span>}
          </span>
          {summary.ungrouped > 0 && (
            <>
              <span aria-hidden="true" className="text-slate-300">·</span>
              <button
                type="button"
                onClick={() => updateFilter('groupTag', filters.groupTag === '__UNGROUPED__' ? 'ALL' : '__UNGROUPED__')}
                className={`hover:underline ${filters.groupTag === '__UNGROUPED__' ? 'font-semibold text-amber-800' : 'text-amber-700'}`}
              >
                {summary.ungrouped} ungrouped
              </button>
            </>
          )}
          {summary.attention > 0 && (
            <>
              <span aria-hidden="true" className="text-slate-300">·</span>
              <button
                type="button"
                onClick={() => updateFilter('health', filters.health === 'UnreachableOrStale' ? 'ALL' : 'UnreachableOrStale')}
                className={`hover:underline ${filters.health === 'UnreachableOrStale' ? 'font-semibold text-red-800' : 'text-red-700'}`}
              >
                {summary.attention} need attention
              </button>
            </>
          )}
        </div>

        <div className="flex items-center gap-2">
          {canOperate && (
            <>
              <div ref={scanMenuRef} className="relative inline-flex rounded-lg shadow-xs">
                <button
                  type="button"
                  disabled={scanActive || workspace.assets.length === 0}
                  onClick={() => {
                    if (selectedIds.length === 0) {
                      onNotify?.('No devices selected to scan. Select one or more endpoints in the list first.', true);
                      return;
                    }
                    setScanTargetSelection(selectedIds);
                    setShowScanModal(true);
                  }}
                  title={
                    activeScan
                      ? `${activeScan.title} is already running`
                      : selectedIds.length === 0
                        ? 'Select one or more endpoints in the table first to scan'
                        : `Scan ${selectedIds.length} selected endpoint(s)`
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-l-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${scanActive ? 'animate-spin' : ''}`} />
                  <span>
                    {busy
                      ? 'Scanning...'
                      : activeScan
                        ? 'Scan Running…'
                        : selectedIds.length > 0
                          ? `Scan (${selectedIds.length})`
                          : 'Scan'}
                  </span>
                </button>
                <button
                  type="button"
                  disabled={scanActive || workspace.assets.length === 0}
                  onClick={() => setScanMenuOpen((v) => !v)}
                  title="Choose specific scan type for selected devices"
                  aria-expanded={scanMenuOpen}
                  aria-haspopup="true"
                  className="inline-flex items-center px-2 py-1.5 text-xs font-medium rounded-r-lg border-l border-blue-600 bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50"
                >
                  <ChevronDown className="w-3.5 h-3.5" />
                </button>

                {scanMenuOpen && (
                  <div
                    role="menu"
                    className="absolute right-0 top-full mt-1.5 w-72 bg-white border border-slate-200 rounded-xl shadow-xl z-30 p-1.5 space-y-1 divide-y divide-slate-100"
                  >
                    <div className="px-2.5 py-1 text-[11px] font-semibold text-slate-400 uppercase tracking-wider">
                      {selectedIds.length > 0
                        ? `Scan Selected (${selectedIds.length})`
                        : 'Select endpoints below to scan'}
                    </div>
                    <div className="pt-1 space-y-0.5">
                      {SCAN_SCOPES.map((scope) => (
                        <button
                          key={scope.id}
                          type="button"
                          role="menuitem"
                          onClick={() => {
                            setScanMenuOpen(false);
                            if (selectedIds.length === 0) {
                              onNotify?.('No devices selected to scan. Select one or more endpoints in the list first.', true);
                              return;
                            }
                            const targets = [...selectedIds];
                            void runBusy(async () => {
                              if (await onDiscover(targets, scope.id)) {
                                setSelectedIds([]);
                              }
                            });
                          }}
                          className="w-full text-left flex items-start gap-2 px-2.5 py-1.5 rounded-lg text-xs hover:bg-slate-50 transition-colors group"
                        >
                          <span className="p-1 rounded bg-slate-100 text-slate-700 group-hover:bg-blue-100 group-hover:text-blue-700 mt-0.5 shrink-0">
                            {scope.id === 'reachability' ? (
                              <Radio className="w-3.5 h-3.5" />
                            ) : scope.id === 'hardware' ? (
                              <Cpu className="w-3.5 h-3.5" />
                            ) : scope.id === 'software' ? (
                              <Package className="w-3.5 h-3.5" />
                            ) : scope.id === 'pending_updates' ? (
                              <Clock className="w-3.5 h-3.5" />
                            ) : scope.id === 'compliance' ? (
                              <ShieldCheck className="w-3.5 h-3.5" />
                            ) : (
                              <RefreshCw className="w-3.5 h-3.5" />
                            )}
                          </span>
                          <div className="flex-1 min-w-0">
                            <div className="flex items-center justify-between gap-1">
                              <span className="font-semibold text-slate-900 group-hover:text-blue-700 truncate">
                                {scope.title}
                              </span>
                              <span className="text-[10px] text-slate-400 shrink-0 font-mono">
                                {scope.approxDuration}
                              </span>
                            </div>
                            <p className="text-[11px] text-slate-500 line-clamp-1 mt-0.5">
                              {scope.description}
                            </p>
                          </div>
                        </button>
                      ))}
                    </div>
                    <div className="pt-1">
                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => {
                          setScanMenuOpen(false);
                          if (selectedIds.length === 0) {
                            onNotify?.('No devices selected to scan. Select one or more endpoints in the list first.', true);
                            return;
                          }
                          setScanTargetSelection(selectedIds);
                          setShowScanModal(true);
                        }}
                        className="w-full text-left px-2.5 py-1.5 rounded-lg text-xs font-semibold text-blue-700 hover:bg-blue-50 flex items-center justify-between"
                      >
                        <span>More Scan Options & Profiles...</span>
                        <ChevronRight className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                )}
              </div>
              {scanActive && (
                <button
                  type="button"
                  disabled={stoppingScan}
                  onClick={() => void stopActiveScan()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-red-300 bg-red-50 text-red-800 hover:bg-red-100 disabled:opacity-60 whitespace-nowrap"
                >
                  <Square className="w-3 h-3 fill-current" />
                  <span>{stoppingScan ? 'Stopping…' : 'Stop Scan'}</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => setShowAddModal(true)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 whitespace-nowrap"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Add Asset</span>
              </button>
            </>
          )}

          <div ref={menuRef} className="relative">
            <button
              type="button"
              onClick={() => setMoreMenuOpen((v) => !v)}
              aria-label="More endpoint actions"
              aria-expanded={moreMenuOpen}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 whitespace-nowrap"
            >
              <MoreHorizontal className="w-3.5 h-3.5" />
              <span>More</span>
            </button>

            {moreMenuOpen && (
              <div className="absolute right-0 mt-1.5 w-52 rounded-lg border border-slate-200 bg-white shadow-lg py-1 z-30 text-xs">
                {canOperate && (
                  <>
                    <button
                      type="button"
                      disabled={scanActive}
                      onClick={() => { setMoreMenuOpen(false); void runBusy(onDiscoverLocal); }}
                      className="w-full px-3 py-2 text-left flex items-center gap-2 text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                    >
                      <Server className="w-3.5 h-3.5 text-slate-500" />
                      <span>Scan Local Host</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => { setMoreMenuOpen(false); setShowCsvModal(true); }}
                      className="w-full px-3 py-2 text-left flex items-center gap-2 text-slate-700 hover:bg-slate-50"
                    >
                      <Upload className="w-3.5 h-3.5 text-slate-500" />
                      <span>Import CSV</span>
                    </button>
                    <div className="my-1 border-t border-slate-100" />
                  </>
                )}
                <button
                  type="button"
                  disabled={sorted.length === 0}
                  onClick={() => { setMoreMenuOpen(false); downloadAssetsCsv(sorted, softwareCountMap); }}
                  className="w-full px-3 py-2 text-left flex items-center gap-2 text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                >
                  <Download className="w-3.5 h-3.5 text-slate-500" />
                  <span>Export CSV</span>
                </button>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Clean Search + Group + Primary Filters Bar */}
      <div className="bg-white border border-slate-200 rounded-lg p-3 space-y-2.5">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-12 gap-2">
          <div className="lg:col-span-4 relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
            <input type="text" value={filters.search} onChange={(e) => updateFilter('search', e.target.value)} placeholder="Search hostname, IP, OS, software, group..." className="w-full pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-300 bg-white focus:outline-none focus:border-blue-600" />
          </div>
          <select aria-label="Filter by asset group" value={filters.groupTag} onChange={(e) => updateFilter('groupTag', e.target.value)} className="lg:col-span-2 text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5">
            <option value="ALL">All Groups</option>
            <option value="__UNGROUPED__">Ungrouped ({summary.ungrouped})</option>
            {existingGroups.map((g) => <option key={g} value={g}>{g}</option>)}
          </select>
          <select aria-label="Filter by connector health" value={filters.health} onChange={(e) => updateFilter('health', e.target.value)} className="lg:col-span-2 text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5">
            <option value="ALL">All Health</option>
            <option value="Healthy">Healthy</option>
            <option value="UnreachableOrStale">Unreachable / Stale</option>
            <option value="Unreachable">Unreachable</option>
            <option value="Stale">Stale Check-in</option>
          </select>
          <div className="lg:col-span-2 flex items-center gap-1.5">
            <Layers className="w-3.5 h-3.5 text-slate-400 shrink-0" />
            <select aria-label="Group assets by" value={groupBy} onChange={(e) => { setGroupBy(e.target.value as AssetGroupByField); setCollapsedGroups(new Set()); }} className="flex-1 min-w-0 text-xs rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-slate-800">
              <optgroup label="Common">
                <option value="none">Flat Table</option>
                <option value="groupTag">Asset Group</option>
                <option value="osFamily">OS Family</option>
                <option value="department">Department</option>
                <option value="criticality">Criticality</option>
                <option value="connectorHealth">Health</option>
              </optgroup>
              <optgroup label="Advanced">
                <option value="groupHierarchy">Group › Sub-Group</option>
                <option value="subnet24">Subnet (/24)</option>
                <option value="subnet16">Supernet (/16)</option>
                <option value="nameSeries">Name Series</option>
                <option value="domain">Domain / Workgroup</option>
                <option value="chassis">Chassis / Form Factor</option>
                <option value="site">Site</option>
                <option value="assetType">Asset Type</option>
                <option value="environment">Environment</option>
              </optgroup>
            </select>
            {groupBy !== 'none' && groupedBuckets.length > 0 && (
              <div className="flex items-center gap-1 shrink-0">
                <button type="button" title="Expand all" aria-label="Expand all groups" onClick={() => setCollapsedGroups(new Set())} className="p-1.5 rounded border border-slate-300 bg-white text-slate-600 hover:bg-slate-50"><ChevronsUpDown className="w-3 h-3" /></button>
                <button type="button" title="Collapse all" aria-label="Collapse all groups" onClick={() => setCollapsedGroups(new Set(groupedBuckets.map((b) => b.key)))} className="p-1.5 rounded border border-slate-300 bg-white text-slate-600 hover:bg-slate-50"><ChevronsDownUp className="w-3 h-3" /></button>
              </div>
            )}
          </div>
          <div className="lg:col-span-2 flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => setShowMoreFilters((prev) => !prev)}
              className={`flex-1 inline-flex items-center justify-between px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors ${showMoreFilters || activeSecondaryCount > 0 ? 'border-blue-300 bg-blue-50/60 text-blue-800' : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'}`}
            >
              <span className="flex items-center gap-1.5"><Filter className="w-3.5 h-3.5" /><span>More Filters</span></span>
              <span className="flex items-center gap-1">
                {activeSecondaryCount > 0 && <span className="font-mono text-[10px] font-semibold tabular-nums">{activeSecondaryCount}</span>}
                <ChevronDown className={`w-3.5 h-3.5 transition-transform ${showMoreFilters ? 'rotate-180' : ''}`} />
              </span>
            </button>
            {hasActiveFilters && (
              <button
                type="button"
                onClick={resetAllFilters}
                title="Reset all active filters, grouping, and sorting"
                className="px-2.5 py-1.5 text-xs font-medium rounded-lg border border-blue-300 bg-blue-50 text-blue-800 hover:bg-blue-100 whitespace-nowrap shrink-0"
              >
                Reset
              </button>
            )}
          </div>
        </div>

        {(showMoreFilters || activeSecondaryCount > 0) && (
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-2 border-t border-slate-100">
            <select aria-label="Filter by asset type" value={filters.assetType} onChange={(e) => updateFilter('assetType', e.target.value)} className="text-xs rounded-lg border border-slate-300 bg-white px-2 py-1.5">
              <option value="ALL">All Types</option>
              {assetTypes.map((t) => <option key={t} value={t}>{t}</option>)}
            </select>
            {secondarySelectConfigs.map((cfg) => (
              <select
                key={cfg.key}
                aria-label={cfg.label}
                value={filters[cfg.key]}
                onChange={(e) => updateFilter(cfg.key, e.target.value)}
                className={`text-xs rounded-lg border border-slate-300 bg-white px-2 py-1.5 ${cfg.mono ? 'font-mono' : ''}`}
              >
                <option value="ALL">{cfg.allLabel}</option>
                {cfg.extra?.map(([val, lbl]) => <option key={val} value={val}>{lbl}</option>)}
                {cfg.values.map((v) => <option key={v} value={v}>{v}</option>)}
              </select>
            ))}
          </div>
        )}
      </div>

      <AssetsTable
        totalAssetCount={workspace.assets.length}
        visibleAssets={visibleAssets}
        sortedCount={sorted.length}
        groupedBuckets={groupedBuckets}
        groupBy={groupBy}
        collapsedGroups={collapsedGroups}
        selectedIds={selectedIds}
        softwareCountMap={softwareCountMap}
        sortBy={sortBy}
        hasActiveFilters={hasActiveFilters}
        currentPage={currentPage}
        totalPages={totalPages}
        pageSize={pageSize}
        onToggleSort={toggleSort}
        onToggleSelect={toggleSelect}
        onToggleSelectMany={toggleSelectMany}
        onToggleGroupCollapse={toggleGroupCollapse}
        onSelectAsset={onSelectAsset}
        onResetFilters={resetAllFilters}
        onPageChange={setPage}
        onPageSizeChange={(next) => {
          setPageSize(next);
          setPage(1);
        }}
        canOperate={canOperate}
        onScanLocalHost={() => void runBusy(onDiscoverLocal)}
        onAddAsset={() => setShowAddModal(true)}
        onDiscoverAssets={onDiscoverAssets}
      />

      {showAddModal && <RegisterAssetModal existingGroups={existingGroups} onClose={() => setShowAddModal(false)} onCreateAsset={onCreateAsset} onNotify={onNotify} />}
      {showCsvModal && <ImportCsvModal onClose={() => setShowCsvModal(false)} onImportCsv={onImportCsv} onNotify={onNotify} />}
      {showScanModal && (
        <ScanOptionsModal
          isOpen={showScanModal}
          onClose={() => setShowScanModal(false)}
          targetLabel={
            scanTargetSelection?.length
              ? `${scanTargetSelection.length} Selected Device(s)`
              : 'No Devices Selected'
          }
          targetCount={scanTargetSelection?.length ?? 0}
          credentialRefs={workspace.credentialRefs}
          busy={busy || scanActive}
          onRunScan={async (scope, credId) => {
            const targets = scanTargetSelection;
            if (!targets || targets.length === 0) {
              onNotify?.('No devices selected to scan. Select one or more endpoints first.', true);
              return;
            }
            await runBusy(async () => {
              const ok = await onDiscover(targets, scope, credId);
              if (ok) {
                setSelectedIds([]);
              }
            });
          }}
        />
      )}
    </div>
  );
}
