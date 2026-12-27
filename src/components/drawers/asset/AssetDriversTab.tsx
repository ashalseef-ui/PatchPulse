import { Download, Search } from 'lucide-react';
import { useMemo, useState } from 'react';
import type { Asset, AssetUpdate, UpdateItem } from '../../../../shared/types/index.ts';
import { downloadCsvRows } from '../../../utils/download.ts';

export function AssetDriversTab({
  asset,
}: {
  asset: Asset;
  assetUpdates?: AssetUpdate[];
  updates?: UpdateItem[];
  onSelectUpdate?: (update: UpdateItem) => void;
}) {
  const [query, setQuery] = useState('');
  const [classFilter, setClassFilter] = useState('ALL');
  const drivers = useMemo(() => asset.hardware?.drivers ?? [], [asset.hardware?.drivers]);
  const hasActiveFilters = query.length > 0 || classFilter !== 'ALL';
  const resetFilters = () => {
    setQuery('');
    setClassFilter('ALL');
  };

  const deviceClasses = useMemo(
    () => Array.from(new Set(drivers.map((d) => (d.deviceClass || 'Other').trim()).filter(Boolean))).sort(),
    [drivers]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return drivers
      .filter((d) => {
        if (classFilter !== 'ALL' && (d.deviceClass || 'Other').trim() !== classFilter) return false;
        if (!q) return true;
        return [d.deviceName, d.deviceClass, d.provider, d.driverVersion, d.signer, d.infName, d.hardwareId]
          .some((f) => (f || '').toLowerCase().includes(q));
      })
      .sort((a, b) => a.deviceName.localeCompare(b.deviceName));
  }, [drivers, query, classFilter]);

  const exportCsv = () =>
    downloadCsvRows(
      ['Device Name', 'Class', 'Provider', 'Driver Version', 'Driver Date', 'Signer', 'INF', 'Hardware ID'],
      filtered.map((d) => [d.deviceName, d.deviceClass || '', d.provider || '', d.driverVersion || '', d.driverDate || '', d.signer || '', d.infName || '', d.hardwareId || '']),
      `${asset.hostname}-drivers-${new Date().toISOString().slice(0, 10)}.csv`
    );

  return (
    <div className="space-y-3 text-xs">
      <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-[11px] text-slate-600">
        Read-only driver inventory collected from this device. Online driver update checks and updates are disabled.
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <select
          aria-label="Filter by device class"
          value={classFilter}
          onChange={(e) => setClassFilter(e.target.value)}
          className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
        >
          <option value="ALL">All Device Classes ({drivers.length})</option>
          {deviceClasses.map((cls) => (
            <option key={cls} value={cls}>{cls}</option>
          ))}
        </select>
        <div className="flex items-center gap-2">
          {hasActiveFilters && (
            <button
              type="button"
              onClick={resetFilters}
              className="px-2.5 py-1.5 rounded border border-blue-300 bg-blue-50 text-xs font-medium text-blue-800 hover:bg-blue-100 whitespace-nowrap"
            >
              Reset Filters
            </button>
          )}
          <button
            type="button"
            disabled={filtered.length === 0}
            onClick={exportCsv}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-45"
          >
            <Download className="w-3 h-3" />
            <span>Export Drivers CSV</span>
          </button>
        </div>
      </div>

      <div className="relative">
        <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2" />
        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search device name, class, provider, driver version, INF, or hardware ID..."
          className="w-full pl-9 pr-3 py-1.5 rounded-lg border border-slate-300"
        />
      </div>

      {drivers.length === 0 ? (
        <div className="rounded-lg border border-slate-200 bg-slate-50 p-6 text-center text-slate-600 space-y-1">
          <div className="font-semibold text-slate-800">No signed device drivers collected yet</div>
          <p>Run Scan Device on this Windows workstation or server to collect signed PnP drivers (`Win32_PnPSignedDriver`), versions, signers, and INF files.</p>
        </div>
      ) : (
        <div className="border border-slate-200 rounded-lg overflow-hidden">
          <div className="overflow-x-auto max-h-[54vh]">
            <table className="w-full text-left">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600 sticky top-0">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">Device / INF</th>
                  <th scope="col" className="px-3 py-2 font-medium">Class</th>
                  <th scope="col" className="px-3 py-2 font-medium">Provider / Signer</th>
                  <th scope="col" className="px-3 py-2 font-medium">Driver Version / Date</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filtered.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-8 text-center text-slate-500 space-y-2">
                      <div>No matching drivers for this filter.</div>
                      {hasActiveFilters && (
                        <button
                          type="button"
                          onClick={resetFilters}
                          className="px-3 py-1 rounded border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50"
                        >
                          Reset Filters
                        </button>
                      )}
                    </td>
                  </tr>
                ) : (
                  filtered.map((d, idx) => (
                    <tr key={`${d.deviceName}-${d.infName || idx}`} className="hover:bg-slate-50">
                      <td className="px-3 py-2 align-top">
                        <div className="font-medium text-slate-900">{d.deviceName}</div>
                        {(d.infName || d.hardwareId) && (
                          <div className="font-mono text-[10px] text-slate-500 truncate max-w-[240px]">
                            {[d.infName, d.hardwareId].filter(Boolean).join(' · ')}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2 align-top text-slate-700 whitespace-nowrap">{d.deviceClass || 'Other'}</td>
                      <td className="px-3 py-2 align-top">
                        <div className="text-slate-800">{d.provider || 'Unknown'}</div>
                        {d.signer && <div className="text-[10px] text-slate-500 truncate max-w-[180px]">Signed: {d.signer}</div>}
                      </td>
                      <td className="px-3 py-2 align-top font-mono text-[11px] tabular-nums whitespace-nowrap">
                        <div className="text-slate-900">{d.driverVersion || 'N/A'}</div>
                        <div className="text-[10px] text-slate-500">{d.driverDate || '—'}</div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
