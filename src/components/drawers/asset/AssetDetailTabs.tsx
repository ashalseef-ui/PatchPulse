import { Download, Search } from 'lucide-react';
import { useMemo, useState } from 'react';
import type { Asset, AssetUpdate, InstalledSoftware, SoftwareSourceCategory, UpdateItem } from '../../../../shared/types/index.ts';
import { downloadCsvRows } from '../../../utils/download.ts';

export { AssetDriversTab } from './AssetDriversTab.tsx';
export { AssetHardwareTab } from './AssetHardwareTab.tsx';
export { AssetMetadataEditor } from './AssetMetadataEditor.tsx';

export function AssetSoftwareTab({
  asset,
  software,
}: {
  asset: Asset;
  software: InstalledSoftware[];
  assetUpdates?: AssetUpdate[];
  updates?: UpdateItem[];
  canOperate?: boolean;
  onSelectUpdate?: (update: UpdateItem) => void;
}) {
  const [query, setQuery] = useState('');
  const [sourceFilter, setSourceFilter] = useState<'ALL' | SoftwareSourceCategory>('ALL');
  const [showSourceFilter, setShowSourceFilter] = useState(false);

  const counts = useMemo(() => {
    const map: Record<string, number> = {
      ALL: software.length,
      Registry: 0,
      'Package Manager': 0,
      'On-Device': 0,
      Runtime: 0,
    };
    for (const s of software) {
      const cat = s.sourceCategory || 'On-Device';
      map[cat] = (map[cat] || 0) + 1;
    }
    return map;
  }, [software]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return software
      .filter((s) => {
        const cat = s.sourceCategory || 'On-Device';
        if (sourceFilter !== 'ALL' && cat !== sourceFilter) return false;
        if (
          q &&
          !s.name.toLowerCase().includes(q) &&
          !s.version.toLowerCase().includes(q) &&
          !s.vendor.toLowerCase().includes(q) &&
          !s.source.toLowerCase().includes(q) &&
          !(s.installPath || '').toLowerCase().includes(q)
        ) {
          return false;
        }
        return true;
      })
      .sort((a, b) => a.name.localeCompare(b.name));
  }, [software, query, sourceFilter]);

  const exportCsv = () => {
    downloadCsvRows(
      ['Name', 'Version', 'Vendor / Publisher', 'Category', 'Source', 'Arch', 'Size (MB)', 'Install Path'],
      filtered.map((s) => [
        s.name,
        s.version,
        s.vendor,
        s.sourceCategory || 'On-Device',
        s.source,
        s.architecture || '',
        s.sizeMb ?? '',
        s.installPath || '',
      ]),
      `${asset.hostname}-software-${new Date().toISOString().slice(0, 10)}.csv`
    );
  };

  return (
    <div className="space-y-3 text-xs">
      <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-[11px] text-slate-600">
        Read-only software inventory collected from this device.
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search software name, version, or publisher..."
            className="w-full pl-9 pr-3 py-1.5 rounded-lg border border-slate-300"
          />
        </div>
        <button
          type="button"
          onClick={() => setShowSourceFilter((v) => !v)}
          className={`px-2.5 py-1.5 rounded-lg border text-xs font-medium whitespace-nowrap ${
            showSourceFilter || sourceFilter !== 'ALL'
              ? 'border-blue-300 bg-blue-50 text-blue-800'
              : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
          }`}
        >
          {sourceFilter === 'ALL' ? 'Filter Source' : `Source: ${sourceFilter}`}
        </button>
        {(query.length > 0 || sourceFilter !== 'ALL') && (
          <button
            type="button"
            onClick={() => {
              setQuery('');
              setSourceFilter('ALL');
              setShowSourceFilter(false);
            }}
            className="px-2.5 py-1.5 rounded-lg border border-blue-300 bg-blue-50 text-xs font-medium text-blue-800 hover:bg-blue-100 whitespace-nowrap"
          >
            Reset Filters
          </button>
        )}
        <button
          disabled={filtered.length === 0}
          onClick={exportCsv}
          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-45 whitespace-nowrap"
        >
          <Download className="w-3 h-3" />
          <span>Export CSV</span>
        </button>
      </div>

      {(showSourceFilter || sourceFilter !== 'ALL') && (
        <div className="flex flex-wrap items-center gap-1.5">
          {(['ALL', 'Registry', 'Package Manager', 'On-Device', 'Runtime'] as const).map((cat) => (
            <button
              key={cat}
              onClick={() => setSourceFilter(cat)}
              className={`px-2.5 py-1 rounded border text-[11px] font-medium ${
                sourceFilter === cat
                  ? 'border-blue-600 bg-blue-50 text-blue-800'
                  : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50'
              }`}
            >
              {cat === 'ALL' ? 'All Sources' : cat} ({counts[cat] || 0})
            </button>
          ))}
        </div>
      )}

      <div className="border border-slate-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto max-h-[52vh]">
          <table className="w-full text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600 sticky top-0">
              <tr>
                <th scope="col" className="px-3 py-2 font-medium">Software / Package</th>
                <th scope="col" className="px-3 py-2 font-medium">Exact Version</th>
                <th scope="col" className="px-3 py-2 font-medium">Source</th>
                <th scope="col" className="px-3 py-2 font-medium">Publisher</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-4 py-8 text-center text-slate-500 space-y-2">
                    <div>No matching software entries collected for this filter.</div>
                    {(query.length > 0 || sourceFilter !== 'ALL') && (
                      <button
                        type="button"
                        onClick={() => {
                          setQuery('');
                          setSourceFilter('ALL');
                          setShowSourceFilter(false);
                        }}
                        className="px-3 py-1 rounded border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50"
                      >
                        Reset Filters
                      </button>
                    )}
                  </td>
                </tr>
              ) : (
                filtered.map((sw) => (
                  <tr key={sw.id} className="hover:bg-slate-50">
                    <td className="px-3 py-2 align-top">
                      <div className="font-medium text-slate-900">{sw.name}</div>
                      {sw.installPath && (
                        <div className="font-mono text-[10px] text-slate-500 truncate max-w-[220px]">
                          {sw.installPath}
                        </div>
                      )}
                    </td>
                    <td className="px-3 py-2 align-top font-mono text-[11px] text-slate-900 tabular-nums whitespace-nowrap">
                      <div>{sw.version}</div>
                      <div className="text-[10px] text-slate-500">
                        {sw.architecture || ''}
                        {sw.architecture && sw.sizeMb ? ' · ' : ''}
                        {sw.sizeMb ? `${sw.sizeMb} MB` : ''}
                      </div>
                    </td>
                    <td className="px-3 py-2 align-top">
                      <span className="inline-flex rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-[10px] font-medium text-slate-700 whitespace-nowrap">
                        {sw.sourceCategory || 'On-Device'}
                      </span>
                      <div className="font-mono text-[10px] text-slate-500 mt-0.5">
                        {sw.source}
                      </div>
                    </td>
                    <td className="px-3 py-2 align-top text-[11px] text-slate-600">
                      {sw.vendor}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
