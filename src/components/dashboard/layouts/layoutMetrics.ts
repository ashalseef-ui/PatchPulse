import type { Asset, Deployment, UpdateItem } from '../../../../shared/types/index.ts';
import type { WorkspacePayload } from '../../../api.ts';
import type { computeDashboardAnalytics } from '../../../utils/dashboardAnalytics.ts';

type DashboardAnalytics = ReturnType<typeof computeDashboardAnalytics>;

export type WorkspaceViewMode =
  | 'classic'
  | 'split-inspector'
  | 'fleet-map'
  | 'swiss-editorial';

type DeviceVisualState = 'healthy' | 'ready' | 'reboot' | 'login-failed';

export interface WorkspaceDeviceSummary {
  asset: Asset;
  state: DeviceVisualState;
  loginFailed: boolean;
  rebootPending: boolean;
  openCount: number;
  openCriticalCount: number;
  openExploitedCount: number;
  pendingUpdatesCount: number;
  topKbLabel: string;
  openUpdates: Array<{
    update: UpdateItem;
    status: string;
  }>;
  worstDiskPct: number | null;
  ramUsedPct: number | null;
  compliancePct: number | null;
  lastScanLabel: string;
}

interface PhasedStageMetric {
  id: string;
  number: string;
  label: string;
  detail: string;
  count: number;
  tone: 'red' | 'amber' | 'accent' | 'emerald' | 'muted';
  targetView: 'credentials' | 'updates' | 'deployments' | 'assets';
  pctDone: number;
}

interface SiteClusterGroup {
  site: string;
  devices: WorkspaceDeviceSummary[];
  healthyCount: number;
  attentionCount: number;
}

export interface LiveFleetOverviewStats {
  totalAssets: number;
  compliancePct: number;
  trendDelta: number | null;
  healthyCount: number;
  readyCount: number;
  rebootCount: number;
  failedLoginCount: number;
  failedDeployments: Deployment[];
  devices: WorkspaceDeviceSummary[];
  siteClusters: SiteClusterGroup[];
  stages: PhasedStageMetric[];
  nextStage: PhasedStageMetric | null;
}

const OPEN_STATUSES = new Set(['Pending', 'Approved', 'Scheduled', 'Reboot required', 'Failed']);

function formatShortAge(iso: string | null): string {
  if (!iso) return 'Never scanned';
  const diffMs = Date.now() - Date.parse(iso);
  if (!Number.isFinite(diffMs) || diffMs < 0) return 'Just now';
  const mins = Math.floor(diffMs / 60000);
  if (mins < 1) return 'Just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

export function getDeviceStateMeta(state: DeviceVisualState): {
  label: string;
  color: string;
  bgSoft: string;
} {
  switch (state) {
    case 'healthy':
      return { label: 'Up to date', color: '#10b981', bgSoft: 'rgba(16, 185, 129, 0.14)' };
    case 'ready':
      return { label: 'Ready to patch', color: 'var(--nw-accent)', bgSoft: 'var(--nw-accent-soft)' };
    case 'reboot':
      return { label: 'Reboot pending', color: '#f59e0b', bgSoft: 'rgba(245, 158, 11, 0.14)' };
    case 'login-failed':
      return { label: 'Login failed', color: '#ef4444', bgSoft: 'rgba(239, 68, 68, 0.14)' };
  }
}

export function getRecommendedViewForPreset(presetId: string): WorkspaceViewMode {
  switch (presetId) {
    case 'obsidian-emerald':
      return 'split-inspector';
    case 'spatial-glass':
      return 'fleet-map';
    case 'swiss-editorial':
      return 'swiss-editorial';
    default:
      return 'classic';
  }
}

export function buildLiveFleetStats(
  workspace: WorkspacePayload,
  analytics: DashboardAnalytics,
  scopedAssets: Asset[]
): LiveFleetOverviewStats {
  const updateMap = new Map(workspace.updates.map((u) => [u.id, u]));
  const matrixMap = new Map(analytics.matrixRows.map((r) => [r.asset.id, r]));

  const openByAsset = new Map<string, Array<{ update: UpdateItem; status: string }>>();

  let osOpen = 0;

  for (const au of workspace.assetUpdates) {
    if (!OPEN_STATUSES.has(au.status)) continue;
    const upd = updateMap.get(au.updateId);
    if (!upd || upd.updateType !== 'OS Patch') continue;
    const list = openByAsset.get(au.assetId) ?? [];
    list.push({ update: upd, status: au.status });
    openByAsset.set(au.assetId, list);
  }

  const devices: WorkspaceDeviceSummary[] = scopedAssets.map((asset) => {
    const row = matrixMap.get(asset.id);
    const openUpdates = (openByAsset.get(asset.id) ?? []).sort((a, b) => {
      const rank = (s: string) => (s === 'Critical' ? 0 : s === 'High' || s === 'Important' ? 1 : 2);
      return rank(a.update.severity) - rank(b.update.severity);
    });

    osOpen += openUpdates.length;

    const pendingOsUpdates = (asset.pendingUpdates ?? []).filter((p) => p.category === 'OS Patch');
    const pendingUpdatesCount = pendingOsUpdates.length;
    const openCount = openUpdates.length + (openUpdates.length === 0 ? pendingUpdatesCount : 0);
    const openCriticalCount = openUpdates.filter((o) => o.update.severity === 'Critical').length;
    const openExploitedCount = openUpdates.filter(
      (o) => o.update.knownExploited || o.update.knownRansomwareCampaign
    ).length;

    const loginFailed =
      asset.connectorHealth === 'Unreachable' ||
      Boolean(asset.discoveryError && asset.discoveryError.trim().length > 0);
    const rebootPending = Boolean(
      asset.pendingUpdatesRebootPending || openUpdates.some((o) => o.status === 'Reboot required')
    );

    const state: DeviceVisualState = loginFailed
      ? 'login-failed'
      : rebootPending
        ? 'reboot'
        : openCount > 0
          ? 'ready'
          : 'healthy';

    let ramUsedPct: number | null = null;
    if (
      asset.hardware &&
      asset.hardware.ramTotalGb > 0 &&
      typeof asset.hardware.ramAvailableGb === 'number'
    ) {
      ramUsedPct = Math.round(
        Math.max(
          0,
          Math.min(
            100,
            ((asset.hardware.ramTotalGb - asset.hardware.ramAvailableGb) /
              asset.hardware.ramTotalGb) *
              100
          )
        )
      );
    }

    const topKbLabel =
      openUpdates[0]?.update.externalId ||
      pendingOsUpdates[0]?.kbId ||
      pendingOsUpdates[0]?.title ||
      '—';

    return {
      asset,
      state,
      loginFailed,
      rebootPending,
      openCount,
      openCriticalCount,
      openExploitedCount,
      pendingUpdatesCount,
      topKbLabel,
      openUpdates,
      worstDiskPct: row?.worstVolumePct ?? null,
      ramUsedPct,
      compliancePct: row?.compliancePct ?? null,
      lastScanLabel: formatShortAge(asset.lastScanAt || asset.lastCheckInAt),
    };
  });

  // Sort most urgent first
  const stateRank: Record<DeviceVisualState, number> = {
    'login-failed': 0,
    ready: 1,
    reboot: 2,
    healthy: 3,
  };
  devices.sort(
    (a, b) =>
      stateRank[a.state] - stateRank[b.state] ||
      b.openCriticalCount - a.openCriticalCount ||
      b.openCount - a.openCount ||
      a.asset.hostname.localeCompare(b.asset.hostname)
  );

  const healthyCount = devices.filter((d) => d.state === 'healthy').length;
  const readyCount = devices.filter((d) => d.state === 'ready').length;
  const rebootCount = devices.filter((d) => d.state === 'reboot').length;
  const failedLoginCount = devices.filter((d) => d.state === 'login-failed').length;

  const compliancePct =
    workspace.summary.applicableNonExcludedPairs > 0
      ? Math.round(workspace.summary.overallCompliancePercent)
      : devices.length > 0
        ? Math.round((healthyCount / devices.length) * 100)
        : 100;

  let trendDelta: number | null = null;
  const trend = workspace.summary.trend30Days;
  if (trend.length >= 2) {
    const latest = trend[trend.length - 1];
    const base = trend[Math.max(0, trend.length - 8)];
    trendDelta = Number((latest.compliancePercent - base.compliancePercent).toFixed(1));
  }

  // Group into real site clusters
  const siteMap = new Map<string, WorkspaceDeviceSummary[]>();
  for (const d of devices) {
    const key = d.asset.site?.trim() || 'Default Site';
    const arr = siteMap.get(key) ?? [];
    arr.push(d);
    siteMap.set(key, arr);
  }
  const siteClusters: SiteClusterGroup[] = Array.from(siteMap.entries())
    .sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]))
    .map(([site, list]) => ({
      site,
      devices: list,
      healthyCount: list.filter((x) => x.state === 'healthy').length,
      attentionCount: list.filter((x) => x.state !== 'healthy').length,
    }));

  const failedDeployments = workspace.deployments.filter(
    (d) => d.status === 'Failed' || d.status === 'Partially Completed'
  );

  const verifyCount = rebootCount + failedDeployments.length;
  const stages: PhasedStageMetric[] = [
    {
      id: 'logins',
      number: '01',
      label: 'Logins',
      detail: failedLoginCount > 0 ? `${failedLoginCount} failed` : 'All ok',
      count: failedLoginCount,
      tone: failedLoginCount > 0 ? 'red' : 'emerald',
      targetView: 'credentials',
      pctDone: devices.length > 0 ? Math.round(((devices.length - failedLoginCount) / devices.length) * 100) : 100,
    },
    {
      id: 'os-kbs',
      number: '02',
      label: 'OS KBs',
      detail: osOpen > 0 ? `${osOpen} open` : 'Done',
      count: osOpen,
      tone: osOpen > 0 ? 'accent' : 'emerald',
      targetView: 'updates',
      pctDone: osOpen === 0 ? 100 : Math.max(15, 100 - Math.round((osOpen / Math.max(1, devices.length + osOpen)) * 100)),
    },
    {
      id: 'verify',
      number: '03',
      label: 'Verify',
      detail: verifyCount > 0 ? `${verifyCount} pending` : 'Clear',
      count: verifyCount,
      tone: verifyCount > 0 ? 'amber' : 'emerald',
      targetView: 'deployments',
      pctDone: verifyCount === 0 ? 100 : 50,
    },
  ];

  const nextStage = stages.find((s) => s.count > 0) ?? null;

  return {
    totalAssets: devices.length,
    compliancePct,
    trendDelta,
    healthyCount,
    readyCount,
    rebootCount,
    failedLoginCount,
    failedDeployments,
    devices,
    siteClusters,
    stages,
    nextStage,
  };
}
