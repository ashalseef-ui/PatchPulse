import { formatByteSize, findMatchingStagedPatch, resolvePatchSizeBytes } from '../../../../shared/patchRepoUtils.ts';
import type {
  Asset,
  AssetUpdate,
  PendingUpdateCategory,
  StagedPatchFile,
  UpdateItem,
} from '../../../../shared/types/index.ts';

export interface UnifiedMissingUpdateItem {
  id: string;
  category: PendingUpdateCategory;
  title: string;
  currentVersion: string | null;
  availableVersion: string | null;
  kbId: string | null;
  severity: string | null;
  source: 'Windows Update' | 'WinGet' | 'Catalog';
  rebootRequired: boolean;
  sourceUpdateId?: string | null;
  revisionNumber?: number | null;
  maxDownloadSizeBytes?: number | null;
  resolvedSizeBytes: number;
  stagedFile?: StagedPatchFile | null;
  catalogUpdate?: UpdateItem;
}

const NON_MISSING_STATUSES = new Set([
  'Compliant',
  'Excluded',
  'Not applicable',
  'Not assessed',
]);

function mapUpdateTypeToPendingCategory(updateType: UpdateItem['updateType']): PendingUpdateCategory | null {
  if (updateType === 'OS Patch') return 'OS Patch';
  return null;
}

export function findMatchingCatalogUpdate(
  item: {
    title: string;
    kbId: string | null;
    sourceUpdateId?: string | null;
    revisionNumber?: number | null;
    catalogUpdate?: UpdateItem;
  },
  updates: UpdateItem[] = []
): UpdateItem | undefined {
  if (item.catalogUpdate) return item.catalogUpdate;
  if (item.sourceUpdateId) {
    const uid = item.sourceUpdateId.trim().toLowerCase();
    const rev = typeof item.revisionNumber === 'number' ? item.revisionNumber : null;
    const byUidRev = updates.find(
      (u) =>
        u.sourceUpdateId?.trim().toLowerCase() === uid &&
        (rev === null || typeof u.revisionNumber !== 'number' || u.revisionNumber === rev)
    );
    if (byUidRev) return byUidRev;
  }
  return updates.find(
    (u) =>
      (item.kbId &&
        (u.externalId?.toUpperCase() === item.kbId ||
          u.bulletinId?.toUpperCase() === item.kbId ||
          u.title?.toUpperCase().includes(item.kbId))) ||
      u.title?.trim().toLowerCase() === item.title.trim().toLowerCase()
  );
}

export function collectMissingUpdatesForCategory(
  asset: Asset,
  category: PendingUpdateCategory,
  assetUpdates: AssetUpdate[] = [],
  updates: UpdateItem[] = [],
  stagedPatches: StagedPatchFile[] = []
): UnifiedMissingUpdateItem[] {
  const out: UnifiedMissingUpdateItem[] = [];
  const seenKbs = new Set<string>();
  const seenTitles = new Set<string>();
  const seenSourceKeys = new Set<string>();

  // 1. Live pending OS updates from Windows Update Agent
  const live =
    category === 'OS Patch'
      ? (asset.pendingUpdates ?? []).filter((p) => p.category === 'OS Patch')
      : [];
  for (const p of live) {
    const kbNorm = p.kbId?.trim().toUpperCase() || null;
    const titleNorm = p.title.trim().toLowerCase();
    const srcUid = p.sourceUpdateId?.trim().toLowerCase() || null;
    const revNum = typeof p.revisionNumber === 'number' ? p.revisionNumber : null;
    if (kbNorm) seenKbs.add(kbNorm);
    seenTitles.add(titleNorm);
    if (srcUid) seenSourceKeys.add(`${srcUid}::${revNum ?? 0}`);

    const matchedUpd = findMatchingCatalogUpdate(
      {
        title: p.title,
        kbId: kbNorm,
        sourceUpdateId: p.sourceUpdateId,
        revisionNumber: p.revisionNumber,
      },
      updates
    );
    const stagedFile = findMatchingStagedPatch(stagedPatches, {
      id: matchedUpd?.id ?? null,
      externalId: matchedUpd?.externalId ?? kbNorm,
      kbId: kbNorm,
      sourceUpdateId: p.sourceUpdateId ?? matchedUpd?.sourceUpdateId ?? null,
      revisionNumber: p.revisionNumber ?? matchedUpd?.revisionNumber ?? null,
    });
    const resolvedSizeBytes = resolvePatchSizeBytes({
      stagedFile,
      maxDownloadSizeBytes: p.maxDownloadSizeBytes,
      catalogUpdate: matchedUpd,
    });

    out.push({
      id: p.id,
      category: p.category,
      title: p.title,
      currentVersion: p.currentVersion ?? null,
      availableVersion: p.availableVersion ?? null,
      kbId: kbNorm,
      severity: p.severity ?? matchedUpd?.severity ?? null,
      source: p.source,
      rebootRequired: Boolean(p.rebootRequired || matchedUpd?.rebootRequired),
      sourceUpdateId: p.sourceUpdateId ?? matchedUpd?.sourceUpdateId ?? null,
      revisionNumber: p.revisionNumber ?? matchedUpd?.revisionNumber ?? null,
      maxDownloadSizeBytes: p.maxDownloadSizeBytes ?? null,
      resolvedSizeBytes,
      stagedFile,
      catalogUpdate: matchedUpd,
    });
  }

  // 2. Open/missing catalog assessments matching this category
  for (const au of assetUpdates) {
    if (NON_MISSING_STATUSES.has(au.status)) continue;
    const upd = updates.find((u) => u.id === au.updateId);
    if (!upd) continue;
    const mapped = mapUpdateTypeToPendingCategory(upd.updateType);
    if (mapped !== category) continue;

    const kbMatch = (upd.externalId || '').match(/\bKB\d{5,8}\b/i) || upd.title.match(/\bKB\d{5,8}\b/i);
    const kbNorm = kbMatch ? kbMatch[0].toUpperCase() : null;
    const titleNorm = upd.title.trim().toLowerCase();
    const srcUid = upd.sourceUpdateId?.trim().toLowerCase() || null;
    const srcKey = srcUid ? `${srcUid}::${typeof upd.revisionNumber === 'number' ? upd.revisionNumber : 0}` : null;
    if ((srcKey && seenSourceKeys.has(srcKey)) || (kbNorm && seenKbs.has(kbNorm)) || seenTitles.has(titleNorm)) {
      continue;
    }
    if (srcKey) seenSourceKeys.add(srcKey);
    if (kbNorm) seenKbs.add(kbNorm);
    seenTitles.add(titleNorm);

    const stagedFile = findMatchingStagedPatch(stagedPatches, upd);
    const resolvedSizeBytes = resolvePatchSizeBytes({
      stagedFile,
      catalogUpdate: upd,
    });

    out.push({
      id: `cat-${au.id}`,
      category,
      title: `${upd.externalId} — ${upd.title}`,
      currentVersion: au.detectedVersion ?? null,
      availableVersion: au.targetVersion ?? upd.targetVersion ?? null,
      kbId: kbNorm,
      severity: upd.severity ?? null,
      source: 'Catalog',
      rebootRequired: au.status === 'Reboot required' || Boolean(upd.rebootRequired),
      sourceUpdateId: upd.sourceUpdateId ?? null,
      revisionNumber: typeof upd.revisionNumber === 'number' ? upd.revisionNumber : null,
      resolvedSizeBytes,
      stagedFile,
      catalogUpdate: upd,
    });
  }

  return out;
}

export function getMissingCountsByCategory(
  asset: Asset,
  assetUpdates: AssetUpdate[] = [],
  updates: UpdateItem[] = []
): Record<PendingUpdateCategory, number> {
  return {
    'OS Patch': collectMissingUpdatesForCategory(asset, 'OS Patch', assetUpdates, updates).length,
    Driver: 0,
    Software: 0,
    Firmware: 0,
  };
}

export function summarizeMissingCategorySizes(items: UnifiedMissingUpdateItem[]): {
  totalBytes: number;
  sizedCount: number;
  totalCount: number;
  label: string;
} {
  let totalBytes = 0;
  let sizedCount = 0;
  for (const item of items) {
    if (item.resolvedSizeBytes > 0) {
      totalBytes += item.resolvedSizeBytes;
      sizedCount++;
    }
  }
  const label =
    totalBytes > 0
      ? sizedCount < items.length
        ? `${formatByteSize(totalBytes)} (${sizedCount}/${items.length} sized)`
        : formatByteSize(totalBytes)
      : 'Size unknown';
  return {
    totalBytes,
    sizedCount,
    totalCount: items.length,
    label,
  };
}
